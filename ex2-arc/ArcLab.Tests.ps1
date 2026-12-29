#Requires -Version 5.1
Import-Module "$PSScriptRoot\ArcLab.psm1" -Force
$config = Import-PowerShellDataFile "$PSScriptRoot\ArcLab.psd1"

Describe 'CSC guest placement and coexistence' {
    $existing = @{ Active = $true; Name = 'InternalNAT'; InternalIPInterfaceAddressPrefix = '192.168.0.0/24' }
    It 'uses the design on an empty host and only includes the wave on request' {
        $plan = Get-ArcLabPlan $config @()
        $plan.CreateNat | Should Be $true
        ($plan.Guests.IP -join ',') | Should Be '10.77.0.10,10.77.0.20,10.77.0.31,10.77.0.32'
        (Get-ArcLabPlan $config @() -IncludeWave).Guests[4].IP | Should Be '10.77.0.33'
    }
    It 'reuses m2 NAT and avoids all existing ex1 addresses' {
        $plan = Get-ArcLabPlan $config @($existing) -IncludeWave
        $ex1 = Import-PowerShellDataFile "$PSScriptRoot\..\ex1\NestedLab.config.psd1"
        $plan.CreateNat | Should Be $false
        $plan.Gateway | Should Be $ex1.Network.Gateway
        $plan.Switch | Should Be $ex1.Network.SwitchName
        foreach ($ip in $plan.Guests.IP) {
            $ip | Should Match '^192\.168\.0\.'
            ($ip -in $ex1.VirtualMachines.IPAddress) | Should Be $false
        }
    }
    It 'targets only the excluded guest while retaining the existing DC and WSUS addresses' {
        $plan = Get-ArcLabPlan $config @($existing) -ExcludedOnly
        ($plan.Guests.Name -join ',') | Should Be 'LAB-W16-03'
        $plan.Guests[0].IP | Should Be '192.168.0.183'
        $plan.DNS | Should Be '192.168.0.171'
        $plan.WsusIP | Should Be '192.168.0.172'
        { Get-ArcLabPlan $config @() -ExcludedOnly } | Should Throw
        { Get-ArcLabPlan $config @($existing) -IncludeWave -ExcludedOnly } | Should Throw
    }
    It 'rejects Arc installation and rollout in excluded-only mode before contacting Azure' {
        foreach ($step in 'Agent','Wave') {
            { & "$PSScriptRoot\Invoke-ArcLabRemote.ps1" -Step $step -ExcludedOnly -AzureCli 'UnusedAz' } | Should Throw 'Use -ExcludedOnly'
        }
    }
    It 'rejects conflicting NATs and foreign or rewired machines' {
        { Get-ArcLabPlan $config @($existing,$existing) } | Should Throw
        { Get-ArcLabPlan $config @(@{ Active = $true; InternalIPInterfaceAddressPrefix = '172.22.0.0/24' }) } | Should Throw
        $plan = Get-ArcLabPlan $config @($existing)
        $guest = $plan.Guests[0]
        $vm = @{ Name = $guest.Name; Generation = 2; NetworkAdapters = @(@{SwitchName='InternalNAT'}) }
        { Assert-ArcLabVM $vm $guest $plan } | Should Throw
        $vm.Notes = "CSC-ArcLab/ex2 $($guest.IP)"
        { Assert-ArcLabVM $vm $guest $plan } | Should Not Throw
        $vm.NetworkAdapters[0].SwitchName = 'External'
        { Assert-ArcLabVM $vm $guest $plan } | Should Throw
    }
}
Describe 'Arc and patching evidence' {
    It 'distinguishes connected agents, version readiness and correct resource identity' {
        $a = @{ status='Connected'; version='1.62.0.1'; location=$config.Region
            resourceId="/subscriptions/$($config.Subscription)/resourceGroups/$($config.ResourceGroup)/providers/Microsoft.HybridCompute/machines/LAB-W16-01" }
        { Assert-ArcAgent $a $config LAB-W16-01 } | Should Not Throw
        { Assert-ArcAgent $a $config LAB-W16-02 } | Should Throw
        $a.version = '1.9.0.0'
        { Assert-ArcAgent $a $config LAB-W16-01 } | Should Throw
        $a.version = '1.65.0'
        $a.status = 'Disconnected'
        { Assert-ArcAgent $a $config LAB-W16-01 } | Should Throw
    }
    It 'never treats missing licensing evidence as proof of no entitlement' {
        { Get-EsuObservation $null } | Should Throw
        $p = @{ esuEligibility = 'Eligible' }
        (Get-EsuObservation $p).N05 | Should Be 'INCONCLUSIVE'
        $p.licenseAssignmentState = 'NotAssigned'
        (Get-EsuObservation $p).N05 | Should Be 'PASS'
        $p.licenseAssignmentState = 'Assigned'
        (Get-EsuObservation $p).N05 | Should Be 'NOT_APPLICABLE'
        $p.licenseAssignmentState = 'NotAssigned'
        $p.esuKeyState = 'Active'
        (Get-EsuObservation $p).N05 | Should Be 'NOT_APPLICABLE'
    }
    It 'rejects missing fields, policy drift and automatic installation' {
        $p = @{ WUServer=$config.WsusUrl; WUStatusServer=$config.WsusUrl; UseWUServer=1; AUOptions=2; NoAutoUpdate=0; NoAutoRebootWithLoggedOnUsers=1 }
        $before = $p | ConvertTo-Json | ConvertFrom-Json
        { Assert-WsusPolicy $p $config.WsusUrl $before } | Should Not Throw
        $before.UseWUServer = 0
        { Assert-WsusPolicy $p $config.WsusUrl $before } | Should Throw
        $p.AUOptions = 4
        { Assert-WsusPolicy $p $config.WsusUrl } | Should Throw
        $p.AUOptions = 2
        $p.Remove('NoAutoUpdate')
        { Assert-WsusPolicy $p $config.WsusUrl } | Should Throw
    }
    It 'persists distinct pending, completed and failed results and propagates errors' {
        $dir = (Get-Item TestDrive:\).FullName
        Invoke-ArcCheck $dir lab setup { @{ Pending = $true } }
        Invoke-ArcCheck $dir lab sync { @{ Count = 1 } }
        { Invoke-ArcCheck $dir lab failed { throw 'test failure' } } | Should Throw
        $records = @(Get-ChildItem $dir -Filter '*.json' | ForEach-Object { Get-Content $_.FullName -Raw | ConvertFrom-Json })
        ($records.Result | Sort-Object) -join ',' | Should Be 'FAIL,PASS,PENDING'
        ($records | Where-Object Result -eq FAIL).Detail | Should Match 'test failure'
    }
}
Describe 'Datacenter conversion and activation' {
    It 'converts only Server 2016 Datacenter evaluation members and is idempotent' {
        $s = @{ Edition = 'ServerDatacenterEval'; Build = '14393'; DomainRole = 3; Targets = @('ServerDatacenter') }
        Get-ArcEditionAction $s | Should Be 'Convert'
        $s.Edition = 'ServerDatacenter'
        Get-ArcEditionAction $s | Should Be 'None'
        $s.Edition = 'ServerStandardEval'
        { Get-ArcEditionAction $s } | Should Throw 'Unsupported edition'
    }
    Context 'Private Windows activation on m2' {
        # Run the same self-contained script text as PowerShell Direct, with no live licensing provider.
        $activate = [scriptblock]::Create(${function:Invoke-ArcWindowsActivation}.ToString())
        $dummy = ConvertTo-SecureString (('00000-' * 4) + '00000') -AsPlainText -Force
        function Get-CimInstance {
            param($ClassName,$Filter)
            switch ($ClassName) {
                'Win32_OperatingSystem' { @{ CSName = 'LAB-W16-01'; BuildNumber = '14393'; OperatingSystemSKU = $sku } }
                'SoftwareLicensingProduct' { $testProduct }
                'SoftwareLicensingService' { @{ Name = 'Test service' } }
                default { throw "Unexpected CIM class $ClassName" }
            }
        }
        function Invoke-CimMethod {
            param($InputObject,$MethodName,$Arguments)
            [void]$methods.Add($MethodName)
            if ($MethodName -eq 'InstallProductKey') {
                $testProduct.PartialProductKey = $Arguments.ProductKey.Split('-')[-1]
                $testProduct.ProductKeyChannel = 'Retail'
            }
            if ($MethodName -eq 'Activate' -and $licensed) { $testProduct.LicenseStatus = 1 }
            @{ ReturnValue = 0 }
        }
        BeforeEach {
            $sku = 8
            $licensed = $false
            $testProduct = @{ LicenseStatus = 5; ProductKeyChannel = 'Volume:GVLK' }
            $methods = New-Object System.Collections.ArrayList
            Mock Test-Path { $false } -ParameterFilter { $Path -like '*\RebootPending' }
        }
        It 'does not install a key during preflight or replace a license activated before the second check' {
            (& $activate LAB-W16-01).LicenseStatus | Should Be 5
            $testProduct.LicenseStatus = 1
            (& $activate LAB-W16-01 $dummy).LicenseStatus | Should Be 1
            $methods.Count | Should Be 0
        }
        It 'rejects an unexpected guest, an evaluation SKU or an invalid entry before installation' {
            { & $activate LAB-W16-03 $dummy } | Should Throw 'Expected LAB-W16-03'
            $sku = 80
            { & $activate LAB-W16-01 $dummy } | Should Throw 'non-evaluation'
            $sku = 8
            { & $activate LAB-W16-01 (ConvertTo-SecureString 'invalid' -AsPlainText -Force) } | Should Throw 'five groups'
            $methods.Count | Should Be 0
        }
        It 'does not treat a successful method return as proof of activation' {
            { & $activate LAB-W16-01 $dummy } | Should Throw 'Retail activation not confirmed'
            @($methods | Where-Object { $_ -eq 'Activate' }).Count | Should Be 1
        }
        It 'returns verified retail status without returning key material' {
            $licensed = $true
            $state = & $activate LAB-W16-01 $dummy
            $state.LicenseStatus | Should Be 1
            $state.Channel | Should Be 'Retail'
            ($state | ConvertTo-Json) | Should Not Match '00000'
        }
    }
    It 'refuses domain controllers, other builds and a missing DISM target' {
        $s = @{ Edition = 'ServerDatacenterEval'; Build = '14393'; DomainRole = 5; Targets = @('ServerDatacenter') }
        { Get-ArcEditionAction $s } | Should Throw 'domain controller'
        $s.DomainRole = 3
        $s.Build = '17763'
        { Get-ArcEditionAction $s } | Should Throw 'build 14393'
        $s.Build = '14393'
        $s.Targets = @()
        { Get-ArcEditionAction $s } | Should Throw 'target edition'
    }
    It 'stops before DISM on the incomplete refresh image or pending servicing, but verifies converted guests' {
        $s = @{ Edition = 'ServerDatacenterEval'; Build = '14393'; UBR = 693; DomainRole = 3; Targets = @('ServerDatacenter')
            EditionLicensePresent = $false; RebootPending = $false }
        { Get-ArcEditionAction $s } | Should Throw 'Datacenter license text'
        $s.EditionLicensePresent = $true
        Get-ArcEditionAction $s | Should Be 'Convert'
        $s.RebootPending = $true
        { Get-ArcEditionAction $s } | Should Throw 'Servicing is pending'
        $s.RebootPending = $false
        $s.EditionLicensePresent = $false
        $s.Edition = 'ServerDatacenter'
        Get-ArcEditionAction $s | Should Be 'None'
    }
    It 'requires a named guest for Edition before contacting Azure' {
        { & "$PSScriptRoot\Invoke-ArcLabRemote.ps1" -Step Edition -AzureCli 'UnusedAz' } | Should Throw 'Use -GuestName'
        { & "$PSScriptRoot\Invoke-ArcLabRemote.ps1" -Step Edition -GuestName LAB-W16-02 -AzureCli 'UnusedAz' } | Should Throw 'LAB-W16-02'
        { & "$PSScriptRoot\Invoke-ArcLabRemote.ps1" -Step Report -GuestName LAB-W16-01 -AzureCli 'UnusedAz' } | Should Throw 'Use -GuestName'
    }
}
