#Requires -Version 5.1
Import-Module "$PSScriptRoot\Ex3Arc.psm1" -Force
$config = Import-PowerShellDataFile "$PSScriptRoot\Ex3Arc.psd1"

Describe 'Ex3 network and VM placement guards' {
    $sharedNat = @{ Active = $true; Name = 'InternalNAT'; InternalIPInterfaceAddressPrefix = '192.168.0.0/24' }
    $designNat = @{ Active = $true; Name = 'CSC-LAB-NAT'; InternalIPInterfaceAddressPrefix = '10.77.0.0/24' }

    It 'resolves LAB-W16-02, DC, and WSUS addresses on shared or design NATs' {
        $shared = Get-Ex3NetworkPlan $config @($sharedNat)
        $shared.Switch | Should Be 'InternalNAT'
        $shared.GuestName | Should Be 'LAB-W16-02'
        $shared.GuestIP | Should Be '192.168.0.182'
        $shared.DcIP | Should Be '192.168.0.171'
        $shared.WsusIP | Should Be '192.168.0.172'

        $design = Get-Ex3NetworkPlan $config @($designNat)
        $design.Switch | Should Be 'LAB-NAT'
        $design.GuestIP | Should Be '10.77.0.32'
        $design.DcIP | Should Be '10.77.0.10'
        $design.WsusIP | Should Be '10.77.0.20'
    }

    It 'rejects missing, multiple, inactive, or foreign NATs and invalid guest VMs' {
        { Get-Ex3NetworkPlan $config @() } | Should Throw 'none found'
        { Get-Ex3NetworkPlan $config @($sharedNat, $designNat) } | Should Throw 'Multiple WinNAT'
        { Get-Ex3NetworkPlan $config @(@{ Active = $false; Name = 'InternalNAT'; InternalIPInterfaceAddressPrefix = '192.168.0.0/24' }) } | Should Throw 'Inactive'
        { Get-Ex3NetworkPlan $config @(@{ Active = $true; Name = 'Other'; InternalIPInterfaceAddressPrefix = '172.20.0.0/24' }) } | Should Throw 'Unexpected WinNAT'

        $plan = Get-Ex3NetworkPlan $config @($sharedNat)
        $vm = @{ Name = 'LAB-W16-02'; Notes = 'CSC-ArcLab/ex2 192.168.0.182'; Generation = 2; State = 'Running'; NetworkAdapters = @(@{ SwitchName = 'InternalNAT' }) }
        { Assert-Ex3GuestVM $vm $plan } | Should Not Throw
        $vm.State = 'Off'
        { Assert-Ex3GuestVM $vm $plan } | Should Throw 'Off'
        $vm.State = 'Running'
        $vm.NetworkAdapters[0].SwitchName = 'External'
        { Assert-Ex3GuestVM $vm $plan } | Should Throw 'attached exclusively'
    }
}

Describe 'Edition conversion and ESU eligibility guards' {
    It 'converts ServerDatacenterEval on 14393.693 when volume license text is staged and is idempotent on SKU 8' {
        $s = @{
            Edition = 'ServerDatacenterEval'; Build = '14393'; UBR = 693; SKU = 80; DomainRole = 3
            Targets = @('ServerDatacenter'); EditionLicensePresent = $false; VolumeLicenseStaged = $true; RebootPending = $false
        }
        Get-Ex3EditionAction $s | Should Be 'Convert'
        $s.VolumeLicenseStaged = $false
        { Get-Ex3EditionAction $s } | Should Throw 'Missing Datacenter license payload'

        $s.Edition = 'ServerDatacenter'
        $s.SKU = 8
        Get-Ex3EditionAction $s | Should Be 'None'
    }

    It 'refuses domain controllers, pending reboots, wrong builds, and invalid SKUs' {
        $s = @{
            Edition = 'ServerDatacenterEval'; Build = '14393'; UBR = 693; SKU = 80; DomainRole = 5
            Targets = @('ServerDatacenter'); EditionLicensePresent = $true; VolumeLicenseStaged = $true; RebootPending = $false
        }
        { Get-Ex3EditionAction $s } | Should Throw 'domain controller'
        $s.DomainRole = 3
        $s.RebootPending = $true
        { Get-Ex3EditionAction $s } | Should Throw 'restart is pending'
        $s.RebootPending = $false
        $s.Build = '20348'
        { Get-Ex3EditionAction $s } | Should Throw 'build 14393'
    }

    It 'enforces ESU Eligible + Datacenter serverType in ARM observations' {
        $ineligible = @{ esuEligibility = 'Ineligible'; serverType = 'Unknown'; licenseAssignmentState = 'NotAssigned' }
        (Get-Ex3EsuObservation $ineligible).Eligibility | Should Be 'Ineligible'
        { Get-Ex3EsuObservation $ineligible -RequireEligible } | Should Throw 'not ESU-eligible'

        $eligible = @{ esuEligibility = 'Eligible'; serverType = 'Datacenter'; licenseAssignmentState = 'NotAssigned' }
        $obs = Get-Ex3EsuObservation $eligible -RequireEligible
        $obs.Eligibility | Should Be 'Eligible'
        $obs.ServerType | Should Be 'Datacenter'
        $obs.Assignment | Should Be 'NotAssigned'
    }
}

Describe 'Arc onboarding, WSUS drift, and evidence helpers' {
    It 'handles fresh onboarding, idempotent Connected state, and foreign registration protection' {
        Get-Ex3OnboardingAction $null $config | Should Be 'Connect'
        $disconnected = @{ status = 'Disconnected'; resourceId = ''; subscriptionId = '' }
        Get-Ex3OnboardingAction $disconnected $config | Should Be 'Connect'

        $connected = @{
            status = 'Connected'
            resourceId = "/subscriptions/$($config.Subscription)/resourceGroups/$($config.ResourceGroup)/providers/Microsoft.HybridCompute/machines/LAB-W16-02"
            location = $config.Region
            tenantId = $config.TenantId
            version = '1.71.03627.3635'
        }
        Get-Ex3OnboardingAction $connected $config | Should Be 'None'

        $connected.version = '1.60.0.0'
        { Get-Ex3OnboardingAction $connected $config } | Should Throw '1.62'

        $foreign = @{ status = 'Disconnected'; resourceId = '/subscriptions/other/resourceGroups/rg/providers/Microsoft.HybridCompute/machines/LAB-W16-02' }
        { Get-Ex3OnboardingAction $foreign $config } | Should Throw 'Existing Arc identity'
    }

    It 'formats Arc tags deterministically and validates WSUS policy without drift' {
        (Format-Ex3TagArgument $config.Tags) | Should Be 'City=Taiwan,CountryOrRegion=China,Customer=CSC,Datacenter=CSC,StateOrDistrict=Taibei'
        { Format-Ex3TagArgument @{ Bad = 'has space' } } | Should Throw 'Invalid tag'

        $pol = @{ WUServer = $config.WsusUrl; WUStatusServer = $config.WsusUrl; UseWUServer = 1; AUOptions = 2; NoAutoUpdate = 0; NoAutoRebootWithLoggedOnUsers = 1 }
        $snap = $pol | ConvertTo-Json | ConvertFrom-Json
        { Assert-Ex3WsusPolicy $pol $config.WsusUrl $snap } | Should Not Throw
        $pol.AUOptions = 4
        { Assert-Ex3WsusPolicy $pol $config.WsusUrl $snap } | Should Throw 'Invalid WSUS policy'

        $cfgTest = Join-Path (Get-Item TestDrive:\).FullName 'azcmagent-nobom.json'
        Write-Ex3BomFreeJson $cfgTest @{ 'no-color' = $true }
        $bytes = [IO.File]::ReadAllBytes($cfgTest)
        $bytes[0] | Should Be ([byte][char]'{')
        ([Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json).'no-color' | Should Be $true
    }

    It 'validates remote runner switches before invoking Azure CLI and records evidence files' {
        { & "$PSScriptRoot\Invoke-Ex3ArcRemote.ps1" -Step Verify -AllowIneligible -AzureCli 'UnusedAz' } | Should Throw '-AllowIneligible'
        { & "$PSScriptRoot\Invoke-Ex3ArcRemote.ps1" -Step Preflight -StartHost -AzureCli 'UnusedAz' } | Should Throw '-StartHost'

        $dir = (Get-Item TestDrive:\).FullName
        Invoke-Ex3Check $dir 'LAB-W16-02' 'Preflight' { @{ Ok = $true } }
        Invoke-Ex3Check $dir 'LAB-W16-02' 'Connect' { @{ Pending = $true } }
        { Invoke-Ex3Check $dir 'LAB-W16-02' 'Broken' { throw 'simulated failure' } } | Should Throw 'simulated failure'
        $results = @(Get-ChildItem $dir -Filter '*.json' | ForEach-Object { (Get-Content $_.FullName -Raw | ConvertFrom-Json).Result } | Sort-Object)
        ($results -join ',') | Should Be 'FAIL,PASS,PENDING'
    }

    Context 'Private Windows activation helper for LAB-W16-02' {
        $act = [scriptblock]::Create(${function:Invoke-Ex3WindowsActivation}.ToString())
        $dummy = ConvertTo-SecureString (('00000-' * 4) + '00000') -AsPlainText -Force
        function Get-CimInstance {
            param($ClassName, $Filter)
            switch ($ClassName) {
                'Win32_OperatingSystem' { @{ CSName = 'LAB-W16-02'; BuildNumber = '14393'; OperatingSystemSKU = $sku } }
                'SoftwareLicensingProduct' { $testLic }
                'SoftwareLicensingService' { @{ Name = 'Spp' } }
            }
        }
        function Invoke-CimMethod {
            param($InputObject, $MethodName, $Arguments)
            [void]$calls.Add($MethodName)
            if ($MethodName -eq 'InstallProductKey') {
                $testLic.PartialProductKey = $Arguments.ProductKey.Split('-')[-1]
                $testLic.ProductKeyChannel = 'Retail'
            }
            if ($MethodName -eq 'Activate' -and $shouldActivate) { $testLic.LicenseStatus = 1 }
            @{ ReturnValue = 0 }
        }
        BeforeEach {
            $sku = 8
            $shouldActivate = $true
            $testLic = @{ LicenseStatus = 5; ProductKeyChannel = 'Volume:GVLK' }
            $calls = New-Object System.Collections.ArrayList
            Mock Test-Path { $false } -ParameterFilter { $Path -like '*\RebootPending' }
        }
        It 'skips already-licensed LAB-W16-02 and confirms retail activation without leaking keys' {
            $res = & $act 'LAB-W16-02' $dummy
            $res.LicenseStatus | Should Be 1
            $res.Channel | Should Be 'Retail'
            ($res | ConvertTo-Json) | Should Not Match '00000'

            $calls.Clear()
            (& $act 'LAB-W16-02' $dummy).LicenseStatus | Should Be 1
            $calls.Count | Should Be 0
        }
    }
}
