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
