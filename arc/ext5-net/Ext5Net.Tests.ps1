#Requires -Version 5.1
Import-Module "$PSScriptRoot\Ext5Net.psm1" -Force
$config = Import-PowerShellDataFile "$PSScriptRoot\Ext5Net.psd1"

function New-TestAcl {
    param([string]$Action, [string]$Remote, [string]$Port = 'ANY', [string]$Protocol = 'ANY', [int]$Weight, [string]$Direction = 'Outbound', [bool]$Stateful = $false)
    [pscustomobject]@{
        Direction = $Direction; Action = $Action; LocalIPAddress = 'ANY'; RemoteIPAddress = $Remote; LocalPort = 'ANY'
        RemotePort = $Port; Protocol = $Protocol; Weight = $Weight; Stateful = $Stateful; IdleSessionTimeout = 0; IsolationID = 0
    }
}

function ConvertTo-TestAclSet {
    param([object[]]$Adds)
    @($Adds | ForEach-Object { New-TestAcl $_.Action $_.RemoteIPAddress $_.RemotePort $_.Protocol $_.Weight })
}

$t0 = [datetime]::new(2026, 12, 30, 0, 0, 0, [DateTimeKind]::Utc)
$cache = @{
    'login.microsoftonline.com' = @{ '20.190.163.20' = $t0.ToString('o'); '40.126.35.1' = $t0.ToString('o') }
    'login.windows.net' = @{ '20.190.160.2' = $t0.ToString('o') }
    'login.microsoft.com' = @{ '52.1.2.3' = $t0.ToString('o') }
    'www.microsoft.com' = @{ '104.83.197.169' = $t0.ToString('o') }
    'management.azure.com' = @{ '4.150.240.10' = $t0.ToString('o') }
    'download.microsoft.com' = @{ '204.79.197.219' = $t0.ToString('o'); '23.200.181.207' = $t0.ToString('o') }
}

Describe 'Ext5 address helpers' {
    It 'canonicalises IPv4/IPv6 prefixes and rejects host bits or junk' {
        ConvertTo-Ext5Cidr '104.83.197.169' | Should Be '104.83.197.169/32'
        ConvertTo-Ext5Cidr '0.0.0.0/0' | Should Be '0.0.0.0/0'
        ConvertTo-Ext5Cidr '::/0' | Should Be '::/0'
        ConvertTo-Ext5Cidr 'fe80::/10' | Should Be 'fe80::/10'
        ConvertTo-Ext5Cidr ' 224.0.0.0/4 ' | Should Be '224.0.0.0/4'
        { ConvertTo-Ext5Cidr '192.168.0.1/24' } | Should Throw 'host bits'
        { ConvertTo-Ext5Cidr '10.0.0.0/33' } | Should Throw 'prefix length'
        { ConvertTo-Ext5Cidr 'login.microsoftonline.com' } | Should Throw 'Invalid IP'
    }

    It 'tests IPv4 containment against the published Entra ranges' {
        Test-Ext5IPv4InCidr '20.190.163.20' '20.190.128.0/18' | Should Be $true
        Test-Ext5IPv4InCidr '20.190.192.1' '20.190.128.0/18' | Should Be $false
        Test-Ext5IPv4InCidr '40.126.63.255' '40.126.0.0/18' | Should Be $true
        Test-Ext5IPv4InCidr '40.126.64.0' '40.126.0.0/18' | Should Be $false
        Test-Ext5IPv4InCidr '1.2.3.4' '0.0.0.0/0' | Should Be $true
        Test-Ext5IPv4InCidr 'fe80::1' '0.0.0.0/0' | Should Be $false
    }
}

Describe 'Ext5 FQDN object cache' {
    It 'accumulates rotating CDN addresses, ages them out after the retention window and caps per FQDN' {
        $c1 = Update-Ext5FqdnCache @{} @{ 'download.microsoft.com' = @('204.79.197.219') } $t0 24 32
        $c2 = Update-Ext5FqdnCache $c1 @{ 'download.microsoft.com' = @('23.200.181.207') } $t0.AddHours(1) 24 32
        @($c2['download.microsoft.com'].Keys | Sort-Object) -join ',' | Should Be '204.79.197.219,23.200.181.207'
        $c3 = Update-Ext5FqdnCache $c2 @{} $t0.AddHours(24.5) 24 32
        @($c3['download.microsoft.com'].Keys) -join ',' | Should Be '23.200.181.207'
        $c4 = Update-Ext5FqdnCache $c3 @{} $t0.AddHours(26) 24 32
        $c4.ContainsKey('download.microsoft.com') | Should Be $false

        $many = Update-Ext5FqdnCache @{} @{ 'x' = @('1.1.1.1', '1.1.1.2', '1.1.1.3') } $t0 24 2
        @($many['x'].Keys).Count | Should Be 2
        $newer = Update-Ext5FqdnCache $many @{ 'x' = @('9.9.9.9') } $t0.AddMinutes(5) 24 2
        @($newer['x'].Keys) -contains '9.9.9.9' | Should Be $true
        @($newer['x'].Keys).Count | Should Be 2
    }

    It 'survives a JSON round trip of the state file and rejects resolver junk' {
        $json = ConvertTo-Ext5Hashtable ((Update-Ext5FqdnCache @{} @{ 'www.microsoft.com' = @('104.83.197.169') } $t0 24 32) | ConvertTo-Json -Depth 5 | ConvertFrom-Json)
        $again = Update-Ext5FqdnCache $json @{} $t0.AddHours(1) 24 32
        @($again['www.microsoft.com'].Keys) -join ',' | Should Be '104.83.197.169'
        { Update-Ext5FqdnCache @{} @{ 'a' = @('not-an-ip') } $t0 24 32 } | Should Throw 'invalid IPv4'
        { Update-Ext5FqdnCache @{} @{ 'a' = @('fe80::1') } $t0 24 32 } | Should Throw 'invalid IPv4'
    }
}

Describe 'Ext5 ESU-only rule plan' {
    $closed = @(Get-Ext5RulePlan $config $cache $false)
    $open = @(Get-Ext5RulePlan $config $cache $true)

    It 'builds Group A, B, infrastructure and deny-all rules while Group C is closed' {
        $closed | Where-Object Group -eq 'C' | Should BeNullOrEmpty
        @($closed | Where-Object Group -eq 'B').Count | Should Be 5
        ($closed | Where-Object { $_.Group -eq 'B' -and $_.RemoteIPAddress -eq '172.16.0.4/32' }).RemotePort | Should Be '443'
        @($closed | Where-Object Group -eq 'I').Count | Should Be 5
        $deny = @($closed | Where-Object Action -eq 'Deny')
        @($deny | ForEach-Object RemoteIPAddress) -join ',' | Should Be '0.0.0.0/0,::/0'
        @($deny | Where-Object { $_.RemotePort -ne 'ANY' -or $_.Protocol -ne 'ANY' }).Count | Should Be 0
        @($closed | Where-Object { $_.RemoteIPAddress -eq '4.150.240.10/32' }).Count | Should Be 0
    }

    It 'uses Entra ranges for the login endpoints and only adds /32 for addresses outside them' {
        $entra = @($closed | Where-Object { $config.EntraRanges -contains $_.RemoteIPAddress })
        $entra.Count | Should Be 4
        @($entra[0].Sources).Count | Should Be 3
        @($closed | Where-Object { $_.RemoteIPAddress -in '20.190.163.20/32', '40.126.35.1/32', '20.190.160.2/32' }).Count | Should Be 0
        ($closed | Where-Object RemoteIPAddress -eq '52.1.2.3/32').Sources | Should Be 'A3:login.microsoft.com'
    }

    It 'opens the pkiops FQDN object on TCP 80 and 443' {
        @($closed | Where-Object RemoteIPAddress -eq '104.83.197.169/32' | ForEach-Object RemotePort | Sort-Object) -join ',' | Should Be '443,80'
    }

    It 'adds every cached Group C address on TCP 443 only when the maintenance window is open' {
        $c = @($open | Where-Object Group -eq 'C')
        @($c | ForEach-Object RemoteIPAddress | Sort-Object) -join ',' | Should Be '204.79.197.219/32,23.200.181.207/32,4.150.240.10/32'
        @($c | Where-Object { $_.RemotePort -ne '443' -or $_.Protocol -ne 'TCP' }).Count | Should Be 0
        $open.Count | Should Be ($closed.Count + 3)
    }

    It 'enforces the per-VM rule cap' {
        $small = $config.Clone()
        $small.MaxRulesPerVm = 5
        { Get-Ext5RulePlan $small $cache $false } | Should Throw 'limit 5'
    }
}

Describe 'Ext5 ACL reconciliation' {
    $plan = @(Get-Ext5RulePlan $config $cache $false)
    $fresh = Get-Ext5AclChange -Desired $plan -Current @() -Owned @() -Weights $config.Weights

    It 'adds all allows before the deny-all rules and keeps allows above denies' {
        $fresh.Add.Count | Should Be $plan.Count
        $fresh.Remove.Count | Should Be 0
        @($fresh.Add | Select-Object -Last 2 | ForEach-Object Action) -join ',' | Should Be 'Deny,Deny'
        @($fresh.Add | Where-Object Action -eq 'Deny' | ForEach-Object Weight) -join ',' | Should Be '1,2'
        ($fresh.Add | Where-Object Action -eq 'Allow' | Measure-Object Weight -Minimum).Minimum | Should Be 100
        @($fresh.Add | Group-Object Weight | Where-Object Count -gt 1).Count | Should Be 0
    }

    It 'is idempotent once the plan is applied' {
        $again = Get-Ext5AclChange -Desired $plan -Current (ConvertTo-TestAclSet $fresh.Add) -Owned @($plan.Key) -Weights $config.Weights
        $again.Add.Count | Should Be 0
        $again.Remove.Count | Should Be 0
        $again.Foreign.Count | Should Be 0
        $again.Keep.Count | Should Be $plan.Count
    }

    It 'removes stale owned rules (deny first), dedupes and leaves foreign rules alone' {
        $current = @(ConvertTo-TestAclSet $fresh.Add) + @(
            New-TestAcl Allow '8.8.8.8/32' '443' 'TCP' 5000
            New-TestAcl Allow '9.9.9.9/32' '443' 'TCP' 5001
            New-TestAcl Allow '104.83.197.169/32' '80' 'TCP' 5002
            New-TestAcl Deny '10.0.0.0/8' 'ANY' 'ANY' 50
            New-TestAcl Allow '1.1.1.1/32' 'ANY' 'ANY' 20000
            New-TestAcl Allow '2.2.2.2/32' 'ANY' 'ANY' 6000 -Stateful $true
            New-TestAcl Allow '3.3.3.3/32' 'ANY' 'ANY' 6001 -Direction Inbound
        )
        $owned = @($plan.Key) + 'Allow|8.8.8.8/32|443|TCP' + 'Deny|10.0.0.0/8|ANY|ANY'
        $c = Get-Ext5AclChange -Desired $plan -Current $current -Owned $owned -Weights $config.Weights
        $c.Add.Count | Should Be 0
        @($c.Remove | ForEach-Object { "$($_.Action):$($_.Weight)" }) -join ',' | Should Be 'Deny:50,Allow:5000,Allow:5002'
        @($c.Foreign | ForEach-Object RemoteIPAddress | Sort-Object) -join ',' | Should Be '1.1.1.1/32,2.2.2.2/32,3.3.3.3/32,9.9.9.9/32'

        $rb = Get-Ext5AclChange -Desired @() -Current $current -Owned $owned -Weights $config.Weights -IncludeUnowned
        $rb.Remove[0].Action | Should Be 'Deny'
        @($rb.Remove).Count | Should Be ($current.Count - 3)
        @($rb.Foreign | ForEach-Object RemoteIPAddress | Sort-Object) -join ',' | Should Be '1.1.1.1/32,2.2.2.2/32,3.3.3.3/32'
    }

    It 'allocates free weights around existing rules and fails when a band is exhausted' {
        $current = @(New-TestAcl Allow '1.1.1.1/32' 'ANY' 'ANY' 100 -Stateful $true; New-TestAcl Deny '5.5.5.5/32' 'ANY' 'ANY' 1 -Stateful $true)
        $c = Get-Ext5AclChange -Desired $plan -Current $current -Owned @() -Weights $config.Weights
        ($c.Add | Where-Object Action -eq 'Allow' | Measure-Object Weight -Minimum).Minimum | Should Be 101
        @($c.Add | Where-Object Action -eq 'Deny' | ForEach-Object Weight) -join ',' | Should Be '2,3'
        { Get-Ext5AclChange -Desired $plan -Current @() -Owned @() -Weights @{ Allow = @(100, 101); Deny = @(1, 99) } } | Should Throw 'No free Allow weight'
    }

    It 'recognises only stateless outbound rules inside a managed band as managed shape' {
        Test-Ext5ManagedShape (New-TestAcl Allow '1.1.1.1/32' '443' 'TCP' 100) $config.Weights | Should Be $true
        Test-Ext5ManagedShape (New-TestAcl Deny '0.0.0.0/0' 'ANY' 'ANY' 100) $config.Weights | Should Be $false
        Test-Ext5ManagedShape (New-TestAcl Allow '1.1.1.1/32' '443' 'TCP' 10000) $config.Weights | Should Be $false
        Test-Ext5ManagedShape (New-TestAcl Allow '1.1.1.1/32' '443' 'TCP' 100 -Stateful $true) $config.Weights | Should Be $false
    }
}

Describe 'Ext5 Group C maintenance window' {
    It 'is open only before expiry and reports expired windows' {
        (Get-Ext5GroupCState $null $t0).Open | Should Be $false
        (Get-Ext5GroupCState @{ State = 'Closed' } $t0).Open | Should Be $false
        $w = @{ State = 'Open'; OpenedUtc = $t0.ToString('o'); ExpiresUtc = $t0.AddMinutes(120).ToString('o') }
        (Get-Ext5GroupCState $w $t0.AddMinutes(119)).Open | Should Be $true
        $exp = Get-Ext5GroupCState $w $t0.AddMinutes(120)
        $exp.Open | Should Be $false
        $exp.Expired | Should Be $true
    }
}

Describe 'Ext5 probe expectations' {
    It 'expects everything reachable in baseline mode and the ESU-only matrix once enforced' {
        $base = Get-Ext5ProbeSet $config 'Baseline' $false
        @(@($base.Tcp) + @($base.Http) | Where-Object Expect -ne 'Allow').Count | Should Be 0
        $closed = Get-Ext5ProbeSet $config 'Enforced' $false
        ($closed.Tcp | Where-Object Id -eq 'C-management.azure.com').Expect | Should Be 'Block'
        ($closed.Tcp | Where-Object Id -eq 'X-microsoft-update-bypass-WSUS').Expect | Should Be 'Block'
        ($closed.Tcp | Where-Object Id -eq 'LAN-WSUS-8530').Expect | Should Be 'Allow'
        ($closed.Tcp | Where-Object Id -eq 'B-gbl.his.arc.azure.com').ExpectIP | Should Be '172.16.0.4'
        ($closed.Http | Where-Object Id -eq 'C-arm-metadata-https').Expect | Should Be 'Block'
        ($closed.Http | Where-Object Id -eq 'A-pkiops-cert-http').Expect | Should Be 'Allow'
        $open = Get-Ext5ProbeSet $config 'Enforced' $true
        ($open.Tcp | Where-Object Id -eq 'C-download.microsoft.com').Expect | Should Be 'Allow'
        ($open.Tcp | Where-Object Id -eq 'X-internet-bing').Expect | Should Be 'Block'
    }

    It 'flags unexpected allows/blocks, private endpoint bypass and inconclusive negatives' {
        $exp = @(
            @{ Id = 'a'; Kind = 'tcp'; Expect = 'Allow'; ExpectIP = '' }
            @{ Id = 'b'; Kind = 'tcp'; Expect = 'Block'; ExpectIP = '' }
            @{ Id = 'pe'; Kind = 'tcp'; Expect = 'Allow'; ExpectIP = '172.16.0.4' }
            @{ Id = 'n'; Kind = 'tcp'; Expect = 'Block'; ExpectIP = '' }
        )
        $good = @(
            @{ Id = 'a'; Ok = $true; IPs = @('1.1.1.1') }
            @{ Id = 'b'; Ok = $false; IPs = @('2.2.2.2'); Error = 'timeout' }
            @{ Id = 'pe'; Ok = $true; IPs = @('172.16.0.4') }
            @{ Id = 'n'; Ok = $false; IPs = @('3.3.3.3') }
        )
        @(Test-Ext5ProbeResult $exp $good).Count | Should Be 0
        $bad = @(
            @{ Id = 'a'; Ok = $false; IPs = @('1.1.1.1'); Error = 'timeout' }
            @{ Id = 'b'; Ok = $true; IPs = @('2.2.2.2') }
            @{ Id = 'pe'; Ok = $true; IPs = @('150.171.110.105') }
            @{ Id = 'n'; Ok = $false; IPs = @(); Error = 'dns' }
        )
        $f = @(Test-Ext5ProbeResult $exp $bad)
        $f.Count | Should Be 4
        ($f -join '|') | Should Match 'a: unexpectedly blocked'
        ($f -join '|') | Should Match 'b: unexpectedly reachable'
        ($f -join '|') | Should Match 'pe: resolved .150\.171\.110\.105. instead of private endpoint'
        ($f -join '|') | Should Match 'n: inconclusive'
        @(Test-Ext5ProbeResult $exp @()).Count | Should Be 4
    }
}

Describe 'Ext5 azcmagent check parsing' {
    $lines = @(
        'ENDPOINT CHECK',
        'USE CASE  |ENDPOINT                                                 |REACHABLE |PRIVATE |TLS     |PROXY',
        'core      |https://agentserviceapi.guestconfiguration.azure.com     |true      |true    |TLS 1.2 |not used',
        'core      |https://gbl.his.arc.azure.com                            |true      |true    |TLS 1.2 |not used',
        'core      |https://login.microsoftonline.com                        |true      |false   |TLS 1.2 |not used',
        'core      |https://management.azure.com                             |false     |false   |        |not used',
        'core      |https://pas.windows.net                                  |true      |false   |TLS 1.2 |not used',
        'core      |https://sea.his.arc.azure.com                            |true      |true    |TLS 1.2 |not used',
        'core      |https://southeastasia-gas.guestconfiguration.azure.com   |true      |true    |TLS 1.2 |not used'
    )
    $rows = @(ConvertFrom-Ext5AgentCheck $lines)

    It 'parses endpoint rows and ignores headers' {
        $rows.Count | Should Be 7
        ($rows | Where-Object Host -eq 'management.azure.com').Reachable | Should Be $false
        ($rows | Where-Object Host -eq 'gbl.his.arc.azure.com').Private | Should Be $true
        ($rows | Where-Object Host -eq 'gbl.his.arc.azure.com').Tls | Should Be 'TLS 1.2'
    }

    It 'expects management.azure.com unreachable only while Group C is closed and private Arc endpoints' {
        @(Test-Ext5AgentCheck $rows $config $false).Count | Should Be 0
        (Test-Ext5AgentCheck $rows $config $true) -join '|' | Should Match 'management.azure.com reachable=False'
        $public = @($rows | ForEach-Object { $r = $_.PSObject.Copy(); if ($r.Host -eq 'gbl.his.arc.azure.com') { $r.Private = $false }; $r })
        (Test-Ext5AgentCheck $public $config $false) -join '|' | Should Match 'gbl.his.arc.azure.com is not using the private endpoint'
        (Test-Ext5AgentCheck @() $config $false) -join '|' | Should Match 'no endpoint rows'
    }
}
