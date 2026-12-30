#Requires -Version 5.1
# Dot-sourced by Invoke-Ext5NetHost.ps1 for -Step Preflight and -Step Verify (uses $config, $state, $evidence, $Step).
$ErrorActionPreference = 'Stop'
$runStart = [datetime]::UtcNow
$summary = New-Object Collections.ArrayList
$failed = New-Object Collections.ArrayList
$deployed = [bool]$state.DeployedUtc
$targetIPs = @($config.Targets | ForEach-Object IP)
$peNames = @($config.PrivateEndpoints.Keys | Sort-Object)

$agentBlock = {
    param([string]$Region, [bool]$RunCheck)
    $ErrorActionPreference = 'Stop'
    $exe = "$env:ProgramW6432\AzureConnectedMachineAgent\azcmagent.exe"
    if (-not (Test-Path -LiteralPath $exe)) { throw 'azcmagent.exe is not installed.' }
    $ErrorActionPreference = 'Continue'
    $show = (& $exe show --json 2>$null | Out-String) | ConvertFrom-Json
    $check = @()
    $exit = $null
    $secs = $null
    if ($RunCheck) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $check = @(& $exe check --location $Region --enable-pls-check 2>&1 | ForEach-Object { "$_" })
        $exit = $LASTEXITCODE
        $secs = [int]$sw.Elapsed.TotalSeconds
    }
    @{
        Status = "$($show.status)"; LastHeartbeat = "$($show.lastHeartbeat)"; AgentVersion = "$($show.agentVersion)"
        Esu = "$($show.extendedSecurityUpdates.status)"; EsuExpiry = "$($show.extendedSecurityUpdates.expirationDate)"
        AutoUpgrade = "$($show.agentAutoUpgradeTaskStatus)"; ErrorCode = "$($show.agentErrorCode)"; ErrorDetails = "$($show.agentErrorDetails)"
        Services = @($show.services | Where-Object { $_.serviceName -in 'himds', 'arcproxy', 'extensionservice', 'gcarcservice' } |
            ForEach-Object { "$($_.serviceName)=$($_.status)" })
        Check = $check; CheckExit = $exit; CheckSeconds = $secs
    }
}

$scanBlock = {
    param([string]$Url)
    $ErrorActionPreference = 'Stop'
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    if ((Get-ItemProperty $key).WUServer -ne $Url -or (Get-ItemProperty "$key\AU").UseWUServer -ne 1) {
        throw 'Guest is not configured to use the lab WSUS server.'
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $searcher.ServerSelection = 1
    $found = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    if ($found.ResultCode -ne 2) { throw "WSUS update search failed with ResultCode $($found.ResultCode)." }
    & wuauclt.exe /reportnow
    @{ Computer = $env:COMPUTERNAME; Source = $Url; ResultCode = [int]$found.ResultCode; Applicable = $found.Updates.Count; Seconds = [int]$sw.Elapsed.TotalSeconds }
}

function Test-Ext5AgentShow {
    param($Agent)
    $fail = @()
    if ($Agent.Status -ne 'Connected') { $fail += "agent status '$($Agent.Status)'" }
    if ($Agent.Esu -ne 'Active') { $fail += "local ESU status '$($Agent.Esu)'" }
    if ([version]$Agent.AgentVersion -lt [version]$config.MinAgentVersion) { $fail += "agent $($Agent.AgentVersion) < $($config.MinAgentVersion)" }
    foreach ($svc in 'himds', 'arcproxy', 'extensionservice', 'gcarcservice') {
        if (@($Agent.Services) -notcontains "$svc=running") { $fail += "service $svc not running" }
    }
    $fail
}

function Invoke-Ext5Gate {
    param([string]$Server, [string]$Check, [scriptblock]$Action)
    try { Invoke-Ext5Check $evidence $Server $Check $Action }
    catch { [void]$failed.Add("$Server ${Check}: $($_.Exception.Message)") }
}

if ($Step -eq 'Preflight') {
    Invoke-Ext5Gate $hostName 'Preflight' {
        $fail = @()
        $natMaps = @(Get-NetNatStaticMapping -ErrorAction SilentlyContinue | Where-Object { $targetIPs -contains $_.InternalIPAddress })
        if ($natMaps.Count) { $fail += "WinNAT static mappings expose targets: $(($natMaps | ForEach-Object { "$($_.ExternalPort)->$($_.InternalIPAddress):$($_.InternalPort)" }) -join ', ')" }

        $peTcp = @($peNames | ForEach-Object { @{ Id = "m2-PE-$_"; Kind = 'tcp'; Host = $config.PrivateEndpoints[$_]; Port = 443; Expect = 'Allow'; ExpectIP = '' } })
        $peRes = @(Invoke-Ext5GuestProbe -Tcp $peTcp)
        $fail += @(Test-Ext5ProbeResult $peTcp $peRes)

        $dns = @{}
        foreach ($n in $peNames) {
            $ips = @(Resolve-DnsName -Name $n -Type A -Server $config.DcIP -DnsOnly -QuickTimeout | Where-Object { "$($_.Type)" -eq 'A' } | ForEach-Object IPAddress)
            $dns[$n] = $ips
            if ($ips -notcontains $config.PrivateEndpoints[$n]) { $fail += "Lab DNS resolves $n to '$($ips -join ',')' instead of $($config.PrivateEndpoints[$n])" }
        }

        $res = Resolve-Ext5Fqdn
        $entra = @{}
        foreach ($e in ($config.Allowlist | Where-Object { $_.Ranges -eq 'Entra' })) {
            foreach ($f in $e.Fqdns) {
                $ips = @($res.Observed[$f])
                $outside = @($ips | Where-Object { $ip = $_; -not @($config.EntraRanges | Where-Object { Test-Ext5IPv4InCidr $ip $_ }).Count })
                $entra[$f] = "$($ips.Count) resolved, $($outside.Count) outside published Entra ranges $(if ($outside.Count) { "($($outside -join ','))" })"
                if (-not $ips.Count) { $fail += "$f did not resolve" }
            }
        }

        $acl = @{}
        foreach ($t in $config.Targets) {
            $current = @(Get-VMNetworkAdapterExtendedAcl -VMName $t.Name)
            $c = Get-Ext5AclChange -Desired @() -Current $current -Owned @($state.Owned[$t.Name]) -Weights $config.Weights
            $acl[$t.Name] = "total=$($current.Count) owned=$($c.Remove.Count) foreign=$($c.Foreign.Count)"
            if ($c.Foreign.Count) { $fail += "$($t.Name) has $($c.Foreign.Count) foreign extended ACL(s)" }
            if (-not $deployed -and $current.Count) { $fail += "$($t.Name) has $($current.Count) ACL(s) before deployment" }
        }
        foreach ($n in $config.Unrestricted) {
            if ($allVms.Name -contains $n) {
                $count = @(Get-VMNetworkAdapterExtendedAcl -VMName $n).Count
                $acl[$n] = "total=$count (unrestricted)"
                if ($count) { $fail += "$n must stay unrestricted but has $count extended ACL(s)" }
            }
        }
        if ($fail.Count) { throw ($fail -join '; ') }
        Write-Host "m2 Preflight PASS: NAT mappings=0, PE tcp/443 from m2 $(@($peRes | Where-Object Ok).Count)/$($peRes.Count), lab DNS->PE OK, deployed=$deployed"
        @{ PeFromHost = $peRes; LabDns = $dns; Entra = $entra; Acl = $acl; DnsErrors = $res.Errors; Task = (Get-Ext5TaskStatus) }
    }

    $mode = if ($deployed) { 'Enforced' } else { 'Baseline' }
    $gcOpen = (Get-Ext5GroupCState $state.GroupC ([datetime]::UtcNow)).Open
    $set = Get-Ext5ProbeSet $config $mode $gcOpen
    foreach ($t in $config.Targets) {
        Invoke-Ext5Gate $t.Name 'Preflight' {
            $agent = Invoke-Ext5Guest $t.Name $agentBlock -Arguments @($config.Region, $false)
            $fail = @(Test-Ext5AgentShow $agent)
            $m = Invoke-Ext5ProbeMatrix $t.Name $set.Tcp $set.Http $(if ($deployed) { $state })
            $fail += $m.Failures
            if ($fail.Count) { throw ($fail -join '; ') }
            $ok = @($m.Results | Where-Object Ok).Count
            [void]$summary.Add("$($t.Name) Preflight PASS: $mode probes $ok/$(@($m.Results).Count) reachable, agent $($agent.Status) $($agent.AgentVersion), ESU $($agent.Esu)")
            @{ Mode = $mode; Agent = $agent; Probes = $m.Results; Retried = $m.Retried }
        }
    }
}
else {
    if (-not $deployed) { throw 'The ESU-only allowlist is not deployed; run -Step Deploy first.' }
    $wsusJobs = @{}
    foreach ($t in $config.Targets) {
        $wsusJobs[$t.Name] = Invoke-Command -VMName $t.Name -Credential (Get-Ext5GuestCredential $t.Name) -ScriptBlock $scanBlock -ArgumentList $config.WsusUrl -AsJob
    }

    Invoke-Ext5Gate $hostName 'Verify-Acl' {
        $now = [datetime]::UtcNow
        $plan = Get-Ext5Plan $state $now
        $drift = @{}
        foreach ($t in $config.Targets) {
            $c = Get-Ext5AclChange -Desired $plan.Rules -Current @(Get-VMNetworkAdapterExtendedAcl -VMName $t.Name) -Owned @($state.Owned[$t.Name]) -Weights $config.Weights
            $drift[$t.Name] = "missing=$($c.Add.Count) stale=$($c.Remove.Count) foreign=$($c.Foreign.Count)"
        }
        $apply = Invoke-Ext5Apply $state -Strict
        $task = Get-Ext5TaskStatus
        if (-not $task) { throw 'FQDN refresh scheduled task is not registered.' }
        if ($task.State -notin 'Ready', 'Running' -or $task.LastTaskResult -notin 0, 267009, 267011) {
            throw "FQDN refresh task unhealthy: State=$($task.State) LastTaskResult=$($task.LastTaskResult)"
        }
        if ($task.Interval -ne "PT$($config.Refresh.IntervalMinutes)M" -or $task.Duration) {
            throw "FQDN refresh task repetition is '$($task.Interval)' for '$($task.Duration)' (expected PT$($config.Refresh.IntervalMinutes)M indefinitely)."
        }
        $rules = $apply.Desired.Count
        [void]$summary.Add("m2 ACL PASS: $rules rules/VM ($((Get-Ext5RuleSummary $apply.Desired) -join ' ')) GroupC=$(if ($apply.GroupCOpen) { 'Open' } else { 'Closed' }) drift[$(($drift.Values | Sort-Object -Unique) -join ';')] task LastResult=$($task.LastTaskResult)")
        @{ DriftBeforeRefresh = $drift; Results = $apply.Results; Task = $task; GroupC = $state.GroupC; Cache = $state.FqdnCache }
    }

    $gcOpen = (Get-Ext5GroupCState $state.GroupC ([datetime]::UtcNow)).Open
    $set = Get-Ext5ProbeSet $config 'Enforced' $gcOpen
    $agents = @{}
    foreach ($t in $config.Targets) {
        Invoke-Ext5Gate $t.Name 'Verify-Network' {
            $m = Invoke-Ext5ProbeMatrix $t.Name $set.Tcp $set.Http $state
            $agent = Invoke-Ext5Guest $t.Name $agentBlock -Arguments @($config.Region, $true)
            $agents[$t.Name] = $agent
            $rows = @(ConvertFrom-Ext5AgentCheck $agent.Check)
            $fail = @($m.Failures) + @(Test-Ext5AgentCheck $rows $config $gcOpen) + @(Test-Ext5AgentShow $agent)
            if ($fail.Count) { throw ($fail -join '; ') }
            $allow = @($m.Results | Where-Object Ok).Count
            $mgmt = $rows | Where-Object Host -eq 'management.azure.com' | Select-Object -First 1
            [void]$summary.Add("$($t.Name) network PASS: probes $(@($m.Results).Count) ($allow allowed, $(@($m.Results).Count - $allow) blocked as expected, retried $($m.Retried.Count)); azcmagent check $($rows.Count) rows, private=$(@($rows | Where-Object Private).Count), mgmt reachable=$(if ($mgmt) { $mgmt.Reachable } else { 'n/a' }) ($($agent.CheckSeconds)s)")
            @{
                Probes = $m.Results; Retried = $m.Retried; AgentCheckRows = $rows; AgentCheckExit = $agent.CheckExit; AgentCheckRaw = $agent.Check
                Agent = @{ Status = $agent.Status; Version = $agent.AgentVersion; Esu = $agent.Esu; EsuExpiry = $agent.EsuExpiry; Services = $agent.Services; AutoUpgrade = $agent.AutoUpgrade; LastHeartbeat = $agent.LastHeartbeat }
            }
        }
    }

    # A heartbeat newer than the start of this run proves himds talks to Azure through the private endpoints under the current rule set.
    $deadline = $runStart.AddMinutes([math]::Max($HeartbeatWaitMinutes, 1))
    foreach ($t in $config.Targets) {
        Invoke-Ext5Gate $t.Name 'Verify-Heartbeat' {
            $agent = $agents[$t.Name]
            do {
                if (-not $agent -or -not $agent.LastHeartbeat -or (ConvertTo-Ext5Utc $agent.LastHeartbeat) -le $runStart) {
                    Start-Sleep -Seconds 20
                    $agent = Invoke-Ext5Guest $t.Name $agentBlock -Arguments @($config.Region, $false)
                }
                $hb = if ($agent.LastHeartbeat) { ConvertTo-Ext5Utc $agent.LastHeartbeat } else { [datetime]::MinValue }
            } while ($hb -le $runStart -and [datetime]::UtcNow -lt $deadline)
            if ($hb -le $runStart) { throw "No Azure Arc heartbeat since $($runStart.ToString('o')) (last $($agent.LastHeartbeat))." }
            $fail = @(Test-Ext5AgentShow $agent)
            if ($fail.Count) { throw ($fail -join '; ') }
            [void]$summary.Add("$($t.Name) Arc PASS: $($agent.Status), heartbeat $($agent.LastHeartbeat) (after run start $($runStart.ToString('HH:mm:ss'))Z), ESU $($agent.Esu) until $($agent.EsuExpiry)")
            @{ LastHeartbeat = $agent.LastHeartbeat; RunStartUtc = $runStart.ToString('o'); Status = $agent.Status; Esu = $agent.Esu }
        }
    }

    foreach ($t in $config.Targets) {
        Invoke-Ext5Gate $t.Name 'Verify-WSUS' {
            $job = $wsusJobs[$t.Name]
            if (-not (Wait-Job $job -Timeout 1200)) { Stop-Job $job; throw 'WSUS scan timed out after 20 minutes.' }
            try { $scan = Receive-Job $job -ErrorAction Stop } finally { Remove-Job $job -Force }
            $target = Invoke-Ext5Guest $config.WsusName {
                param($fqdn)
                $ErrorActionPreference = 'Stop'
                $c = (Get-WsusServer).GetComputerTargets() | Where-Object FullDomainName -ieq $fqdn | Select-Object -First 1
                if (-not $c) { throw "WSUS computer target '$fqdn' is not registered." }
                @{ FullDomainName = $c.FullDomainName; LastSyncTime = "$($c.LastSyncTime)"; LastSyncResult = "$($c.LastSyncResult)"; LastReported = "$($c.LastReportedStatusTime)" }
            } -Arguments @("$($t.Name).$($config.Domain)")
            [void]$summary.Add("$($t.Name) WSUS PASS: scan via $($config.WsusName) ResultCode=$($scan.ResultCode) applicable=$($scan.Applicable) ($($scan.Seconds)s), WSUS LastSync=$($target.LastSyncTime) $($target.LastSyncResult)")
            @{ Scan = $scan; WsusTarget = $target }
        }
    }

    Invoke-Ext5Gate $hostName 'Verify-Unrestricted' {
        $fail = @()
        $out = @{}
        $uProbe = @($config.Probes.Unrestricted | ForEach-Object { @{ Id = $_.Id; Kind = 'tcp'; Host = $_.Host; Port = $_.Port; Expect = 'Allow'; ExpectIP = '' } })
        foreach ($n in $config.Unrestricted) {
            $vm = $allVms | Where-Object Name -eq $n
            if (-not $vm) { continue }
            $count = @(Get-VMNetworkAdapterExtendedAcl -VMName $n).Count
            if ($count) { $fail += "$n has $count extended ACL(s)" }
            $hb = (Get-VMIntegrationService -VMName $n -Name Heartbeat).PrimaryStatusDescription
            $res = @()
            if ($n -in $config.DcName, $config.WsusName) {
                $res = @(Invoke-Ext5Guest $n ${function:Invoke-Ext5GuestProbe} -Arguments @($uProbe, @()) -DomainDC:($n -eq $config.DcName))
                $fail += @(Test-Ext5ProbeResult $uProbe $res | ForEach-Object { "$n $_" })
            }
            $out[$n] = @{ State = "$($vm.State)"; Heartbeat = "$hb"; Acls = $count; Probes = $res }
        }
        $own = @(Invoke-Ext5GuestProbe -Tcp @(
                @{ Id = 'm2-bing'; Kind = 'tcp'; Host = 'www.bing.com'; Port = 443; Expect = 'Allow'; ExpectIP = '' }
                @{ Id = 'm2-arm'; Kind = 'tcp'; Host = 'management.azure.com'; Port = 443; Expect = 'Allow'; ExpectIP = '' }))
        $fail += @(Test-Ext5ProbeResult @(@{ Id = 'm2-bing'; Expect = 'Allow' }, @{ Id = 'm2-arm'; Expect = 'Allow' }) $own | ForEach-Object { "m2 $_" })
        if ($fail.Count) { throw ($fail -join '; ') }
        $line = ($out.Keys | Sort-Object | ForEach-Object { "$_ ACLs=$($out[$_].Acls) $($out[$_].State)/$($out[$_].Heartbeat)" }) -join ', '
        [void]$summary.Add("Unrestricted PASS: $line; DC/WSUS internet OK; m2 egress OK")
        @{ Vms = $out; HostEgress = $own }
    }
}

''
"===== ext5-net $Step summary ($([int]([datetime]::UtcNow - $runStart).TotalSeconds)s) ====="
$summary
if ($failed.Count) {
    $failed | ForEach-Object { "FAIL $_" }
    throw "$Step failed: $($failed.Count) check(s) failed."
}
"$Step PASS: all checks passed."
