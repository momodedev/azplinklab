#Requires -Version 5.1
#Requires -RunAsAdministrator
# Host orchestrator on m2: simulates the CSC perimeter firewall (ESU-only allowlist) with Hyper-V switch extended port ACLs.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preflight', 'Plan', 'Deploy', 'Verify', 'Maintenance', 'Refresh', 'Rollback', 'Report', 'Stage')]
    [string]$Step,
    [ValidateSet('Open', 'Close')]
    [string]$GroupC,
    [ValidateRange(15, 480)]
    [int]$DurationMinutes = 120,
    [ValidateRange(0, 15)]
    [int]$HeartbeatWaitMinutes = 7
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (($Step -eq 'Maintenance') -ne [bool]$GroupC) { throw 'Use -GroupC Open|Close with -Step Maintenance only.' }
Import-Module "$PSScriptRoot\Ext5Net.psm1" -Force
Add-Type -AssemblyName System.Security

$config = Import-PowerShellDataFile "$PSScriptRoot\Ext5Net.psd1"
if (-not $PSBoundParameters.ContainsKey('DurationMinutes')) { $DurationMinutes = $config.GroupC.DefaultMinutes }
if ($DurationMinutes -gt $config.GroupC.MaxMinutes) { throw "Group C maintenance windows are limited to $($config.GroupC.MaxMinutes) minutes." }
$labRoot = $config.LabRoot
$stageRoot = $config.StageRoot
$stateDir = Join-Path $stageRoot 'state'
$stateFile = Join-Path $stateDir 'ext5-state.json'
$logFile = Join-Path $stateDir 'refresh.log'
$evidence = Join-Path $stageRoot 'evidence'
$hostName = $config.HostName

$imds = Invoke-RestMethod -UseBasicParsing -TimeoutSec 10 -Headers @{ Metadata = 'true' } -Uri 'http://169.254.169.254/metadata/instance/compute?api-version=2023-07-01'
if ($imds.name -ne $hostName -or $env:COMPUTERNAME -ne $hostName -or $imds.subscriptionId -ne $config.Subscription -or
    $imds.resourceGroupName -ne $config.ResourceGroup -or $imds.location -ne $config.Region) {
    throw "Azure IMDS host identity does not match expected $hostName in $($config.ResourceGroup)."
}
if ((Get-Service vmms).Status -ne 'Running') { throw 'Hyper-V Virtual Machine Management service is not running on m2.' }
$switch = Get-VMSwitch -Name $config.Switch -ErrorAction SilentlyContinue
$gw = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -eq $config.Gateway)
$nat = @(Get-NetNat | Where-Object InternalIPInterfaceAddressPrefix -eq $config.LanPrefix)
if (-not $switch -or $switch.SwitchType -ne 'Internal' -or $gw.Count -ne 1 -or $gw[0].PrefixLength -ne 24 -or $nat.Count -ne 1 -or -not $nat[0].Active) {
    throw "Invalid lab network: expected internal switch $($config.Switch), gateway $($config.Gateway)/24 and active WinNAT $($config.LanPrefix)."
}
$allVms = @(Get-VM)
foreach ($t in $config.Targets) {
    Assert-Ext5TargetVM ($allVms | Where-Object Name -eq $t.Name) $t.Name $t.IP $config.Switch -AllowStopped:($Step -in 'Plan', 'Refresh', 'Rollback', 'Report', 'Stage')
}

function Initialize-Ext5RestrictedFolder {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [void][IO.Directory]::CreateDirectory($Path, $acl)
    }
    $item = Get-Item -LiteralPath $Path
    $acl = Get-Acl -LiteralPath $Path
    $unexpected = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.IdentityReference.Value -notin 'S-1-5-18', 'S-1-5-32-544'
    }
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        -not $acl.AreAccessRulesProtected -or $unexpected) {
        throw "Unsafe folder ACL or reparse point: $Path"
    }
}

function Enter-Ext5Lock {
    param([int]$TimeoutSeconds)
    $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ($true) {
        try { return [IO.File]::Open("$labRoot\operation.lock", 'OpenOrCreate', 'ReadWrite', 'None') }
        catch {
            if ($_.Exception.GetBaseException() -isnot [IO.IOException]) { throw }
            if ([datetime]::UtcNow -ge $deadline) { return $null }
            Start-Sleep -Seconds 3
        }
    }
}

function Write-Ext5Log {
    param([string]$Message)
    $line = '{0} {1}' -f [datetime]::UtcNow.ToString('o'), $Message
    if ((Test-Path -LiteralPath $logFile) -and (Get-Item -LiteralPath $logFile).Length -gt 1MB) {
        $tail = Get-Content -LiteralPath $logFile -Tail 2000
        Set-Content -LiteralPath $logFile -Value $tail -Encoding UTF8
    }
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8
    Write-Host $line
}

function Read-Ext5State {
    $s = $null
    if (Test-Path -LiteralPath $stateFile) { $s = ConvertTo-Ext5Hashtable (Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json) }
    if (-not $s) { $s = @{ Version = 1 } }
    foreach ($k in 'Owned', 'FqdnCache') { if (-not $s[$k]) { $s[$k] = @{} } }
    if (-not $s.GroupC) { $s.GroupC = @{ State = 'Closed' } }
    $s
}

function Save-Ext5State {
    param([hashtable]$State)
    $tmp = "$stateFile.tmp"
    [IO.File]::WriteAllText($tmp, ($State | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmp -Destination $stateFile -Force
}

function Get-Ext5GuestCredential {
    param([string]$Name, [switch]$DomainDC)
    $user = if ($DomainDC) { "$($config.NetBIOS)\Administrator" } else { "$Name\Administrator" }
    $file = "$labRoot\secrets\$Name.bin"
    if (-not (Test-Path -LiteralPath $file)) { throw "Missing DPAPI credential file for $Name at $file." }
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($file), $null, 'LocalMachine')
    [pscredential]::new($user, (ConvertTo-SecureString ([Text.Encoding]::UTF8.GetString($bytes)) -AsPlainText -Force))
}

function Invoke-Ext5Guest {
    param([string]$Name, [scriptblock]$Action, [object[]]$Arguments = @(), [switch]$DomainDC)
    # PowerShell Direct (VMBus) is not subject to the switch port ACLs, so management survives a bad rule set.
    Invoke-Command -VMName $Name -Credential (Get-Ext5GuestCredential $Name -DomainDC:$DomainDC) -ScriptBlock $Action -ArgumentList $Arguments -ErrorAction Stop
}

function Resolve-Ext5Fqdn {
    $observed = @{}
    $errors = @()
    foreach ($n in (Get-Ext5FqdnName $config)) {
        $ips = @()
        foreach ($srv in $config.Resolvers) {
            try {
                $ips += @(Resolve-DnsName -Name $n -Type A -Server $srv -DnsOnly -QuickTimeout -ErrorAction Stop |
                    Where-Object { "$($_.Type)" -eq 'A' } | ForEach-Object { $_.IPAddress })
            }
            catch { $errors += "$n@${srv}: $($_.Exception.Message)" }
        }
        $observed[$n] = @($ips | Sort-Object -Unique)
    }
    @{ Observed = $observed; Errors = $errors }
}

function Get-Ext5Plan {
    param([hashtable]$State, [datetime]$Now)
    $gc = Get-Ext5GroupCState $State.GroupC $Now
    @{ GroupC = $gc; Rules = @(Get-Ext5RulePlan $config $State.FqdnCache $gc.Open) }
}

# Reconciles the Hyper-V extended ACLs on every target with the desired allowlist.
# Allows are added before the deny-all lands and denies are removed first on rollback, so no window blocks allowed traffic.
function Invoke-Ext5Apply {
    param([hashtable]$State, [switch]$Rollback, [switch]$Strict)
    $now = [datetime]::UtcNow
    $resolution = $null
    $desired = @()
    $gcOpen = $false
    if (-not $Rollback) {
        $resolution = Resolve-Ext5Fqdn
        $State.FqdnCache = Update-Ext5FqdnCache $State.FqdnCache $resolution.Observed $now $config.Refresh.RetentionHours $config.Refresh.MaxIpsPerFqdn
        $gc = Get-Ext5GroupCState $State.GroupC $now
        if ($gc.Expired) {
            $State.GroupC = @{ State = 'Closed'; ClosedUtc = $now.ToString('o'); Reason = 'Maintenance window expired' }
            Write-Ext5Log 'Group C maintenance window expired; closing management.azure.com and download.microsoft.com.'
        }
        $gcOpen = $gc.Open
        $unresolved = @($config.Allowlist | Where-Object { -not $_.Ranges } | ForEach-Object { $_.Fqdns } |
            Where-Object { -not $State.FqdnCache.ContainsKey($_) })
        if ($unresolved.Count) {
            $msg = "FQDN objects without any resolved address: $($unresolved -join ', ')"
            if ($Strict) { throw $msg }
            Write-Ext5Log "WARNING $msg"
        }
        $desired = @(Get-Ext5RulePlan $config $State.FqdnCache $gcOpen)
    }
    $results = @()
    foreach ($t in $config.Targets) {
        $current = @(Get-VMNetworkAdapterExtendedAcl -VMName $t.Name)
        $owned = @($State.Owned[$t.Name] | Where-Object { $_ })
        $change = Get-Ext5AclChange -Desired $desired -Current $current -Owned $owned -Weights $config.Weights -IncludeUnowned:$Rollback
        if ($change.Foreign.Count) {
            $list = ($change.Foreign | ForEach-Object { "$($_.Direction)/$($_.Action)/$($_.RemoteIPAddress)/$($_.RemotePort)/w$($_.Weight)" }) -join '; '
            if ($Strict) { throw "$($t.Name) has foreign extended ACLs not managed by ext5-net: $list" }
            Write-Ext5Log "WARNING $($t.Name) foreign extended ACLs left untouched: $list"
        }
        if ($change.Add.Count) {
            $State.Owned[$t.Name] = @(@($owned) + @($change.Add | ForEach-Object Key) | Sort-Object -Unique)
            Save-Ext5State $State
            foreach ($a in $change.Add) {
                $p = @{ VMName = $t.Name; Action = $a.Action; Direction = 'Outbound'; RemoteIPAddress = $a.RemoteIPAddress; Weight = $a.Weight; Stateful = $false }
                if ($a.RemotePort -ne 'ANY') { $p.RemotePort = $a.RemotePort }
                if ($a.Protocol -ne 'ANY') { $p.Protocol = $a.Protocol }
                Add-VMNetworkAdapterExtendedAcl @p
            }
        }
        foreach ($r in $change.Remove) { Remove-VMNetworkAdapterExtendedAcl -VMName $t.Name -Direction Outbound -Weight $r.Weight }

        $after = @(Get-VMNetworkAdapterExtendedAcl -VMName $t.Name)
        $managed = @($after | Where-Object { Test-Ext5ManagedShape $_ $config.Weights } | ForEach-Object { Get-Ext5AclKey $_ })
        $State.Owned[$t.Name] = @($desired | ForEach-Object Key)
        Save-Ext5State $State
        $missing = @($desired | Where-Object { $managed -notcontains $_.Key } | ForEach-Object Key)
        $dupes = @($managed | Group-Object | Where-Object Count -gt 1 | ForEach-Object Name)
        if ($missing.Count -or $dupes.Count) {
            throw "ACL reconciliation check failed on $($t.Name): missing [$($missing -join ', ')] duplicate [$($dupes -join ', ')]."
        }
        if ($Rollback -and $managed.Count) { throw "Rollback left $($managed.Count) managed ACL(s) on $($t.Name)." }
        $results += [pscustomobject]@{
            VM = $t.Name; Added = $change.Add.Count; Removed = $change.Remove.Count; Total = $after.Count
            Allow = @($after | Where-Object { "$($_.Action)" -eq 'Allow' }).Count; Deny = @($after | Where-Object { "$($_.Action)" -eq 'Deny' }).Count
            Foreign = $change.Foreign.Count
        }
    }
    $State.LastApply = @{
        Utc = $now.ToString('o'); Rollback = [bool]$Rollback; GroupCOpen = $gcOpen
        Added = [int](($results | Measure-Object Added -Sum).Sum); Removed = [int](($results | Measure-Object Removed -Sum).Sum)
        DnsErrors = @(if ($resolution) { $resolution.Errors })
    }
    Save-Ext5State $State
    [pscustomobject]@{ Results = $results; Desired = $desired; GroupCOpen = $gcOpen; Resolution = $resolution }
}

function Get-Ext5RuleSummary {
    param([object[]]$Rules)
    $Rules | Group-Object Group | Sort-Object Name | ForEach-Object { '{0}={1}' -f $_.Name, $_.Count }
}

function Register-Ext5RefreshTask {
    $script = Join-Path $stageRoot 'Invoke-Ext5NetHost.ps1'
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" -Step Refresh"
    $repeat = New-ScheduledTaskTrigger -Once -At ([datetime]::Now.AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes $config.Refresh.IntervalMinutes)
    $boot = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 4) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskPath $config.Refresh.TaskPath -TaskName $config.Refresh.TaskName -Action $action -Trigger @($repeat, $boot) `
        -Principal $principal -Settings $settings -Force `
        -Description 'CSC ext5-net: re-resolves ESU-only allowlist FQDN objects and reconciles Hyper-V extended port ACLs for LAB-W16-01/02/03.' | Out-Null
    $task = Get-ScheduledTask -TaskPath $config.Refresh.TaskPath -TaskName $config.Refresh.TaskName
    if ($task.State -eq 'Disabled' -or $task.Actions[0].Arguments -notmatch [regex]::Escape($script)) { throw 'FQDN refresh task registration failed.' }
    $task
}

function Get-Ext5TaskStatus {
    $task = Get-ScheduledTask -TaskPath $config.Refresh.TaskPath -TaskName $config.Refresh.TaskName -ErrorAction SilentlyContinue
    if (-not $task) { return $null }
    $info = $task | Get-ScheduledTaskInfo
    [pscustomobject]@{
        State = "$($task.State)"; LastRunTime = $info.LastRunTime; LastTaskResult = $info.LastTaskResult; NextRunTime = $info.NextRunTime
        Interval = $task.Triggers[0].Repetition.Interval; Duration = $task.Triggers[0].Repetition.Duration
    }
}

function Invoke-Ext5ProbeMatrix {
    param([string]$Name, [object[]]$Tcp = @(), [object[]]$Http = @(), [hashtable]$State)
    $expected = @(@($Tcp) + @($Http))
    $results = @(Invoke-Ext5Guest $Name ${function:Invoke-Ext5GuestProbe} -Arguments @($Tcp, $Http))
    $fail = @(Test-Ext5ProbeResult $expected $results)
    $retried = @()
    if ($fail.Count -and $State) {
        # Firewall FQDN objects race CDN DNS rotation: refresh the objects once, then re-test only the failed probes.
        $retried = @($fail | ForEach-Object { $_.Split(':')[0] } | Sort-Object -Unique)
        [void](Invoke-Ext5Apply $State)
        $t2 = @($Tcp | Where-Object { $retried -contains $_.Id })
        $h2 = @($Http | Where-Object { $retried -contains $_.Id })
        $again = @(Invoke-Ext5Guest $Name ${function:Invoke-Ext5GuestProbe} -Arguments @($t2, $h2))
        $results = @($results | Where-Object { $retried -notcontains $_.Id }) + $again
        $fail = @(Test-Ext5ProbeResult $expected $results)
    }
    [pscustomobject]@{ VM = $Name; Results = $results; Failures = $fail; Retried = $retried }
}

function Copy-Ext5Toolkit {
    if ($PSScriptRoot -eq $stageRoot) { return $false }
    Get-ChildItem -LiteralPath $PSScriptRoot -File | Where-Object Extension -in '.ps1', '.psm1', '.psd1' |
        Copy-Item -Destination $stageRoot -Force
    $true
}

Initialize-Ext5RestrictedFolder $labRoot
Initialize-Ext5RestrictedFolder "$labRoot\secrets"
Initialize-Ext5RestrictedFolder $stageRoot
Initialize-Ext5RestrictedFolder $stateDir
Initialize-Ext5RestrictedFolder $evidence

$lock = Enter-Ext5Lock $(if ($Step -eq 'Refresh') { 20 } else { 600 })
if (-not $lock) {
    if ($Step -eq 'Refresh') { Write-Ext5Log 'Refresh skipped: lab operation lock is held by another operation.'; return }
    throw "Timed out waiting for $labRoot\operation.lock."
}
try {
    $state = Read-Ext5State
    switch ($Step) {
        'Stage' {
            if (-not (Copy-Ext5Toolkit)) { throw 'Run Stage from the workstation via Invoke-Ext5NetRemote.ps1.' }
            Write-Host "Staged ext5-net toolkit in $stageRoot"
        }
        'Refresh' {
            if (-not $state.DeployedUtc) { Write-Ext5Log 'Refresh skipped: allowlist is not deployed.'; return }
            try {
                $r = Invoke-Ext5Apply $state
                $changed = ($r.Results | Measure-Object Added -Sum).Sum + ($r.Results | Measure-Object Removed -Sum).Sum
                $line = ($r.Results | ForEach-Object { "$($_.VM):+$($_.Added)/-$($_.Removed)/total=$($_.Total)" }) -join ' '
                Write-Ext5Log "Refresh OK GroupC=$(if ($r.GroupCOpen) { 'Open' } else { 'Closed' }) $line dnsErrors=$(@($r.Resolution.Errors).Count)"
                if ($changed) {
                    Write-Ext5Evidence $evidence $hostName 'Refresh' PASS @{ Results = $r.Results; Cache = $state.FqdnCache; GroupC = $state.GroupC; DnsErrors = $r.Resolution.Errors }
                }
            }
            catch {
                Write-Ext5Log "Refresh FAILED: $($_.Exception.Message)"
                Write-Ext5Evidence $evidence $hostName 'Refresh' FAIL "$($_.Exception.Message) $($_.ScriptStackTrace)"
                throw
            }
        }
        'Plan' {
            $res = Resolve-Ext5Fqdn
            $cache = Update-Ext5FqdnCache $state.FqdnCache $res.Observed ([datetime]::UtcNow) $config.Refresh.RetentionHours $config.Refresh.MaxIpsPerFqdn
            $preview = @{ FqdnCache = $cache; GroupC = $state.GroupC }
            $plan = Get-Ext5Plan $preview ([datetime]::UtcNow)
            $diff = foreach ($t in $config.Targets) {
                $c = Get-Ext5AclChange -Desired $plan.Rules -Current @(Get-VMNetworkAdapterExtendedAcl -VMName $t.Name) -Owned @($state.Owned[$t.Name]) -Weights $config.Weights
                [pscustomobject]@{ VM = $t.Name; Add = $c.Add.Count; Remove = $c.Remove.Count; Keep = $c.Keep.Count; Foreign = $c.Foreign.Count }
            }
            $rules = $plan.Rules | ForEach-Object { [pscustomobject]@{ Group = $_.Group; Action = $_.Action; Remote = $_.RemoteIPAddress; Port = $_.RemotePort; Protocol = $_.Protocol; Sources = ($_.Sources -join ',') } }
            Write-Ext5Evidence $evidence $hostName 'Plan' PASS @{ GroupCOpen = $plan.GroupC.Open; Rules = $rules; Diff = $diff; Resolved = $res.Observed; DnsErrors = $res.Errors }
            "GroupC=$(if ($plan.GroupC.Open) { 'Open' } else { 'Closed' }) Rules/VM=$($rules.Count) ($((Get-Ext5RuleSummary $plan.Rules) -join ' '))"
            $rules | Format-Table Group, Action, Remote, Port, Protocol, Sources -AutoSize | Out-String -Width 160
            $diff | Format-Table -AutoSize | Out-String -Width 120
        }
        'Deploy' {
            Invoke-Ext5Check $evidence $hostName 'Deploy' {
                $staged = Copy-Ext5Toolkit
                if ($state.GroupC.State -ne 'Open') { $state.GroupC = @{ State = 'Closed'; ClosedUtc = [datetime]::UtcNow.ToString('o'); Reason = 'Default (ESU-only)' } }
                $apply = Invoke-Ext5Apply $state -Strict
                if (-not $state.DeployedUtc) { $state.DeployedUtc = [datetime]::UtcNow.ToString('o') }
                $state.LastDeployUtc = [datetime]::UtcNow.ToString('o')
                Save-Ext5State $state
                $task = Register-Ext5RefreshTask
                $smokeIds = 'A-login.microsoftonline.com', 'B-gbl.his.arc.azure.com', 'X-internet-bing'
                $smokeSet = @((Get-Ext5ProbeSet $config 'Enforced' $apply.GroupCOpen).Tcp | Where-Object { $smokeIds -contains $_.Id })
                $smoke = @(foreach ($t in $config.Targets) { Invoke-Ext5ProbeMatrix $t.Name $smokeSet @() $state })
                $fail = @($smoke | ForEach-Object { $vm = $_.VM; $_.Failures | ForEach-Object { "$vm $_" } })
                if ($fail.Count) { throw "Post-deploy smoke test failed: $($fail -join '; ')" }
                $apply.Results | ForEach-Object { "$($_.VM): +$($_.Added) -$($_.Removed) total=$($_.Total) allow=$($_.Allow) deny=$($_.Deny)" } | Write-Host
                Write-Host "Rules/VM=$($apply.Desired.Count) ($((Get-Ext5RuleSummary $apply.Desired) -join ' ')) GroupC=$(if ($apply.GroupCOpen) { 'Open' } else { 'Closed' }) Task=$($task.State)"
                @{
                    Staged = $staged; DeployedUtc = $state.DeployedUtc; GroupC = $state.GroupC; Results = $apply.Results
                    Rules = @($apply.Desired | ForEach-Object { "$($_.Group) $($_.Action) $($_.RemoteIPAddress) $($_.RemotePort)/$($_.Protocol) [$($_.Sources -join ',')]" })
                    Task = "$($config.Refresh.TaskPath)$($config.Refresh.TaskName) $($task.State)"; Smoke = $smoke
                }
            }
        }
        'Maintenance' {
            if (-not $state.DeployedUtc) { throw 'Deploy the allowlist before using Maintenance.' }
            $now = [datetime]::UtcNow
            $state.GroupC = if ($GroupC -eq 'Open') {
                @{ State = 'Open'; OpenedUtc = $now.ToString('o'); ExpiresUtc = $now.AddMinutes($DurationMinutes).ToString('o'); By = "$env:USERDOMAIN\$env:USERNAME" }
            }
            else { @{ State = 'Closed'; ClosedUtc = $now.ToString('o'); Reason = 'Closed by Maintenance step' } }
            Invoke-Ext5Check $evidence $hostName "Maintenance-GroupC-$GroupC" {
                $apply = Invoke-Ext5Apply $state -Strict
                $set = Get-Ext5ProbeSet $config 'Enforced' $apply.GroupCOpen
                $tcp = @($set.Tcp | Where-Object { $_.Id -like 'C-*' })
                $http = @($set.Http | Where-Object { $_.Id -like 'C-*' })
                $out = foreach ($t in $config.Targets) {
                    $m = Invoke-Ext5ProbeMatrix $t.Name $tcp $http $state
                    if ($m.Failures.Count) { throw "$($t.Name) Group C probe mismatch: $($m.Failures -join '; ')" }
                    Write-Host "$($t.Name) Group C $GroupC verified ($(@($m.Results | Where-Object Ok).Count)/$(@($m.Results).Count) reachable, retried=$($m.Retried.Count))"
                    @{ VM = $t.Name; Results = $m.Results; Retried = $m.Retried }
                }
                if ($GroupC -eq 'Open') { Write-Host "Group C open until $($state.GroupC.ExpiresUtc) (auto-close by refresh task)." }
                @{ GroupC = $state.GroupC; Results = $apply.Results; Probes = $out }
            }
        }
        'Rollback' {
            Invoke-Ext5Check $evidence $hostName 'Rollback' {
                $task = Get-ScheduledTask -TaskPath $config.Refresh.TaskPath -TaskName $config.Refresh.TaskName -ErrorAction SilentlyContinue
                if ($task) { Unregister-ScheduledTask -TaskPath $config.Refresh.TaskPath -TaskName $config.Refresh.TaskName -Confirm:$false }
                $apply = Invoke-Ext5Apply $state -Rollback
                $archive = Join-Path $stateDir 'archive'
                New-Item -ItemType Directory -Path $archive -Force | Out-Null
                if (Test-Path -LiteralPath $stateFile) {
                    Move-Item -LiteralPath $stateFile -Destination (Join-Path $archive ('ext5-state-{0:yyyyMMddTHHmmssZ}.json' -f [datetime]::UtcNow))
                }
                $running = @($config.Targets | Where-Object { "$((Get-VM -Name $_.Name).State)" -eq 'Running' })
                $probe = @(@{ Id = 'X-internet-bing'; Kind = 'tcp'; Host = 'www.bing.com'; Port = 443; Expect = 'Allow'; ExpectIP = '' })
                $restored = foreach ($t in $running) {
                    $res = Invoke-Ext5Guest $t.Name ${function:Invoke-Ext5GuestProbe} -Arguments @($probe, @())
                    $fail = @(Test-Ext5ProbeResult $probe $res)
                    if ($fail.Count) { throw "$($t.Name) still blocked after rollback: $($fail -join '; ')" }
                    $t.Name
                }
                $apply.Results | ForEach-Object { "$($_.VM): removed=$($_.Removed) remaining=$($_.Total) foreign=$($_.Foreign)" } | Write-Host
                Write-Host "Refresh task removed=$([bool]$task); unrestricted egress restored on: $($restored -join ', ')"
                @{ Results = $apply.Results; TaskRemoved = [bool]$task; Restored = $restored }
            }
        }
        'Report' {
            $now = [datetime]::UtcNow
            $gc = Get-Ext5GroupCState $state.GroupC $now
            $plan = Get-Ext5Plan $state $now
            $groupByKey = @{}
            foreach ($r in $plan.Rules) { $groupByKey[$r.Key] = $r.Group }
            "Deployed=$(if ($state.DeployedUtc) { $state.DeployedUtc } else { 'no' }) GroupC=$(if ($gc.Open) { "Open until $($gc.ExpiresUtc.ToString('o'))" } else { 'Closed' }) LastApply=$($state.LastApply.Utc)"
            foreach ($t in $config.Targets) {
                $acls = @(Get-VMNetworkAdapterExtendedAcl -VMName $t.Name)
                $groups = $acls | Group-Object { $k = Get-Ext5AclKey $_; if ($groupByKey.ContainsKey($k)) { $groupByKey[$k] } else { 'stale/foreign' } } |
                    Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }
                "$($t.Name) ACLs=$($acls.Count) [$($groups -join ' ')]"
            }
            foreach ($n in $config.Unrestricted) {
                $vm = $allVms | Where-Object Name -eq $n
                if ($vm) { "$n (unrestricted) State=$($vm.State) ACLs=$(@(Get-VMNetworkAdapterExtendedAcl -VMName $n).Count)" }
            }
            $ts = Get-Ext5TaskStatus
            if ($ts) { "Task $($config.Refresh.TaskName): $($ts.State) every $($ts.Interval) LastRun=$($ts.LastRunTime) Result=$($ts.LastTaskResult) Next=$($ts.NextRunTime)" }
            else { "Task $($config.Refresh.TaskName): not registered" }
            if ($state.FqdnCache.Count) {
                foreach ($k in ($state.FqdnCache.Keys | Sort-Object)) { "FQDN $k -> $(@($state.FqdnCache[$k].Keys).Count) address(es)" }
            }
            if (Test-Path -LiteralPath $logFile) { Get-Content -LiteralPath $logFile -Tail 3 }
            $groups = Get-ChildItem -LiteralPath $evidence -Filter '*.json' -ErrorAction SilentlyContinue |
                Sort-Object Name | Group-Object { $_.Name -replace '^\d{8}T\d+Z-', '' }
            foreach ($g in $groups) {
                $item = Get-Content -LiteralPath $g.Group[-1].FullName -Raw | ConvertFrom-Json
                "$($item.Timestamp) $($item.Server) $($item.Check) $($item.Result)"
            }
        }
        default { . "$PSScriptRoot\Test-Ext5Net.ps1" }
    }
}
finally {
    $lock.Dispose()
}
