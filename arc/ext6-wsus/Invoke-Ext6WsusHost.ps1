#Requires -Version 5.1
#Requires -RunAsAdministrator
# Host orchestrator on m2: proves that the Azure Arc ESU servers (nested Hyper-V guests) take Windows updates from the
# internal WSUS only (WSUS-only hardening, scoped approvals, managed install with reboots, bypass negative tests, IIS evidence).
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preflight', 'Harden', 'Approve', 'Install', 'Verify', 'Report', 'Rollback', 'Stage')]
    [string]$Step,
    [ValidateRange(5, 80)]
    [int]$MaxMinutes
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Import-Module "$PSScriptRoot\Ext6Wsus.psm1" -Force
Add-Type -AssemblyName System.Security

$config = Import-PowerShellDataFile "$PSScriptRoot\Ext6Wsus.psd1"
if (-not $MaxMinutes) { $MaxMinutes = if ($Step -eq 'Approve') { $config.Approve.ContentTimeoutMinutes } else { $config.Install.DefaultMinutes } }
$labRoot = $config.LabRoot
$stageRoot = $config.StageRoot
$stateDir = Join-Path $stageRoot 'state'
$stateFile = Join-Path $stateDir 'ext6-state.json'
$evidence = Join-Path $stageRoot 'evidence'
$hostName = $config.HostName
$wsusUri = [uri]$config.WsusUrl
$allowedHosts = @($wsusUri.Host, $config.WsusName, $config.WsusIP)
$kbs = @($config.TestUpdates | ForEach-Object { $_.KB })
$wsusServiceId = '3da21691-e39d-4da6-8a4b-b43877bcb1b7'
$microsoftUpdateServiceId = '7971f918-a847-4430-9279-4a52d1efe18d'
$fqdn = @{}
foreach ($t in $config.Targets) { $fqdn[$t.Name] = "$($t.Name).$($config.Domain)".ToLowerInvariant() }

$imds = Invoke-RestMethod -UseBasicParsing -TimeoutSec 10 -Headers @{ Metadata = 'true' } -Uri 'http://169.254.169.254/metadata/instance/compute?api-version=2023-07-01'
if ($imds.name -ne $hostName -or $env:COMPUTERNAME -ne $hostName -or $imds.subscriptionId -ne $config.Subscription -or
    $imds.resourceGroupName -ne $config.ResourceGroup -or $imds.location -ne $config.Region) {
    throw "Azure IMDS host identity does not match expected $hostName in $($config.ResourceGroup)."
}
if ((Get-Service vmms).Status -ne 'Running') { throw 'Hyper-V Virtual Machine Management service is not running on m2.' }
$allVms = @(Get-VM)
$offlineOk = $Step -in 'Report', 'Stage'
foreach ($t in $config.Targets) {
    Assert-Ext6TargetVM ($allVms | Where-Object Name -eq $t.Name) $t.Name $t.IP $config.Switch -AllowStopped:$offlineOk
}
if (-not $offlineOk) {
    foreach ($n in $config.DcName, $config.WsusName) {
        $vm = $allVms | Where-Object Name -eq $n
        if (-not $vm -or "$($vm.State)" -ne 'Running') { throw "$n must be running for -Step $Step." }
    }
}

function Initialize-Ext6RestrictedFolder {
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

function Read-Ext6State {
    $s = $null
    if (Test-Path -LiteralPath $stateFile) { $s = ConvertTo-Ext6Hashtable (Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json) }
    if (-not $s) { $s = @{ Version = 1 } }
    foreach ($k in 'Harden', 'Approve', 'Install') { if (-not $s[$k]) { $s[$k] = @{} } }
    if (-not $s.Harden.Blocklist) { $s.Harden.Blocklist = @{} }
    $s
}

function Save-Ext6State {
    param([hashtable]$State)
    $tmp = "$stateFile.tmp"
    [IO.File]::WriteAllText($tmp, ($State | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmp -Destination $stateFile -Force
}

function Get-Ext6GuestCredential {
    param([string]$Name, [switch]$DomainDC)
    $user = if ($DomainDC) { "$($config.NetBIOS)\Administrator" } else { "$Name\Administrator" }
    $file = "$labRoot\secrets\$Name.bin"
    if (-not (Test-Path -LiteralPath $file)) { throw "Missing DPAPI credential file for $Name at $file." }
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($file), $null, 'LocalMachine')
    [pscredential]::new($user, (ConvertTo-SecureString ([Text.Encoding]::UTF8.GetString($bytes)) -AsPlainText -Force))
}

function Invoke-Ext6Guest {
    param([string]$Name, [scriptblock]$Action, [object[]]$Arguments = @(), [switch]$DomainDC)
    # PowerShell Direct (VMBus): independent of guest networking and of the ext5 switch port ACLs.
    Invoke-Command -VMName $Name -Credential (Get-Ext6GuestCredential $Name -DomainDC:$DomainDC) -ScriptBlock $Action -ArgumentList $Arguments -ErrorAction Stop
}

function Copy-Ext6Toolkit {
    if ($PSScriptRoot -eq $stageRoot) { return $false }
    Get-ChildItem -LiteralPath $PSScriptRoot -File | Where-Object Extension -in '.ps1', '.psm1', '.psd1' |
        Copy-Item -Destination $stageRoot -Force
    $true
}

function Read-Ext5Deployment {
    if (-not (Test-Path -LiteralPath $config.Ext5StateFile)) { return @{ Deployed = $false } }
    $s = Get-Content -LiteralPath $config.Ext5StateFile -Raw | ConvertFrom-Json
    @{ Deployed = [bool]$s.DeployedUtc; DeployedUtc = "$($s.DeployedUtc)"; GroupC = "$($s.GroupC.State)" }
}

# ---------- guest script blocks (self-contained; run inside the nested VMs through PowerShell Direct) ----------

$clientBlock = {
    param([string]$WsusUrl, [string[]]$Kbs, [string]$SinceUtc, [bool]$Scan, [bool]$Bypass, [object[]]$Probes, [string]$GuestDir)
    $ErrorActionPreference = 'Stop'
    $out = @{ Computer = $env:COMPUTERNAME }
    $key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $pol = @{}
    foreach ($k in $key, "$key\AU") {
        $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if ($p) { foreach ($prop in $p.PSObject.Properties) { if ($prop.Name -notlike 'PS*') { $pol[$prop.Name] = "$($prop.Value)" } } }
    }
    $out.Policy = $pol
    $out.Rsop = @(Get-CimInstance -Namespace root\RSOP\Computer -ClassName RSOP_GPO -ErrorAction SilentlyContinue | ForEach-Object Name)
    $sm = New-Object -ComObject Microsoft.Update.ServiceManager
    $out.WuaServices = @(foreach ($s in $sm.Services) { @{ Name = $s.Name; Id = $s.ServiceID; Default = [bool]$s.IsDefaultAUService; Managed = [bool]$s.IsManaged } })
    $hot = @(Get-HotFix)
    $out.Installed = @($Kbs | Where-Object { @($hot.HotFixID) -contains $_ })
    $out.HotFixes = @($hot | Where-Object { $Kbs -contains $_.HotFixID } | ForEach-Object { "$($_.HotFixID) $($_.Description) $($_.InstalledOn)" })
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $out.Build = "$($cv.CurrentBuild).$($cv.UBR)"
    $out.RebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
    $out.LastBootUtc = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
    $out.FreeGB = [math]::Round((Get-PSDrive C).Free / 1GB, 1)

    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $n = $searcher.GetTotalHistoryCount()
    $out.History = @(if ($n) {
            foreach ($e in $searcher.QueryHistory(0, $n)) {
                if ($e.Operation -in 1, 2) {
                    @{
                        DateUtc = [datetime]::SpecifyKind($e.Date, 'Utc').ToString('o'); Operation = [int]$e.Operation; ResultCode = [int]$e.ResultCode
                        HResult = '0x{0:X8}' -f $e.HResult; ServerSelection = [int]$e.ServerSelection; ServiceID = "$($e.ServiceID)"
                        ClientApplicationID = "$($e.ClientApplicationID)"; Title = "$($e.Title)"
                    }
                }
            }
        })
    if ($SinceUtc) {
        $since = [datetime]::Parse($SinceUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
        $out.Events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Id = 19, 20; StartTime = $since } -ErrorAction SilentlyContinue |
            ForEach-Object { @{ Id = $_.Id; TimeUtc = $_.TimeCreated.ToUniversalTime().ToString('o'); Message = ($_.Message -replace '\s+', ' ') } })
    }
    if ($Scan) {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $q = $session.CreateUpdateSearcher()
        $q.ServerSelection = 1
        $r = $q.Search("IsInstalled=0 and IsHidden=0 and Type='Software' and IsAssigned=1")
        $out.Scan = @{ ResultCode = [int]$r.ResultCode; Pending = @(@($r.Updates) | ForEach-Object Title); Seconds = [int]$sw.Elapsed.TotalSeconds }
        try { (New-Object -ComObject Microsoft.Update.AutoUpdate).DetectNow() } catch { $out.Scan.DetectError = $_.Exception.Message }
        & "$env:SystemRoot\System32\wuauclt.exe" /reportnow
    }
    if ($Bypass) {
        # Direct Windows Update / Microsoft Update search must be refused (policy) or unreachable (firewall).
        $job = Start-Job -ScriptBlock {
            $s = New-Object -ComObject Microsoft.Update.Session
            $s.ClientApplicationID = 'CSC-Ext6Wsus-BypassTest'
            $q = $s.CreateUpdateSearcher()
            $q.ServerSelection = 2
            $sw = [Diagnostics.Stopwatch]::StartNew()
            try {
                $r = $q.Search("IsInstalled=0 and Type='Software'")
                @{ Succeeded = $true; ResultCode = [int]$r.ResultCode; Count = [int]$r.Updates.Count; Seconds = [int]$sw.Elapsed.TotalSeconds }
            }
            catch {
                $b = $_.Exception.GetBaseException()
                @{ Succeeded = $false; HResult = ('0x{0:X8}' -f $b.HResult); Error = $b.Message; Seconds = [int]$sw.Elapsed.TotalSeconds }
            }
        }
        if (Wait-Job $job -Timeout 300) { $out.Bypass = Receive-Job $job }
        else { Stop-Job $job; $out.Bypass = @{ Succeeded = $false; TimedOut = $true; Error = 'search timed out after 300 s' } }
        Remove-Job $job -Force
    }
    $out.Probes = @(foreach ($p in $Probes) {
            $ok = $false
            $err = $null
            $c = New-Object Net.Sockets.TcpClient
            try {
                $a = $c.BeginConnect($p.Host, [int]$p.Port, $null, $null)
                if ($a.AsyncWaitHandle.WaitOne(5000)) { $c.EndConnect($a); $ok = $c.Connected } else { $err = 'timeout' }
            }
            catch { $err = $_.Exception.GetBaseException().Message }
            finally { $c.Close() }
            @{ Id = $p.Id; Host = $p.Host; Port = $p.Port; Reachable = $ok; Error = $err }
        })
    $exe = "$env:ProgramW6432\AzureConnectedMachineAgent\azcmagent.exe"
    $ErrorActionPreference = 'Continue'
    $show = (& $exe show --json 2>$null | Out-String) | ConvertFrom-Json
    $bl = (& $exe config get extensions.blocklist --json 2>$null | Out-String) | ConvertFrom-Json
    $ErrorActionPreference = 'Stop'
    $out.Agent = @{
        Status = "$($show.status)"; Version = "$($show.agentVersion)"; LastHeartbeat = "$($show.lastHeartbeat)"
        Esu = "$($show.extendedSecurityUpdates.status)"; BlocklistData = "$($bl.Data)"
    }
    $out.Plugins = @(Get-ChildItem -LiteralPath 'C:\Packages\Plugins' -Directory -ErrorAction SilentlyContinue | ForEach-Object Name)
    $out.TaskResults = @(Get-ChildItem -LiteralPath $GuestDir -Filter 'result-*.json' -ErrorAction SilentlyContinue | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw })
    $out
}

$statusBlock = {
    param([string[]]$Kbs, [string]$GuestDir, [string]$TaskPath, [string]$TaskName)
    $ErrorActionPreference = 'Stop'
    $hot = @(Get-HotFix | ForEach-Object HotFixID)
    $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    $results = @{}
    foreach ($kb in $Kbs) {
        $f = Join-Path $GuestDir "result-$kb.json"
        if (Test-Path -LiteralPath $f) { $results[$kb] = Get-Content -LiteralPath $f -Raw }
    }
    $pf = Join-Path $GuestDir 'progress.json'
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    @{
        Reachable = $true; NowUtc = [datetime]::UtcNow.ToString('o')
        LastBootUtc = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
        Installed = @($Kbs | Where-Object { $hot -contains $_ })
        RebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
        (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
        TaskState = if ($task) { "$($task.State)" } else { '' }
        Results = $results
        Progress = if (Test-Path -LiteralPath $pf) { Get-Content -LiteralPath $pf -Raw } else { '' }
        Build = "$($cv.CurrentBuild).$($cv.UBR)"
    }
}

$startBlock = {
    param([string]$Script, [string]$GuestDir, [string]$TaskPath, [string]$TaskName, [string]$KB, [string]$RunId, [string]$WsusUrl, [string]$AllowedHosts, [int]$Port)
    $ErrorActionPreference = 'Stop'
    if (-not (Test-Path -LiteralPath $GuestDir)) {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [void][IO.Directory]::CreateDirectory($GuestDir, $acl)
    }
    $item = Get-Item -LiteralPath $GuestDir
    $acl = Get-Acl -LiteralPath $GuestDir
    $bad = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -notin 'S-1-5-18', 'S-1-5-32-544' }
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $acl.AreAccessRulesProtected -or $bad) {
        throw "Unsafe guest folder ACL: $GuestDir"
    }
    $existing = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing -and "$($existing.State)" -eq 'Running') { throw 'The install task is already running.' }
    [IO.File]::WriteAllText((Join-Path $GuestDir 'install.ps1'), $Script, [Text.UTF8Encoding]::new($true))
    Remove-Item -LiteralPath (Join-Path $GuestDir 'progress.json') -ErrorAction SilentlyContinue
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$GuestDir\install.ps1`" -KB $KB -RunId $RunId -WsusUrl $WsusUrl -AllowedHosts $AllowedHosts -Port $Port"
    $action = New-ScheduledTaskAction -Execute $ps -Argument $arg
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 6) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
    $deadline = (Get-Date).AddSeconds(90)
    do {
        Start-Sleep -Seconds 2
        $st = "$((Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName).State)"
        $started = Test-Path -LiteralPath (Join-Path $GuestDir 'progress.json')
    } until ($st -eq 'Running' -or $started -or (Get-Date) -gt $deadline)
    if ($st -ne 'Running' -and -not $started) { throw "Install task did not start (state $st)." }
    @{ GuestUtc = [datetime]::UtcNow.ToString('o'); State = $st }
}

$rebootBlock = {
    $now = [datetime]::UtcNow.ToString('o')
    & shutdown.exe /r /t 10 /d p:2:17 /c 'CSC ext6-wsus: WSUS update test restart'
    if ($LASTEXITCODE) { throw "shutdown.exe exit $LASTEXITCODE" }
    @{ GuestUtc = $now }
}

$gpupdateBlock = {
    param([hashtable]$Expected)
    $ErrorActionPreference = 'Stop'
    $text = & gpupdate.exe /target:computer /force 2>&1 | Out-String
    $exit = $LASTEXITCODE
    $p = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $values = @{}
    $mismatch = @()
    foreach ($k in $Expected.Keys) {
        $values[$k] = "$($p.$k)"
        if ($values[$k] -ne "$($Expected[$k])") { $mismatch += "$k='$($values[$k])' (expected '$($Expected[$k])')" }
    }
    $installing = Get-ScheduledTask -TaskPath '\CSC\' -TaskName 'CSC-Ext6Wsus-Install' -ErrorAction SilentlyContinue | Where-Object { "$($_.State)" -eq 'Running' }
    if (-not $installing) {
        Restart-Service wuauserv -Force
        # Refresh the WSUS authorization cookie so a changed target-group membership is honored on the next scan.
        & "$env:SystemRoot\System32\wuauclt.exe" /resetauthorization /detectnow
    }
    @{ Exit = $exit; Values = $values; Mismatch = $mismatch; Output = ($text -replace '\s+', ' ').Trim() }
}

$blocklistBlock = {
    param([string]$Mode, [string[]]$Entries, [string]$ParseFn, [string]$ChangeFn)
    $ErrorActionPreference = 'Stop'
    Set-Item -Path function:ConvertFrom-Ext6AgentList -Value $ParseFn
    Set-Item -Path function:Get-Ext6ListChange -Value $ChangeFn
    $exe = "$env:ProgramW6432\AzureConnectedMachineAgent\azcmagent.exe"
    $read = {
        $ErrorActionPreference = 'Continue'
        $j = (& $exe config get extensions.blocklist --json 2>$null | Out-String) | ConvertFrom-Json
        if ($j.Status -ne 'success') { throw "azcmagent config get failed: $($j | ConvertTo-Json -Compress)" }
        "$($j.Data)"
    }
    $before = & $read
    $current = ConvertFrom-Ext6AgentList $before
    $change = if ($Mode -eq 'Add') { Get-Ext6ListChange -Current $current -Add $Entries } else { Get-Ext6ListChange -Current $current -Remove $Entries }
    $output = ''
    if ($change.Changed) {
        $ErrorActionPreference = 'Continue'
        $output = if ($change.Result.Count) { & $exe config set extensions.blocklist ($change.Result -join ',') 2>&1 | Out-String }
        else { & $exe config clear extensions.blocklist 2>&1 | Out-String }
        $exit = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        if ($exit) { throw "azcmagent config $Mode failed (exit $exit): $output" }
    }
    $after = & $read
    @{ Before = $before; After = $after; Added = @($change.Added); Removed = @($change.Removed); Changed = $change.Changed; Output = ($output -replace '\s+', ' ').Trim() }
}

$gpoBlock = {
    param([string]$Name, [string]$Key, [object[]]$Values, [string]$Mode, [hashtable]$Previous)
    $ErrorActionPreference = 'Stop'
    Import-Module GroupPolicy
    $gpo = Get-GPO -Name $Name
    $read = {
        param([string]$K, [string]$Vn)
        try { $v = Get-GPRegistryValue -Name $Name -Key $K -ValueName $Vn -ErrorAction Stop; @{ Exists = $true; Value = "$($v.Value)"; Type = "$($v.Type)" } }
        catch { @{ Exists = $false } }
    }
    $before = @{}
    foreach ($v in $Values) { $before[$v.ValueName] = & $read $Key $v.ValueName }
    foreach ($v in $Values) {
        if ($Mode -eq 'Set') { Set-GPRegistryValue -Name $Name -Key $Key -ValueName $v.ValueName -Type DWord -Value ([int]$v.Value) | Out-Null }
        elseif ($Mode -eq 'Restore') {
            $p = $Previous[$v.ValueName]
            if ($p -and $p.Exists) { Set-GPRegistryValue -Name $Name -Key $Key -ValueName $v.ValueName -Type DWord -Value ([int]$p.Value) | Out-Null }
            elseif ($before[$v.ValueName].Exists) { Remove-GPRegistryValue -Name $Name -Key $Key -ValueName $v.ValueName | Out-Null }
        }
    }
    $after = @{}
    foreach ($v in $Values) { $after[$v.ValueName] = & $read $Key $v.ValueName }
    $base = @{}
    foreach ($vn in 'WUServer', 'WUStatusServer') { $base[$vn] = (& $read $Key $vn).Value }
    foreach ($vn in 'UseWUServer', 'AUOptions', 'NoAutoUpdate') { $base[$vn] = (& $read "$Key\AU" $vn).Value }
    $gpo = Get-GPO -Name $Name
    @{ Gpo = $gpo.DisplayName; Id = "$($gpo.Id)"; ComputerVersion = [int]$gpo.Computer.DSVersion; Before = $before; After = $after; Baseline = $base }
}

$wsusPrologue = @'
$ErrorActionPreference = 'Stop'
$w = Get-WsusServer
function Find-Ext6Update {
    param([string]$KB, [string]$Product, [string]$Exclude)
    $num = $KB.Substring(2)
    @($w.SearchUpdates($num) | Where-Object { @($_.KnowledgebaseArticles) -contains $num -and @($_.ProductTitles) -contains $Product -and $_.Title -notmatch $Exclude })
}
function Get-Ext6Group { param([string]$Name) @($w.GetComputerTargetGroups() | Where-Object Name -eq $Name) | Select-Object -First 1 }
'@

$wsusPreflightBlock = {
    param([string]$Prologue, [string[]]$Kbs, [string]$Product, [string]$Exclude, [string]$Group, [string[]]$Fqdns)
    . ([scriptblock]::Create($Prologue))
    $cfg = $w.GetConfiguration()
    $sub = $w.GetSubscription()
    $last = $sub.GetLastSynchronizationInfo()
    $updates = foreach ($kb in $Kbs) {
        $c = @(Find-Ext6Update $kb $Product $Exclude)
        @{
            KB = $kb; Count = $c.Count; Titles = @($c | ForEach-Object Title); Ids = @($c | ForEach-Object { "$($_.Id.UpdateId)" })
            Declined = @($c | Where-Object IsDeclined).Count; Superseded = @($c | Where-Object IsSuperseded).Count
            States = @($c | ForEach-Object { "$($_.State)" }); Approved = @($c | Where-Object IsApproved).Count
        }
    }
    $g = Get-Ext6Group $Group
    $targets = foreach ($f in $Fqdns) {
        $ct = @($w.SearchComputerTargets($f) | Where-Object FullDomainName -eq $f)
        if ($ct.Count -eq 1) {
            @{ Computer = $f; Found = $true; LastReportedUtc = "$($ct[0].LastReportedStatusTime.ToString('o'))"; LastSyncUtc = "$($ct[0].LastSyncTime.ToString('o'))"; Groups = @($ct[0].GetComputerTargetGroups() | ForEach-Object Name) }
        }
        else { @{ Computer = $f; Found = $false } }
    }
    @{
        Version = "$($w.Version)"; SyncStatus = "$($sub.GetSynchronizationStatus())"; LastSyncResult = "$($last.Result)"; LastSyncUtc = $last.StartTime.ToUniversalTime().ToString('o')
        ContentDir = $cfg.LocalContentCachePath; DownloadAsNeeded = [bool]$cfg.DownloadUpdateBinariesAsNeeded; HostOnMicrosoftUpdate = [bool]$cfg.HostBinariesOnMicrosoftUpdate
        TargetingMode = "$($cfg.TargetingMode)"; Updates = $updates; GroupExists = [bool]$g; Targets = $targets
        HttpLogging = [bool](Get-WindowsFeature Web-Http-Logging).Installed; FreeGB = [math]::Round((Get-PSDrive ($cfg.LocalContentCachePath.Substring(0, 1))).Free / 1GB, 1)
    }
}

$wsusHardenBlock = {
    param([string]$Prologue, [string]$Group, [string[]]$Fqdns)
    . ([scriptblock]::Create($Prologue))
    $g = Get-Ext6Group $Group
    $created = $false
    if (-not $g) { $g = $w.CreateComputerTargetGroup($Group); $created = $true }
    $members = foreach ($f in $Fqdns) {
        $ct = @($w.SearchComputerTargets($f) | Where-Object FullDomainName -eq $f)
        if ($ct.Count -ne 1) { throw "WSUS computer target $f not found (matches: $($ct.Count))." }
        $added = $false
        if (@($ct[0].GetComputerTargetGroups() | ForEach-Object Name) -notcontains $Group) { $g.AddComputerTarget($ct[0]); $added = $true }
        @{ Computer = $f; Added = $added; Groups = @($ct[0].GetComputerTargetGroups() | ForEach-Object Name) }
    }
    $installedNow = $false
    if (-not (Get-WindowsFeature Web-Http-Logging).Installed) {
        $r = Install-WindowsFeature Web-Http-Logging
        if (-not $r.Success) { throw 'Install-WindowsFeature Web-Http-Logging failed.' }
        $installedNow = $true
    }
    Import-Module WebAdministration
    $site = Get-Website | Where-Object Name -eq 'WSUS Administration'
    if (-not $site) { throw 'IIS site "WSUS Administration" not found.' }
    if (-not $site.logFile.enabled) { Set-ItemProperty 'IIS:\Sites\WSUS Administration' -Name logFile.enabled -Value $true }
    $site = Get-Website | Where-Object Name -eq 'WSUS Administration'
    @{
        Group = $Group; GroupId = "$($g.Id)"; Created = $created; Members = $members; HttpLoggingInstalledNow = $installedNow
        LogDir = Join-Path ([Environment]::ExpandEnvironmentVariables($site.logFile.directory)) "W3SVC$($site.id)"; LogFormat = "$($site.logFile.logFormat)"; LogEnabled = [bool]$site.logFile.enabled
    }
}

$wsusPoolBlock = {
    param([hashtable]$Values)
    $ErrorActionPreference = 'Stop'
    Import-Module WebAdministration
    $path = 'IIS:\AppPools\WsusPool'
    $read = { $p = Get-Item $path; @{ PrivateMemoryKB = [int64]$p.recycling.periodicRestart.privateMemory; QueueLength = [int64]$p.queueLength } }
    $before = & $read
    if ($Values) {
        if ($before.PrivateMemoryKB -ne [int64]$Values.PrivateMemoryKB) { Set-ItemProperty $path -Name recycling.periodicRestart.privateMemory -Value ([uint32]$Values.PrivateMemoryKB) }
        if ($before.QueueLength -ne [int64]$Values.QueueLength) { Set-ItemProperty $path -Name queueLength -Value ([uint32]$Values.QueueLength) }
    }
    $os = Get-CimInstance Win32_OperatingSystem
    @{ Before = $before; After = (& $read); MemoryGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1); FreeGB = [math]::Round($os.FreePhysicalMemory / 1MB, 1) }
}

$wsusApproveBlock = {
    param([string]$Prologue, [string]$Group, [string[]]$Kbs, [string]$Product, [string]$Exclude, [int]$TimeoutMinutes)
    . ([scriptblock]::Create($Prologue))
    $g = Get-Ext6Group $Group
    if (-not $g) { throw "WSUS group $Group does not exist; run -Step Harden first." }
    $contentDir = $w.GetConfiguration().LocalContentCachePath
    $items = foreach ($kb in $Kbs) {
        $c = @(Find-Ext6Update $kb $Product $Exclude)
        if ($c.Count -ne 1) { throw "Expected exactly one $Product update for $kb, found $($c.Count): $(@($c | ForEach-Object Title) -join ' | ')" }
        $u = $c[0]
        if ($u.IsDeclined) { throw "$kb is declined in WSUS." }
        if ($u.RequiresLicenseAgreementAcceptance) { $u.AcceptLicenseAgreement() }
        $foreign = @($u.GetUpdateApprovals() | Where-Object { $_.ComputerTargetGroupId -ne $g.Id })
        if ($foreign.Count) { throw "$kb is approved outside $($Group): $(@($foreign | ForEach-Object { "$($_.GetComputerTargetGroup().Name)=$($_.Action)" }) -join ', ')" }
        $new = $false
        if (-not @($u.GetUpdateApprovals() | Where-Object { $_.ComputerTargetGroupId -eq $g.Id -and "$($_.Action)" -eq 'Install' }).Count) {
            [void]$u.Approve([Microsoft.UpdateServices.Administration.UpdateApprovalAction]::Install, $g)
            $new = $true
        }
        @{ KB = $kb; Update = $u; New = $new }
    }
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $resumed = @{}
    while ($true) {
        foreach ($i in $items) {
            $i.Update.Refresh()
            if ("$($i.Update.State)" -eq 'Failed') {
                if ($resumed[$i.KB]) { throw "$($i.KB) content download failed twice on WSUS." }
                $i.Update.ResumeDownload()
                $resumed[$i.KB] = $true
            }
        }
        if (-not @($items | Where-Object { "$($_.Update.State)" -ne 'Ready' }).Count -or (Get-Date) -gt $deadline) { break }
        Start-Sleep -Seconds 20
    }
    $progress = $w.GetContentDownloadProgress()
    $out = foreach ($i in $items) {
        $u = $i.Update
        $files = foreach ($inst in $u.GetInstallableItems()) {
            foreach ($f in $inst.Files) {
                $hex = -join ($f.Hash | ForEach-Object { $_.ToString('X2') })
                $path = Join-Path $contentDir ('{0}\{1}{2}' -f $hex.Substring(38), $hex, [IO.Path]::GetExtension($f.Name).ToLowerInvariant())
                $exists = Test-Path -LiteralPath $path
                @{
                    Name = $f.Name; Type = "$($f.Type)"; TotalBytes = [int64]$f.TotalBytes; Sha1 = $hex; FileUri = "$($f.FileUri)"
                    Path = $path; Exists = $exists; Size = if ($exists) { (Get-Item -LiteralPath $path).Length } else { 0 }
                }
            }
        }
        @{
            KB = $i.KB; UpdateId = "$($u.Id.UpdateId)"; Revision = [int]$u.Id.RevisionNumber; Title = $u.Title; State = "$($u.State)"; NewApproval = $i.New
            Superseded = [bool]$u.IsSuperseded; Approvals = @($u.GetUpdateApprovals() | ForEach-Object { "$($_.GetComputerTargetGroup().Name)=$($_.Action)" }); Files = @($files)
        }
    }
    @{ Updates = @($out); DownloadedBytes = [int64]$progress.DownloadedBytes; TotalBytes = [int64]$progress.TotalBytesToDownload; Resumed = @($resumed.Keys) }
}

$wsusVerifyBlock = {
    param([string]$Prologue, [string]$Group, [string[]]$Fqdns, [hashtable]$UpdateIds)
    . ([scriptblock]::Create($Prologue))
    $g = Get-Ext6Group $Group
    if (-not $g) { throw "WSUS group $Group does not exist." }
    $names = @{}
    $updates = foreach ($kb in $UpdateIds.Keys) {
        $rid = New-Object Microsoft.UpdateServices.Administration.UpdateRevisionId ([guid]$UpdateIds[$kb].Id), ([int]$UpdateIds[$kb].Revision)
        $u = $w.GetUpdate($rid)
        $per = foreach ($x in $u.GetUpdateInstallationInfoPerComputerTarget($g)) {
            $id = "$($x.ComputerTargetId)"
            if (-not $names[$id]) { $names[$id] = $w.GetComputerTarget($id).FullDomainName }
            @{ Computer = $names[$id]; State = "$($x.UpdateInstallationState)"; Approval = "$($x.UpdateApprovalAction)" }
        }
        @{ KB = $kb; Title = $u.Title; State = "$($u.State)"; Approvals = @($u.GetUpdateApprovals() | ForEach-Object { "$($_.GetComputerTargetGroup().Name)=$($_.Action)" }); PerComputer = @($per) }
    }
    $computers = foreach ($f in $Fqdns) {
        $ct = @($w.SearchComputerTargets($f) | Where-Object FullDomainName -eq $f)
        if ($ct.Count -eq 1) {
            @{ Computer = $f; LastReportedUtc = $ct[0].LastReportedStatusTime.ToString('o'); LastSyncUtc = $ct[0].LastSyncTime.ToString('o'); Groups = @($ct[0].GetComputerTargetGroups() | ForEach-Object Name) }
        }
    }
    @{ Members = @($g.GetComputerTargets() | ForEach-Object FullDomainName); Updates = @($updates); Computers = @($computers) }
}

$wsusRollbackBlock = {
    param([string]$Prologue, [string]$Group, [bool]$Delete)
    . ([scriptblock]::Create($Prologue))
    $g = Get-Ext6Group $Group
    if (-not $g) { return @{ Existed = $false; Deleted = $false } }
    $members = @($g.GetComputerTargets() | ForEach-Object FullDomainName)
    if ($Delete) { $g.Delete() }
    @{ Existed = $true; Deleted = $Delete; Members = $members }
}

$wsusLogBlock = {
    param([string]$LogDir, [string]$SinceUtc, [string[]]$ClientIPs, [string]$ParseFn, [string]$SummaryFn, [hashtable]$ExpectedUri, [string]$ProbeStem)
    $ErrorActionPreference = 'Stop'
    Set-Item -Path function:ConvertFrom-Ext6W3CLog -Value $ParseFn
    Set-Item -Path function:Get-Ext6IisSummary -Value $SummaryFn
    & netsh.exe http flush logbuffer | Out-Null
    Start-Sleep -Seconds 2
    $since = [datetime]::Parse($SinceUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    if (-not (Test-Path -LiteralPath $LogDir)) { return @{ Files = @(); Lines = 0; Summaries = @(); ProbeHits = @{} } }
    # HTTP.sys keeps the active log open, so NTFS LastWriteTime lags; select by the UTC date in the name (localTimeRollover=False).
    $sinceDay = $since.Date.AddDays(-1)
    $files = @(Get-ChildItem -LiteralPath $LogDir -Filter 'u_ex*.log' | Where-Object {
            $d = [datetime]::MinValue
            $_.LastWriteTimeUtc -ge $since.AddMinutes(-5) -or ($_.BaseName -match '^u_ex(\d{6})' -and
                [datetime]::TryParseExact($Matches[1], 'yyMMdd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d) -and $d -ge $sinceDay)
        } | Sort-Object Name)
    $lines = @(foreach ($f in $files) { Get-Content -LiteralPath $f.FullName })
    $entries = @(ConvertFrom-Ext6W3CLog $lines)
    $probe = @{}
    foreach ($ip in $ClientIPs) {
        $probe[$ip] = @($entries | Where-Object { $_.'c-ip' -eq $ip -and $_.Utc -ge $since -and $ProbeStem -and $_.'cs-uri-stem' -eq $ProbeStem }).Count
    }
    @{
        Files = @($files | ForEach-Object Name); Lines = $lines.Count; Entries = $entries.Count; ProbeHits = $probe
        Summaries = @(foreach ($ip in $ClientIPs) { Get-Ext6IisSummary -Entry $entries -ClientIP $ip -SinceUtc $since -ExpectedUri $ExpectedUri })
    }
}

# ---------- host helpers ----------

function Get-Ext6InstallStatus {
    param([string]$Name)
    $vm = Get-VM -Name $Name
    if ("$($vm.State)" -ne 'Running' -or "$($vm.Heartbeat)" -notlike 'Ok*') { return @{ Reachable = $false; Heartbeat = "$($vm.State)/$($vm.Heartbeat)" } }
    try {
        $s = Invoke-Ext6Guest $Name $statusBlock -Arguments @($kbs, $config.Install.GuestDir, $config.Install.TaskPath, $config.Install.TaskName)
    }
    catch { return @{ Reachable = $false; Heartbeat = "$($vm.Heartbeat)"; Error = $_.Exception.Message } }
    $h = @{}
    foreach ($k in 'Reachable', 'NowUtc', 'LastBootUtc', 'RebootPending', 'TaskState', 'Build') { $h[$k] = $s[$k] }
    $h.Installed = @($s.Installed)
    $h.Results = @{}
    foreach ($k in @($s.Results.Keys)) { $h.Results[$k] = ConvertTo-Ext6Hashtable ($s.Results[$k] | ConvertFrom-Json) }
    $h.Progress = if ($s.Progress) { ConvertTo-Ext6Hashtable ($s.Progress | ConvertFrom-Json) } else { @{} }
    $h
}

function Get-Ext6ExpectedUri {
    param([hashtable]$Updates)
    $map = @{}
    foreach ($kb in $Updates.Keys) { $map[$kb] = @($Updates[$kb].ExpectedUris) }
    $map
}

function Invoke-Ext6ClientGpupdate {
    param([hashtable]$Expected)
    foreach ($t in $config.Targets) {
        $g = Invoke-Ext6Guest $t.Name $gpupdateBlock -Arguments @($Expected)
        if ($g.Exit -ne 0 -or $g.Mismatch.Count) { throw "$($t.Name) policy not applied after gpupdate (exit $($g.Exit)): $($g.Mismatch -join '; ') $($g.Output)" }
        @{ VM = $t.Name; Values = $g.Values }
    }
}

Initialize-Ext6RestrictedFolder $labRoot
Initialize-Ext6RestrictedFolder "$labRoot\secrets"
Initialize-Ext6RestrictedFolder $stageRoot
Initialize-Ext6RestrictedFolder $stateDir
Initialize-Ext6RestrictedFolder $evidence

$lockPath = Join-Path $stateDir 'ext6.lock'
$lock = $null
$lockDeadline = [datetime]::UtcNow.AddSeconds(120)
while (-not $lock) {
    try { $lock = [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None') }
    catch {
        if ($_.Exception.GetBaseException() -isnot [IO.IOException]) { throw }
        if ([datetime]::UtcNow -ge $lockDeadline) { throw "Another ext6-wsus operation holds $lockPath." }
        Start-Sleep -Seconds 3
    }
}
try {
    $state = Read-Ext6State
    $parseFn = ${function:ConvertFrom-Ext6W3CLog}.ToString()
    $summaryFn = ${function:Get-Ext6IisSummary}.ToString()
    switch ($Step) {
        'Stage' {
            if (-not (Copy-Ext6Toolkit)) { throw 'Run Stage from the workstation via Invoke-Ext6WsusRemote.ps1.' }
            Write-Host "Staged ext6-wsus toolkit in $stageRoot"
        }
        'Preflight' {
            Invoke-Ext6Check $evidence $hostName 'Preflight' {
                $fail = @()
                $ws = Invoke-Ext6Guest $config.WsusName $wsusPreflightBlock -Arguments @($wsusPrologue, $kbs, $config.Product, $config.ExcludeTitlePattern, $config.WsusGroup, @($fqdn.Values))
                if ($ws.LastSyncResult -ne 'Succeeded') { $fail += "WSUS last sync $($ws.LastSyncResult)" }
                if ($ws.HostOnMicrosoftUpdate) { $fail += 'WSUS is configured to let clients download binaries from Microsoft Update' }
                foreach ($u in $ws.Updates) {
                    if ($u.Count -ne 1) { $fail += "$($u.KB): $($u.Count) catalog match(es)" }
                    if ($u.Declined) { $fail += "$($u.KB) is declined" }
                }
                foreach ($x in $ws.Targets) { if (-not $x.Found) { $fail += "WSUS target $($x.Computer) not registered" } }
                if ($ws.FreeGB -lt 10) { $fail += "WSUS content drive has $($ws.FreeGB) GB free" }
                Write-Host "WSUS $($ws.Version) sync=$($ws.LastSyncResult)@$($ws.LastSyncUtc) mode=$($ws.TargetingMode) asNeeded=$($ws.DownloadAsNeeded) MUbinaries=$($ws.HostOnMicrosoftUpdate) group=$($ws.GroupExists) httpLogging=$($ws.HttpLogging) free=$($ws.FreeGB)GB"
                $ws.Updates | ForEach-Object { Write-Host "  $($_.KB) matches=$($_.Count) state=$($_.States -join ',') approved=$($_.Approved) superseded=$($_.Superseded) $($_.Titles -join ' | ')" }
                $clients = foreach ($t in $config.Targets) {
                    $c = Invoke-Ext6Guest $t.Name $clientBlock -Arguments @($config.WsusUrl, $kbs, '', $true, $false, @(), $config.Install.GuestDir)
                    $f = @(Test-Ext6ClientPolicy $c.Policy $config.WsusUrl)
                    $def = @($c.WuaServices | Where-Object Default)
                    if ($def.Count -ne 1 -or $def[0].Id -ne $wsusServiceId) { $f += "default AU service is '$(@($def | ForEach-Object Name) -join ',')'" }
                    if ($c.Agent.Status -ne 'Connected') { $f += "Arc agent $($c.Agent.Status)" }
                    if ($c.Scan.ResultCode -ne 2) { $f += "managed scan result $($c.Scan.ResultCode)" }
                    if ($c.FreeGB -lt 10) { $f += "C: has $($c.FreeGB) GB free" }
                    if ($c.RebootPending) { $f += 'reboot pending' }
                    $fail += @($f | ForEach-Object { "$($t.Name): $_" })
                    Write-Host "$($t.Name) build=$($c.Build) WUServer=$($c.Policy.WUServer) DoNotConnect=$($c.Policy.DoNotConnectToWindowsUpdateInternetLocations) DisableDualScan=$($c.Policy.DisableDualScan) AUservice=$(@($def | ForEach-Object Name) -join ',') scan=$($c.Scan.ResultCode)/$(@($c.Scan.Pending).Count) installed=[$($c.Installed -join ',')] agent=$($c.Agent.Status) blocklist=$($c.Agent.BlocklistData) C=$($c.FreeGB)GB"
                    @{ VM = $t.Name; State = $c; Failures = $f }
                }
                $ext5 = Read-Ext5Deployment
                Write-Host "ext5 ESU-only allowlist deployed=$($ext5.Deployed) GroupC=$($ext5.GroupC)"
                if ($fail.Count) { throw "Preflight failed: $($fail -join '; ')" }
                @{ Wsus = $ws; Clients = @($clients); Ext5 = $ext5 }
            }
        }
        'Harden' {
            Invoke-Ext6Check $evidence $hostName 'Harden' {
                $staged = Copy-Ext6Toolkit
                $ws = Invoke-Ext6Guest $config.WsusName $wsusHardenBlock -Arguments @($wsusPrologue, $config.WsusGroup, @($fqdn.Values))
                if ($ws.Created) { $state.Harden.GroupCreated = $true }
                if ($ws.HttpLoggingInstalledNow) { $state.Harden.HttpLoggingInstalled = $true }
                $state.Harden.LogDir = $ws.LogDir
                Save-Ext6State $state
                Write-Host "WSUS group $($ws.Group) created=$($ws.Created) members: $(@($ws.Members | ForEach-Object { "$($_.Computer)[$($_.Groups -join ',')]" }) -join ' ')"
                Write-Host "WSUS IIS logging installedNow=$($ws.HttpLoggingInstalledNow) enabled=$($ws.LogEnabled) format=$($ws.LogFormat) dir=$($ws.LogDir)"

                # WSUS capacity: static VM memory grown at runtime (Hyper-V runtime resize) and the documented WsusPool limits.
                $tune = $config.WsusTuning
                $wsusVm = Get-VM -Name $config.WsusName
                $wantBytes = [int64]$tune.MemoryGB * 1GB
                $memBefore = [int64]$wsusVm.MemoryStartup
                if (-not $wsusVm.DynamicMemoryEnabled -and $memBefore -lt $wantBytes) {
                    $hostFree = [int64](Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1KB
                    if ($hostFree - ($wantBytes - $memBefore) -lt [int64]$tune.HostReserveGB * 1GB) {
                        throw "m2 has $([math]::Round($hostFree / 1GB, 1)) GB free; growing $($config.WsusName) to $($tune.MemoryGB) GB would leave less than $($tune.HostReserveGB) GB."
                    }
                    if (-not $state.Harden.WsusMemoryPreviousBytes) { $state.Harden.WsusMemoryPreviousBytes = $memBefore; Save-Ext6State $state }
                    try { Set-VMMemory -VMName $config.WsusName -StartupBytes $wantBytes }
                    catch { throw "Runtime memory resize of $($config.WsusName) failed ($($_.Exception.Message)); stop the VM, run Set-VMMemory -StartupBytes $wantBytes, start it and re-run Harden." }
                }
                $pool = Invoke-Ext6Guest $config.WsusName $wsusPoolBlock -Arguments @(@{ PrivateMemoryKB = $tune.PrivateMemoryKB; QueueLength = $tune.QueueLength })
                if (-not $state.Harden.WsusPoolPrevious) { $state.Harden.WsusPoolPrevious = $pool.Before; Save-Ext6State $state }
                for ($i = 0; $i -lt 6 -and -not $wsusVm.DynamicMemoryEnabled -and $pool.MemoryGB -lt $tune.MemoryGB * 0.95; $i++) {
                    Start-Sleep -Seconds 10
                    $pool = Invoke-Ext6Guest $config.WsusName $wsusPoolBlock -Arguments @($null)
                }
                if ($pool.After.PrivateMemoryKB -ne $tune.PrivateMemoryKB -or $pool.After.QueueLength -ne $tune.QueueLength) { throw "WsusPool tuning not applied: $($pool.After | ConvertTo-Json -Compress)" }
                if (-not $wsusVm.DynamicMemoryEnabled -and $pool.MemoryGB -lt $tune.MemoryGB * 0.95) { throw "$($config.WsusName) guest sees $($pool.MemoryGB) GB after the resize to $($tune.MemoryGB) GB." }
                Write-Host "WSUS capacity: VM memory $($memBefore / 1GB) -> $([math]::Round((Get-VM -Name $config.WsusName).MemoryStartup / 1GB)) GB (guest $($pool.MemoryGB) GB, free $($pool.FreeGB) GB, dynamic=$($wsusVm.DynamicMemoryEnabled)); WsusPool privateMemory $($pool.Before.PrivateMemoryKB) -> $($pool.After.PrivateMemoryKB) KB, queueLength $($pool.Before.QueueLength) -> $($pool.After.QueueLength)"

                $gpo = Invoke-Ext6Guest $config.DcName $gpoBlock -DomainDC -Arguments @($config.Gpo.Name, $config.Gpo.Key, $config.Gpo.Harden, 'Set', @{})
                if (-not $state.Harden.GpoPrevious) { $state.Harden.GpoPrevious = $gpo.Before; Save-Ext6State $state }
                foreach ($h in $config.Gpo.Harden) {
                    if (-not $gpo.After[$h.ValueName].Exists -or $gpo.After[$h.ValueName].Value -ne "$($h.Value)") { throw "GPO value $($h.ValueName) was not set." }
                }
                Write-Host "GPO '$($gpo.Gpo)' v$($gpo.ComputerVersion): $(@($config.Gpo.Harden | ForEach-Object { "$($_.ValueName)=$($gpo.After[$_.ValueName].Value)" }) -join ' ') baseline WUServer=$($gpo.Baseline.WUServer) UseWUServer=$($gpo.Baseline.UseWUServer) AUOptions=$($gpo.Baseline.AUOptions)"

                $expected = @{}
                foreach ($h in $config.Gpo.Harden) { $expected[$h.ValueName] = "$($h.Value)" }
                $applied = @(Invoke-Ext6ClientGpupdate $expected)
                Write-Host "Client policy applied: $(@($applied | ForEach-Object VM) -join ', ')"

                $agents = foreach ($t in $config.Targets) {
                    $bl = Invoke-Ext6Guest $t.Name $blocklistBlock -Arguments @('Add', $config.Blocklist, ${function:ConvertFrom-Ext6AgentList}.ToString(), ${function:Get-Ext6ListChange}.ToString())
                    if (-not $state.Harden.Blocklist[$t.Name]) { $state.Harden.Blocklist[$t.Name] = @{ Previous = $bl.Before; Added = @() } }
                    $state.Harden.Blocklist[$t.Name].Added = @(@($state.Harden.Blocklist[$t.Name].Added) + @($bl.Added) | Where-Object { $_ } | Sort-Object -Unique)
                    Save-Ext6State $state
                    $now = ConvertFrom-Ext6AgentList $bl.After
                    foreach ($b in $config.Blocklist) { if ($now -notcontains $b) { throw "$($t.Name) azcmagent blocklist lacks $b after set." } }
                    Write-Host "$($t.Name) azcmagent extensions.blocklist=$($bl.After) (changed=$($bl.Changed))"
                    @{ VM = $t.Name; Blocklist = $bl }
                }

                # IIS logging self-test: a client fetch must appear in the WSUS W3C log with the client's address.
                $probeStem = '/selfupdate/wuident.cab'
                $t0 = [datetime]::UtcNow.AddSeconds(-5)
                $probeVm = $config.Targets[0]
                $code = Invoke-Ext6Guest $probeVm.Name { param($u) [int](Invoke-WebRequest -UseBasicParsing -Uri $u -TimeoutSec 30).StatusCode } -Arguments @("$($config.WsusUrl)$probeStem")
                $hits = 0
                for ($i = 0; $i -lt 6 -and -not $hits; $i++) {
                    if ($i) { Start-Sleep -Seconds 15 }
                    $log = Invoke-Ext6Guest $config.WsusName $wsusLogBlock -Arguments @($ws.LogDir, $t0.ToString('o'), @($probeVm.IP), $parseFn, $summaryFn, @{}, $probeStem)
                    $hits = [int]$log.ProbeHits[$probeVm.IP]
                }
                if ($code -ne 200 -or -not $hits) { throw "IIS logging self-test failed (HTTP $code, log hits $hits in $($log.Files -join ','))." }
                Write-Host "IIS logging self-test: $($probeVm.Name) GET $probeStem -> $code, logged $hits time(s) in $($log.Files -join ',')"

                $now = [datetime]::UtcNow.ToString('o')
                if (-not $state.Harden.HardenedUtc) { $state.Harden.HardenedUtc = $now }
                $state.Harden.LastHardenUtc = $now
                Save-Ext6State $state
                @{ Staged = $staged; Wsus = $ws; Capacity = @{ MemoryBeforeBytes = $memBefore; MemoryAfterBytes = [int64](Get-VM -Name $config.WsusName).MemoryStartup; Pool = $pool }; Gpo = $gpo; Clients = $applied; Agents = @($agents); IisSelfTest = @{ Status = $code; Hits = $hits; Files = $log.Files }; HardenedUtc = $state.Harden.HardenedUtc }
            }
        }
        'Approve' {
            Invoke-Ext6Check $evidence $hostName 'Approve' {
                if (-not $state.Harden.HardenedUtc) { throw 'Run -Step Harden first.' }
                $r = Invoke-Ext6Guest $config.WsusName $wsusApproveBlock -Arguments @($wsusPrologue, $config.WsusGroup, $kbs, $config.Product, $config.ExcludeTitlePattern, $MaxMinutes)
                $updates = @{}
                $pending = $false
                foreach ($u in $r.Updates) {
                    $files = @($u.Files | Where-Object { $_.Type -ne 'Express' })
                    $uris = @(foreach ($f in $files) {
                            Get-Ext6WsusContentUri -HashHex $f.Sha1 -FileName $f.Name
                            if ($f.FileUri) { ([uri]$f.FileUri).AbsolutePath }
                        }) | Sort-Object -Unique
                    $missing = @($files | Where-Object { -not $_.Exists -or $_.Size -ne $_.TotalBytes })
                    if ($u.State -ne 'Ready' -or $missing.Count) { $pending = $true }
                    if (@($u.Approvals | Where-Object { $_ -ne "$($config.WsusGroup)=Install" }).Count) { throw "$($u.KB) has unexpected approvals: $($u.Approvals -join ', ')" }
                    $updates[$u.KB] = @{ UpdateId = $u.UpdateId; Revision = $u.Revision; Title = $u.Title; State = $u.State; ExpectedUris = @($uris); Files = $u.Files }
                    $mb = [int64]0
                    foreach ($f in $files) { $mb += [int64]$f.TotalBytes }
                    Write-Host "$($u.KB) [$($u.State)] approvals=$($u.Approvals -join ',') new=$($u.NewApproval) files=$($files.Count) ($([math]::Round($mb / 1MB, 1)) MB, on disk $($files.Count - $missing.Count)/$($files.Count)) $($u.Title)"
                }
                if (-not $state.Approve.ApprovedUtc) { $state.Approve.ApprovedUtc = [datetime]::UtcNow.ToString('o') }
                $state.Approve.LastApprovedUtc = [datetime]::UtcNow.ToString('o')
                $state.Approve.Updates = $updates
                $state.Approve.Ready = -not $pending
                Save-Ext6State $state
                Write-Host "WSUS content progress $([math]::Round($r.DownloadedBytes / 1MB, 1))/$([math]::Round($r.TotalBytes / 1MB, 1)) MB; ready=$(-not $pending)$(if ($pending) { ' -> re-run -Step Approve' })"
                @{ Pending = $pending; Updates = $r.Updates; DownloadedBytes = $r.DownloadedBytes; TotalBytes = $r.TotalBytes; Resumed = $r.Resumed }
            }
        }
        'Install' {
            Invoke-Ext6Check $evidence $hostName 'Install' {
                if (-not $state.Approve.Ready) { throw 'WSUS content is not ready; run -Step Approve until it passes.' }
                $script = Get-Content -LiteralPath "$PSScriptRoot\Ext6Wsus-GuestInstall.ps1" -Raw
                if (-not $state.Install.StartedUtc) { $state.Install.StartedUtc = [datetime]::UtcNow.ToString('o') }
                if (-not $state.Install.Vms) { $state.Install.Vms = @{} }
                foreach ($t in $config.Targets) {
                    $vs = $state.Install.Vms[$t.Name]
                    if (-not $vs) { $vs = @{ Attempts = @{}; Reboots = 0; Log = @() }; $state.Install.Vms[$t.Name] = $vs }
                    if (-not $vs.Attempts) { $vs.Attempts = @{} }
                    if ($vs.Outcome -eq 'Failed') { $vs.RunId = $null; $vs.RunKb = $null }
                    if ($vs.Outcome -ne 'Done') { $vs.Outcome = 'Running'; $vs.Error = $null }
                }
                Save-Ext6State $state
                $deadline = [datetime]::UtcNow.AddMinutes($MaxMinutes)
                $lastKey = @{}
                while ($true) {
                    $active = @($config.Targets | Where-Object { $state.Install.Vms[$_.Name].Outcome -eq 'Running' })
                    if (-not $active.Count) { break }
                    foreach ($t in $active) {
                        $vs = $state.Install.Vms[$t.Name]
                        $st = Get-Ext6InstallStatus $t.Name
                        $nowUtc = [datetime]::UtcNow
                        if ($st.Reachable -and $vs.RebootIssuedUtc -and (ConvertTo-Ext6Utc $st.LastBootUtc) -gt (ConvertTo-Ext6Utc $vs.RebootIssuedUtc)) {
                            $vs.LastRebootUtc = $st.LastBootUtc
                            $vs.RebootIssuedUtc = $null
                            $vs.RebootIssuedHostUtc = $null
                        }
                        $act = Get-Ext6InstallAction -Update $config.TestUpdates -Status $st -VmState $vs -MaxAttempts $config.Install.MaxAttemptsPerUpdate -MaxReboots $config.Install.MaxReboots
                        $detail = $act.Reason
                        switch ($act.Action) {
                            'Wait' {
                                if ($st.Progress.Phase -and $st.TaskState -eq 'Running') { $detail += " (phase $($st.Progress.Phase))" }
                                if (-not $st.Reachable) {
                                    if ($vs.RebootIssuedHostUtc) {
                                        if (($nowUtc - (ConvertTo-Ext6Utc $vs.RebootIssuedHostUtc)).TotalMinutes -gt $config.Install.RebootTimeoutMinutes) {
                                            $vs.Outcome = 'Failed'; $vs.Error = "did not return within $($config.Install.RebootTimeoutMinutes) min after reboot ($($st.Heartbeat))"
                                        }
                                    }
                                    elseif (-not $vs.UnreachableSinceUtc) { $vs.UnreachableSinceUtc = $nowUtc.ToString('o') }
                                    elseif (($nowUtc - (ConvertTo-Ext6Utc $vs.UnreachableSinceUtc)).TotalMinutes -gt 10) {
                                        $vs.Outcome = 'Failed'; $vs.Error = "unreachable for 10 min ($($st.Heartbeat) $($st.Error))"
                                    }
                                }
                                else { $vs.UnreachableSinceUtc = $null }
                            }
                            'Reboot' {
                                $r = Invoke-Ext6Guest $t.Name $rebootBlock
                                $vs.RebootIssuedUtc = $r.GuestUtc
                                $vs.RebootIssuedHostUtc = $nowUtc.ToString('o')
                                $vs.Reboots = [int]$vs.Reboots + 1
                            }
                            'Start' {
                                $runId = [guid]::NewGuid().ToString('N')
                                [void](Invoke-Ext6Guest $t.Name $startBlock -Arguments @($script, $config.Install.GuestDir, $config.Install.TaskPath, $config.Install.TaskName,
                                        $act.KB, $runId, $config.WsusUrl, ($allowedHosts -join ','), $wsusUri.Port))
                                $vs.RunId = $runId
                                $vs.RunKb = $act.KB
                                $vs.Attempts[$act.KB] = [int]$vs.Attempts[$act.KB] + 1
                            }
                            'Done' { $vs.Outcome = 'Done'; $vs.CompletedUtc = $nowUtc.ToString('o') }
                            'Fail' { $vs.Outcome = 'Failed'; $vs.Error = $act.Reason }
                        }
                        if ($st.Reachable) {
                            $vs.Build = $st.Build
                            $vs.Installed = @($st.Installed)
                            $vs.Results = $st.Results
                        }
                        $key = "$($act.Action)|$detail|$($vs.Outcome)"
                        if ($lastKey[$t.Name] -ne $key) {
                            $lastKey[$t.Name] = $key
                            $line = '{0:HH:mm:ss} {1} {2}: {3}{4}' -f $nowUtc, $t.Name, $act.Action, $detail, $(if ($vs.Outcome -eq 'Failed') { " -> FAILED: $($vs.Error)" } else { '' })
                            Write-Host $line
                            $vs.Log = @(@($vs.Log) + $line | Select-Object -Last 60)
                        }
                        Save-Ext6State $state
                    }
                    if ([datetime]::UtcNow -ge $deadline) { break }
                    Start-Sleep -Seconds $config.Install.PollSeconds
                }
                $summary = foreach ($t in $config.Targets) {
                    $vs = $state.Install.Vms[$t.Name]
                    $res = foreach ($kb in $kbs) {
                        $r = $vs.Results[$kb]
                        if ($r) { '{0}:{1} dl={2} inst={3} {4} urls={5} ({6})' -f $kb, $(if ($r.Success) { 'OK' } else { 'FAIL' }), $r.DownloadResult, $r.InstallResult, $r.InstallHResult, @($r.DownloadUrls | Where-Object { $_ }).Count, $r.UrlEvidence }
                    }
                    Write-Host "$($t.Name) $($vs.Outcome) build=$($vs.Build) installed=[$(@($vs.Installed) -join ',')] reboots=$($vs.Reboots) $($res -join ' ')$(if ($vs.Error) { " error=$($vs.Error)" })"
                    @{ VM = $t.Name; Outcome = $vs.Outcome; Build = $vs.Build; Installed = $vs.Installed; Reboots = $vs.Reboots; Attempts = $vs.Attempts; Results = $vs.Results; Log = $vs.Log; Error = $vs.Error }
                }
                $failed = @($summary | Where-Object { $_.Outcome -eq 'Failed' })
                $running = @($summary | Where-Object { $_.Outcome -eq 'Running' })
                if (-not $failed.Count -and -not $running.Count -and -not $state.Install.CompletedUtc) { $state.Install.CompletedUtc = [datetime]::UtcNow.ToString('o') }
                Save-Ext6State $state
                if ($failed.Count) { throw "Install failed on $(@($failed | ForEach-Object VM) -join ', '): $(@($failed | ForEach-Object { $_.Error }) -join ' | ')" }
                if ($running.Count) { Write-Host "Install still in progress on $(@($running | ForEach-Object VM) -join ', ') -> re-run -Step Install" }
                @{ Pending = [bool]$running.Count; StartedUtc = $state.Install.StartedUtc; CompletedUtc = $state.Install.CompletedUtc; Vms = @($summary) }
            }
        }
        'Verify' {
            if (-not $state.Harden.HardenedUtc -or -not $state.Approve.Updates -or -not $state.Install.CompletedUtc) { throw 'Run Harden, Approve and Install (until PASS) before Verify.' }
            $hardened = ConvertTo-Ext6Utc $state.Harden.HardenedUtc
            $installStart = (ConvertTo-Ext6Utc $state.Install.StartedUtc).AddMinutes(-5)
            $ext5 = Read-Ext5Deployment
            $failures = @{}
            $clients = @{}
            foreach ($t in $config.Targets) {
                $c = Invoke-Ext6Guest $t.Name $clientBlock -Arguments @($config.WsusUrl, $kbs, $state.Harden.HardenedUtc, $true, $true, $config.BypassProbes, $config.Install.GuestDir)
                $clients[$t.Name] = $c
                $f = @(Test-Ext6ClientPolicy $c.Policy $config.WsusUrl $config.Gpo.Harden -Hardened)
                if (@($c.Rsop) -notcontains $config.Gpo.Name) { $f += "GPO '$($config.Gpo.Name)' not in RSoP ($($c.Rsop -join ', '))" }
                $def = @($c.WuaServices | Where-Object Default)
                if ($def.Count -ne 1 -or $def[0].Id -ne $wsusServiceId -or -not $def[0].Managed) { $f += "default AU service is '$(@($def | ForEach-Object Name) -join ',')'" }
                if (@($c.WuaServices | Where-Object { $_.Id -eq $microsoftUpdateServiceId }).Count) { $f += 'Microsoft Update service is registered in WUA' }
                foreach ($kb in $kbs) {
                    if (-not (Test-Ext6UpdateInstalled -Update $config.TestUpdates -KB $kb -Installed $c.Installed)) { $f += "$kb not installed" }
                    $h = @($c.History | Where-Object { $_.Title -match $kb -and $_.Operation -eq 1 -and $_.ResultCode -in 2, 3 })
                    if (-not $h.Count) { $f += "$kb has no successful WUA install record" }
                    elseif (@($h | Where-Object { $_.ServerSelection -ne 1 -and $_.ServiceID -ne $wsusServiceId }).Count) { $f += "$kb was installed from a non-WSUS source" }
                }
                if ($c.RebootPending) { $f += 'reboot pending' }
                if ($c.Scan.ResultCode -ne 2) { $f += "managed WSUS scan result $($c.Scan.ResultCode)" }
                $left = @($c.Scan.Pending | Where-Object { $title = $_; @($kbs | Where-Object { $title -match $_ }).Count })
                if ($left.Count) { $f += "approved test update still applicable: $($left -join ' | ')" }
                $hist = Test-Ext6WuaHistory -Entry $c.History -SinceUtc $hardened -ManagedServiceId $wsusServiceId
                $f += @($hist.Fail | ForEach-Object { "non-WSUS install since hardening: $_" })
                if ($c.Bypass.Succeeded -and $c.Bypass.ResultCode -in 2, 3) { $f += "direct Microsoft/Windows Update search succeeded ($($c.Bypass.Count) updates)" }
                $open = @($c.Probes | Where-Object Reachable)
                if ($ext5.Deployed -and $open.Count) { $f += "Microsoft Update endpoints reachable despite the ESU-only allowlist: $(@($open | ForEach-Object Id) -join ', ')" }
                if ($c.Agent.Status -ne 'Connected') { $f += "Arc agent $($c.Agent.Status)" }
                if ($c.Agent.Esu -ne 'Active') { $f += "ESU $($c.Agent.Esu)" }
                $bl = ConvertFrom-Ext6AgentList $c.Agent.BlocklistData
                foreach ($b in $config.Blocklist) { if ($bl -notcontains $b) { $f += "azcmagent blocklist lacks $b" } }
                $plugins = @($c.Plugins | Where-Object { $p = $_; @($config.Blocklist | Where-Object { $p -eq ($_ -replace '/', '.') }).Count })
                if ($plugins.Count) { $f += "Update Manager extension still installed locally: $($plugins -join ', ')" }
                $failures[$t.Name] = $f
                $c.Warnings = @($hist.Warn | ForEach-Object { "Defender definitions from Microsoft Update since hardening: $_" })
            }

            # WSUS server view: group scope, approvals and per-computer installation state reported by the clients.
            $ids = @{}
            foreach ($kb in $kbs) { $ids[$kb] = @{ Id = $state.Approve.Updates[$kb].UpdateId; Revision = $state.Approve.Updates[$kb].Revision } }
            $wv = $null
            for ($i = 0; $i -lt 8; $i++) {
                if ($i) { Start-Sleep -Seconds 45 }
                $wv = Invoke-Ext6Guest $config.WsusName $wsusVerifyBlock -Arguments @($wsusPrologue, $config.WsusGroup, @($fqdn.Values), $ids)
                $notInstalled = @(foreach ($t in $config.Targets) {
                        $map = Get-Ext6WsusStateMap $wv $fqdn[$t.Name]
                        foreach ($kb in $kbs) { if (-not (Test-Ext6UpdateInstalled -Update $config.TestUpdates -KB $kb -WsusState $map)) { "$($t.Name)/$kb" } }
                    })
                if (-not $notInstalled.Count) { break }
                if ($i -eq 0) { foreach ($t in $config.Targets) { [void](Invoke-Ext6Guest $t.Name { & "$env:SystemRoot\System32\wuauclt.exe" /reportnow; (New-Object -ComObject Microsoft.Update.AutoUpdate).DetectNow() }) } }
            }
            $wsusFail = @()
            foreach ($u in $wv.Updates) {
                if (@($u.Approvals) -join ',' -ne "$($config.WsusGroup)=Install") { $wsusFail += "$($u.KB) approvals: $($u.Approvals -join ',')" }
            }
            foreach ($t in $config.Targets) {
                $name = $fqdn[$t.Name]
                if (@($wv.Members) -notcontains $name) { $failures[$t.Name] += "not a member of WSUS group $($config.WsusGroup)" }
                $map = Get-Ext6WsusStateMap $wv $name
                foreach ($kb in $kbs) {
                    if (-not (Test-Ext6UpdateInstalled -Update $config.TestUpdates -KB $kb -WsusState $map)) { $failures[$t.Name] += "WSUS reports $kb as '$(if ($map[$kb]) { $map[$kb] } else { 'no record' })'" }
                }
            }

            # IIS W3C log: every client downloaded the approved files from the WSUS /Content virtual directory.
            $iis = Invoke-Ext6Guest $config.WsusName $wsusLogBlock -Arguments @($state.Harden.LogDir, $installStart.ToString('o'), @($config.Targets | ForEach-Object IP), $parseFn, $summaryFn, (Get-Ext6ExpectedUri $state.Approve.Updates), '')
            $iisByIp = @{}
            foreach ($s in $iis.Summaries) { $iisByIp[$s.ClientIP] = $s }
            foreach ($t in $config.Targets) {
                $s = $iisByIp[$t.IP]
                foreach ($kb in $kbs) {
                    if (-not $s -or -not @($s.Matched[$kb]).Count) { $failures[$t.Name] += "no WSUS /Content download of $kb from $($t.IP) in the IIS log" }
                }
            }

            $out = foreach ($t in $config.Targets) {
                $c = $clients[$t.Name]
                $s = $iisByIp[$t.IP]
                $f = @($failures[$t.Name])
                $detail = @{
                    Build = $c.Build; Installed = $c.Installed; HotFixes = $c.HotFixes; Policy = $c.Policy; Rsop = $c.Rsop; WuaServices = $c.WuaServices
                    Scan = $c.Scan; Bypass = $c.Bypass; Probes = $c.Probes; Agent = $c.Agent; Plugins = $c.Plugins; Events = $c.Events
                    History = @($c.History | Where-Object { (ConvertTo-Ext6Utc $_.DateUtc) -ge $hardened.AddDays(-1) }); TaskResults = $c.TaskResults
                    Iis = $s; Wsus = @($wv.Updates | ForEach-Object { $u = $_; @{ KB = $u.KB; State = @($u.PerComputer | Where-Object Computer -eq $fqdn[$t.Name] | ForEach-Object State) -join '' } })
                    Warnings = $c.Warnings; Failures = $f
                }
                $result = if ($f.Count) { 'FAIL' } else { 'PASS' }
                Write-Ext6Evidence $evidence $t.Name 'Verify' $result $detail
                $byp = if ($c.Bypass.Succeeded) { "rc=$($c.Bypass.ResultCode)" } elseif ($c.Bypass.TimedOut) { 'timeout' } else { $c.Bypass.HResult }
                $iisText = (@($kbs | ForEach-Object { "$_=$(@($s.Matched[$_]).Count)" }) -join ',')
                Write-Host ("{0} {1}: build {2}; {3} via WSUS; MU search {4}; MU tcp open {5}/{6}; IIS content {7} GETs ({8}); WSUS {9}; agent {10}/ESU {11}; blocklist ok; warn {12}" -f
                    $t.Name, $result, $c.Build, ($c.Installed -join '+'), $byp, @($c.Probes | Where-Object Reachable).Count, @($c.Probes).Count, $s.ContentGets, $iisText,
                    (@($detail.Wsus | ForEach-Object { "$($_.KB)=$($_.State)" }) -join ','), $c.Agent.Status, $c.Agent.Esu, @($c.Warnings).Count)
                $f | ForEach-Object { Write-Host "  FAIL $_" }
                @{ VM = $t.Name; Failures = $f }
            }
            $wsusResult = if ($wsusFail.Count) { 'FAIL' } else { 'PASS' }
            Write-Ext6Evidence $evidence $config.WsusName 'Verify' $wsusResult @{ Group = $config.WsusGroup; Members = $wv.Members; Updates = $wv.Updates; Computers = $wv.Computers; IisFiles = $iis.Files; IisEntries = $iis.Entries; Failures = $wsusFail }
            Write-Host "WSUS ${wsusResult}: group $($config.WsusGroup) members=$(@($wv.Members).Count) approvals=$(@($wv.Updates | ForEach-Object { "$($_.KB):$($_.Approvals -join '/')" }) -join ' ') IIS files=$($iis.Files -join ',') entries=$($iis.Entries)"
            $bad = @($out | Where-Object { $_.Failures.Count })
            if ($bad.Count -or $wsusFail.Count) { throw "Verify failed: $(@($bad | ForEach-Object VM) -join ', ') $($wsusFail -join '; ')" }
            Write-Host 'Verify PASS: WSUS-only update path proven on all ESU servers.'
        }
        'Rollback' {
            Invoke-Ext6Check $evidence $hostName 'Rollback' {
                if (-not $state.Harden.HardenedUtc) { throw 'Nothing to roll back (Harden has not run).' }
                $gpo = Invoke-Ext6Guest $config.DcName $gpoBlock -DomainDC -Arguments @($config.Gpo.Name, $config.Gpo.Key, $config.Gpo.Harden, 'Restore', $state.Harden.GpoPrevious)
                $expected = @{}
                foreach ($h in $config.Gpo.Harden) {
                    $p = $state.Harden.GpoPrevious[$h.ValueName]
                    $expected[$h.ValueName] = if ($p -and $p.Exists) { "$($p.Value)" } else { '' }
                }
                $applied = @(Invoke-Ext6ClientGpupdate $expected)
                $agents = foreach ($t in $config.Targets) {
                    $added = @($state.Harden.Blocklist[$t.Name].Added)
                    $bl = if ($added.Count) { Invoke-Ext6Guest $t.Name $blocklistBlock -Arguments @('Remove', $added, ${function:ConvertFrom-Ext6AgentList}.ToString(), ${function:Get-Ext6ListChange}.ToString()) }
                    Write-Host "$($t.Name) blocklist restored to $(if ($bl) { $bl.After } else { 'unchanged' })"
                    @{ VM = $t.Name; Blocklist = $bl }
                }
                $ws = Invoke-Ext6Guest $config.WsusName $wsusRollbackBlock -Arguments @($wsusPrologue, $config.WsusGroup, [bool]$state.Harden.GroupCreated)
                foreach ($t in $config.Targets) { [void](Invoke-Ext6Guest $t.Name { & "$env:SystemRoot\System32\wuauclt.exe" /resetauthorization /detectnow }) }
                $pool = if ($state.Harden.WsusPoolPrevious) { Invoke-Ext6Guest $config.WsusName $wsusPoolBlock -Arguments @($state.Harden.WsusPoolPrevious) }
                $memPrev = [int64]$state.Harden.WsusMemoryPreviousBytes
                $memText = 'unchanged'
                if ($memPrev) {
                    try { Set-VMMemory -VMName $config.WsusName -StartupBytes $memPrev; $memText = "$($memPrev / 1GB) GB" }
                    catch { $memText = "NOT reduced at runtime ($($_.Exception.Message)); stop $($config.WsusName) and run Set-VMMemory -StartupBytes $memPrev" }
                }
                Write-Host "WSUS capacity restored: WsusPool $(if ($pool) { "privateMemory=$($pool.After.PrivateMemoryKB) KB queueLength=$($pool.After.QueueLength)" } else { 'unchanged' }); VM memory $memText"
                Write-Host "GPO values restored: $(@($config.Gpo.Harden | ForEach-Object { "$($_.ValueName)=$(if ($gpo.After[$_.ValueName].Exists) { $gpo.After[$_.ValueName].Value } else { '<absent>' })" }) -join ' '); WSUS group deleted=$($ws.Deleted) (approvals removed, computers back to Unassigned)"
                $archive = Join-Path $stateDir 'archive'
                New-Item -ItemType Directory -Path $archive -Force | Out-Null
                Copy-Item -LiteralPath $stateFile -Destination (Join-Path $archive ('ext6-state-{0:yyyyMMddTHHmmssZ}.json' -f [datetime]::UtcNow))
                $state.Harden = @{ Blocklist = @{} }
                $state.Approve = @{}
                Save-Ext6State $state
                Write-Host 'Installed updates are kept; Azure-side extension removal is not reverted (re-enable Update Manager in the portal if needed).'
                @{ Gpo = $gpo; Clients = $applied; Agents = @($agents); Wsus = $ws; Pool = $pool; Memory = $memText }
            }
        }
        'Report' {
            $h = $state.Harden
            "Hardened=$(if ($h.HardenedUtc) { $h.HardenedUtc } else { 'no' }) LastHarden=$($h.LastHardenUtc) GroupCreated=$($h.GroupCreated) IISLogDir=$($h.LogDir)"
            if ($h.WsusPoolPrevious -or $h.WsusMemoryPreviousBytes) { "  WSUS capacity previous: WsusPool privateMemory=$($h.WsusPoolPrevious.PrivateMemoryKB) KB queueLength=$($h.WsusPoolPrevious.QueueLength); VM memory=$(if ($h.WsusMemoryPreviousBytes) { "$([int64]$h.WsusMemoryPreviousBytes / 1GB) GB" } else { 'unchanged' })" }
            if ($h.Blocklist.Count) { foreach ($k in ($h.Blocklist.Keys | Sort-Object)) { "  $k blocklist previous=$($h.Blocklist[$k].Previous) added=$(@($h.Blocklist[$k].Added) -join ',')" } }
            "Approved=$(if ($state.Approve.ApprovedUtc) { $state.Approve.ApprovedUtc } else { 'no' }) LastApprove=$($state.Approve.LastApprovedUtc) Ready=$($state.Approve.Ready)"
            if ($state.Approve.Updates) { foreach ($kb in $kbs) { $u = $state.Approve.Updates[$kb]; if ($u) { "  $kb $($u.State) uris=$(@($u.ExpectedUris) -join ',') $($u.Title)" } } }
            "Install started=$($state.Install.StartedUtc) completed=$($state.Install.CompletedUtc)"
            if ($state.Install.Vms) {
                foreach ($t in $config.Targets) {
                    $vs = $state.Install.Vms[$t.Name]
                    if ($vs) { "  $($t.Name) $($vs.Outcome) build=$($vs.Build) installed=[$(@($vs.Installed) -join ',')] reboots=$($vs.Reboots) heartbeat=$((Get-VM -Name $t.Name).Heartbeat)" }
                }
            }
            $groups = Get-ChildItem -LiteralPath $evidence -Filter '*.json' -ErrorAction SilentlyContinue |
                Sort-Object Name | Group-Object { $_.Name -replace '^\d{8}T\d+Z-', '' }
            foreach ($g in $groups) {
                $item = Get-Content -LiteralPath $g.Group[-1].FullName -Raw | ConvertFrom-Json
                "$($item.Timestamp) $($item.Server) $($item.Check) $($item.Result)"
            }
        }
    }
}
finally {
    $lock.Dispose()
}
