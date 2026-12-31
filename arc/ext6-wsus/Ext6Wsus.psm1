#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

function ConvertTo-Ext6Hashtable {
    param($InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [Collections.IDictionary]) {
        $h = @{}
        foreach ($k in @($InputObject.Keys)) { $h[$k] = ConvertTo-Ext6Hashtable $InputObject[$k] }
        return $h
    }
    if ($InputObject -is [Management.Automation.PSCustomObject]) {
        $h = @{}
        foreach ($p in $InputObject.PSObject.Properties) { $h[$p.Name] = ConvertTo-Ext6Hashtable $p.Value }
        return $h
    }
    if ($InputObject -is [Collections.IEnumerable] -and $InputObject -isnot [string]) {
        return , @($InputObject | ForEach-Object { ConvertTo-Ext6Hashtable $_ })
    }
    $InputObject
}

function ConvertTo-Ext6Utc {
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    [datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal')
}

# azcmagent 'config get <key> --json' returns Data as "[]" when empty and as an unquoted bracket list
# ("[Publisher/Type,Publisher/Type]") otherwise; plain JSON arrays and bare comma lists are accepted too.
function ConvertFrom-Ext6AgentList {
    param([AllowNull()][AllowEmptyString()][string]$Data)
    $text = "$Data".Trim()
    if ($text.StartsWith('[') -and $text.EndsWith(']')) {
        $json = $null
        try { $json = @($text | ConvertFrom-Json -ErrorAction Stop) } catch { $json = $null }
        $items = if ($null -ne $json) { @($json | ForEach-Object { $_ }) } else { $text.Substring(1, $text.Length - 2) -split '[\s,]+' }
    }
    else { $items = $text -split '[\s,]+' }
    , @($items | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
}

function Get-Ext6ListChange {
    param([string[]]$Current = @(), [string[]]$Add = @(), [string[]]$Remove = @())
    $result = New-Object Collections.Generic.List[string]
    foreach ($c in $Current) { if ($c -and -not ($result -contains $c) -and -not ($Remove -contains $c)) { $result.Add($c) } }
    $added = @()
    foreach ($a in $Add) {
        if ($a -and -not ($result -contains $a)) { $result.Add($a); $added += $a }
    }
    $removed = @($Current | Where-Object { $_ -and ($Remove -contains $_) })
    @{ Result = @($result); Added = $added; Removed = $removed; Changed = [bool]($added.Count -or $removed.Count) }
}

function Get-Ext6KbNumber {
    param([Parameter(Mandatory)][string]$KB)
    if ($KB -notmatch '^(?i)KB(\d{6,8})$') { throw "Invalid KB identifier '$KB'." }
    $Matches[1]
}

function Test-Ext6ClientPolicy {
    param([hashtable]$Policy, [string]$WsusUrl, [object[]]$Harden = @(), [switch]$Hardened)
    $fail = @()
    $url = $WsusUrl.TrimEnd('/')
    foreach ($n in 'WUServer', 'WUStatusServer') {
        if ("$($Policy[$n])".TrimEnd('/') -ne $url) { $fail += "$n is '$($Policy[$n])' (expected $url)" }
    }
    if ("$($Policy.UseWUServer)" -ne '1') { $fail += "UseWUServer is '$($Policy.UseWUServer)' (expected 1)" }
    if ("$($Policy.NoAutoUpdate)" -eq '1') { $fail += 'NoAutoUpdate=1 disables the WSUS-managed Automatic Updates client' }
    if ($Hardened) {
        foreach ($h in $Harden) {
            if ("$($Policy[$h.ValueName])" -ne "$($h.Value)") { $fail += "$($h.ValueName) is '$($Policy[$h.ValueName])' (expected $($h.Value))" }
        }
    }
    $fail
}

# Every WUA download URL must point at the internal WSUS content virtual directory.
function Test-Ext6DownloadUrl {
    param([string[]]$Url = @(), [string[]]$AllowedHost, [int]$Port)
    foreach ($u in $Url) {
        $x = $null
        if (-not [uri]::TryCreate($u, [UriKind]::Absolute, [ref]$x) -or $x.Scheme -notin 'http', 'https' -or
            -not ($AllowedHost -contains $x.Host) -or $x.Port -ne $Port -or $x.AbsolutePath -notlike '/Content/*') {
            "non-WSUS download source: $u"
        }
    }
}

function Get-Ext6WsusContentUri {
    param([Parameter(Mandatory)][string]$HashHex, [Parameter(Mandatory)][string]$FileName)
    if ($HashHex -notmatch '^[0-9A-Fa-f]{40}$') { throw "Invalid SHA1 hash '$HashHex'." }
    $h = $HashHex.ToUpperInvariant()
    '/Content/{0}/{1}{2}' -f $h.Substring(38), $h, [IO.Path]::GetExtension($FileName).ToLowerInvariant()
}

# W3C extended log parser (IIS); field names come from the most recent #Fields directive.
function ConvertFrom-Ext6W3CLog {
    param([string[]]$Line = @())
    $fields = $null
    foreach ($l in $Line) {
        if (-not $l) { continue }
        if ($l.StartsWith('#')) {
            if ($l.StartsWith('#Fields:')) { $fields = $l.Substring(8).Trim().Split(' ') }
            continue
        }
        if (-not $fields) { continue }
        $v = $l.Split(' ')
        if ($v.Count -ne $fields.Count) { continue }
        $e = [ordered]@{}
        for ($i = 0; $i -lt $fields.Count; $i++) { $e[$fields[$i]] = $v[$i] }
        if ($e.Contains('date') -and $e.Contains('time')) {
            $e['Utc'] = [datetime]::ParseExact("$($e['date']) $($e['time'])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal')
        }
        [pscustomobject]$e
    }
}

function Get-Ext6IisSummary {
    param([object[]]$Entry = @(), [string]$ClientIP, [datetime]$SinceUtc, [hashtable]$ExpectedUri = @{})
    $mine = @($Entry | Where-Object { $_.'c-ip' -eq $ClientIP -and (-not $SinceUtc -or $_.Utc -ge $SinceUtc) })
    $content = @($mine | Where-Object { $_.'cs-method' -eq 'GET' -and $_.'cs-uri-stem' -like '/Content/*' -and $_.'sc-status' -in '200', '206' })
    $stems = @($content | ForEach-Object { $_.'cs-uri-stem'.ToLowerInvariant() } | Sort-Object -Unique)
    $matched = @{}
    foreach ($kb in $ExpectedUri.Keys) {
        $want = @($ExpectedUri[$kb] | ForEach-Object { "$_".ToLowerInvariant() })
        $matched[$kb] = @($stems | Where-Object { $want -contains $_ })
    }
    @{
        ClientIP = $ClientIP
        Requests = $mine.Count
        ContentGets = $content.Count
        ContentUris = $stems
        Matched = $matched
        ClientWebService = @($mine | Where-Object { $_.'cs-uri-stem' -like '/ClientWebService/*' }).Count
        Reporting = @($mine | Where-Object { $_.'cs-uri-stem' -like '/ReportingWebService/*' }).Count
        Errors = @($mine | Where-Object { [int]$_.'sc-status' -ge 400 } | ForEach-Object { "$($_.'sc-status') $($_.'cs-uri-stem')" } | Sort-Object -Unique)
        FirstUtc = if ($mine.Count) { $mine[0].Utc.ToString('o') } else { $null }
        LastUtc = if ($mine.Count) { $mine[-1].Utc.ToString('o') } else { $null }
    }
}

function Get-Ext6WuaResultName {
    param([int]$Code)
    switch ($Code) {
        0 { 'NotStarted' } 1 { 'InProgress' } 2 { 'Succeeded' } 3 { 'SucceededWithErrors' } 4 { 'Failed' } 5 { 'Aborted' }
        default { "Unknown($Code)" }
    }
}

# Successful installs that did not come from the managed (WSUS) server since the WSUS-only cut-over.
function Test-Ext6WuaHistory {
    param([object[]]$Entry = @(), [datetime]$SinceUtc, [string]$ManagedServiceId = '3da21691-e39d-4da6-8a4b-b43877bcb1b7')
    $fail = @()
    $warn = @()
    foreach ($e in $Entry) {
        if ([int]$e.Operation -ne 1 -or [int]$e.ResultCode -notin 2, 3) { continue }
        $when = ConvertTo-Ext6Utc $e.DateUtc
        if ($SinceUtc -and $when -lt $SinceUtc) { continue }
        $managed = [int]$e.ServerSelection -eq 1 -or "$($e.ServiceID)" -eq $ManagedServiceId
        if ($managed) { continue }
        $line = "$($when.ToString('o')) sel=$($e.ServerSelection) app=$($e.ClientApplicationID) $($e.Title)"
        if ("$($e.Title)" -match 'KB2267602|Security Intelligence Update|Definition Update' -or "$($e.ClientApplicationID)" -like 'Windows Defender*') { $warn += $line }
        else { $fail += $line }
    }
    @{ Fail = $fail; Warn = $warn }
}

# Install state machine for one guest. Returns the next action: Wait, Reboot, Start (KB), Done or Fail.
function Get-Ext6InstallAction {
    param([object[]]$Update, [hashtable]$Status, [hashtable]$VmState, [int]$MaxAttempts = 2, [int]$MaxReboots = 3)
    if (-not $Status.Reachable) {
        $why = if ($VmState.RebootIssuedUtc) { 'rebooting' } else { 'guest not reachable' }
        return @{ Action = 'Wait'; Reason = $why }
    }
    $boot = if ($Status.LastBootUtc) { ConvertTo-Ext6Utc $Status.LastBootUtc } else { [datetime]::MinValue }
    if ($VmState.RebootIssuedUtc -and $boot -le (ConvertTo-Ext6Utc $VmState.RebootIssuedUtc)) {
        return @{ Action = 'Wait'; Reason = 'reboot requested, guest has not restarted yet' }
    }
    if ($Status.TaskState -eq 'Running') { return @{ Action = 'Wait'; Reason = "installing $($VmState.RunKb)"; KB = $VmState.RunKb } }
    $results = if ($Status.Results) { $Status.Results } else { @{} }
    if ($VmState.RunId) {
        $r = $results[$VmState.RunKb]
        if (-not $r -or $r.RunId -ne $VmState.RunId) { return @{ Action = 'Fail'; KB = $VmState.RunKb; Reason = "install task for $($VmState.RunKb) ended without a result" } }
        if (-not $r.Success) { return @{ Action = 'Fail'; KB = $VmState.RunKb; Reason = "$($VmState.RunKb) failed in phase $($r.FailedPhase): $($r.Error)" } }
    }
    # An install that reported RebootRequired counts as pending until the guest has booted after it completed.
    $owed = @(foreach ($k in @($results.Keys)) {
            $r = $results[$k]
            if ($r.Success -and $r.RebootRequired -and $r.CompletedUtc -and $boot -le (ConvertTo-Ext6Utc $r.CompletedUtc)) { $k }
        })
    if ($Status.RebootPending -or $owed.Count) {
        if ([int]$VmState.Reboots -ge $MaxReboots) { return @{ Action = 'Fail'; Reason = "reboot still pending after $($VmState.Reboots) reboot(s)" } }
        return @{ Action = 'Reboot'; Reason = $(if ($owed.Count) { "reboot required by $($owed -join ',')" } else { 'reboot pending' }) }
    }
    $installed = @($Status.Installed)
    $done = @{}
    foreach ($u in $Update) {
        $r = $results[$u.KB]
        $done[$u.KB] = ($installed -contains $u.KB) -or [bool]($r -and $r.Success -and $r.CompletedUtc -and (-not $r.RebootRequired -or $boot -gt (ConvertTo-Ext6Utc $r.CompletedUtc)))
    }
    foreach ($u in $Update) {
        $kb = $u.KB
        if ($done[$kb] -or ($u.SupersededBy -and $done[$u.SupersededBy])) { continue }
        $attempts = if ($VmState.Attempts -and $VmState.Attempts[$kb]) { [int]$VmState.Attempts[$kb] } else { 0 }
        if ($attempts -ge $MaxAttempts) { return @{ Action = 'Fail'; KB = $kb; Reason = "$kb not installed after $attempts attempt(s)" } }
        return @{ Action = 'Start'; KB = $kb; Reason = "$($u.Kind) $kb not installed" }
    }
    @{ Action = 'Done'; Reason = 'all test updates installed, no reboot pending' }
}

# A baseline test update (SupersededBy) leaves Get-HotFix and may report NotApplicable in WSUS once its successor is installed.
function Test-Ext6UpdateInstalled {
    param([object[]]$Update, [string]$KB, [string[]]$Installed = @(), [hashtable]$WsusState)
    $u = @($Update | Where-Object { $_.KB -eq $KB })[0]
    $next = if ($u) { $u.SupersededBy }
    if ($PSBoundParameters.ContainsKey('WsusState')) { $WsusState[$KB] -eq 'Installed' -or [bool]($next -and $WsusState[$next] -eq 'Installed' -and $WsusState[$KB] -eq 'NotApplicable') }
    else { @($Installed) -contains $KB -or [bool]($next -and @($Installed) -contains $next) }
}

# KB -> WSUS installation state of one computer, from the Verify view (Updates[].PerComputer[]).
function Get-Ext6WsusStateMap {
    param($View, [string]$Computer)
    $map = @{}
    foreach ($u in @($View.Updates)) { $map[$u.KB] = "$(@(@($u.PerComputer) | Where-Object { $_.Computer -eq $Computer } | ForEach-Object { $_.State }) -join '')" }
    $map
}

# ARM reports agentConfiguration.extensionsBlockList as {publisher, type} objects; azcmagent uses "Publisher/Type".
function ConvertTo-Ext6ExtensionId {
    param([object[]]$Entry = @())
    foreach ($e in $Entry) {
        if ($null -eq $e) { continue }
        if ($e -is [string]) { $e } else { "$($e.publisher)/$($e.type)" }
    }
}

function Test-Ext6ArmUpdateState {
    param($Machine, [object[]]$Extension = @(), [object[]]$Assignment = @(), [object[]]$InstallResult = @(), [object[]]$PolicyAssignment = @(), [string[]]$Blocklist)
    $fail = @()
    $p = $Machine.properties
    if ($p.status -ne 'Connected') { $fail += "status '$($p.status)'" }
    $blocked = @(ConvertTo-Ext6ExtensionId @($p.agentConfiguration.extensionsBlockList))
    foreach ($b in $Blocklist) { if (-not ($blocked -contains $b)) { $fail += "agent blocklist (ARM) lacks $b" } }
    $ps = $p.osProfile.windowsConfiguration.patchSettings
    if ($ps.assessmentMode -eq 'AutomaticByPlatform') { $fail += 'periodic assessment (assessmentMode=AutomaticByPlatform) is enabled' }
    if ($ps.patchMode -eq 'AutomaticByPlatform') { $fail += 'Azure-orchestrated patching (patchMode=AutomaticByPlatform) is enabled' }
    foreach ($e in $Extension) {
        $id = "$($e.properties.publisher)/$($e.properties.type)"
        if ($Blocklist -contains $id) { $fail += "Update Manager extension present: $id ($($e.properties.provisioningState))" }
    }
    foreach ($a in $Assignment) { $fail += "maintenance configuration assigned: $($a.properties.maintenanceConfigurationId)" }
    foreach ($r in $InstallResult) { $fail += "Azure Update Manager installation run: $($r.properties.installationActivityId) $($r.properties.status) $($r.properties.startDateTime)" }
    foreach ($a in $PolicyAssignment) { $fail += "update-related policy assignment: $($a.displayName) ($($a.scope))" }
    $fail
}

function Assert-Ext6TargetVM {
    param($VM, [string]$ExpectedName, [string]$ExpectedIP, [string]$Switch, [switch]$AllowStopped)
    if (-not $VM) { throw "Missing Hyper-V guest $ExpectedName on m2." }
    if ($VM.Name -ne $ExpectedName -or $VM.Notes -ne "CSC-ArcLab/ex2 $ExpectedIP" -or $VM.Generation -ne 2) {
        throw "Foreign VM or unexpected metadata on $ExpectedName (Notes='$($VM.Notes)', Gen=$($VM.Generation))."
    }
    if (@($VM.NetworkAdapters).Count -ne 1 -or $VM.NetworkAdapters[0].SwitchName -ne $Switch) {
        throw "$ExpectedName is not attached exclusively to $Switch."
    }
    if (-not $AllowStopped -and "$($VM.State)" -ne 'Running') { throw "$ExpectedName is $($VM.State); start it first." }
}

function Write-Ext6Evidence {
    param(
        [string]$Directory,
        [string]$Server,
        [string]$Check,
        [ValidateSet('PASS', 'FAIL', 'PENDING')][string]$Result,
        $Detail
    )
    $now = [datetime]::UtcNow
    $record = [ordered]@{ Timestamp = $now.ToString('o'); Server = $Server; Check = $Check; Result = $Result; Detail = $Detail }
    $file = '{0:yyyyMMddTHHmmssfffffffZ}-{1}-{2}.json' -f $now, $Server, $Check
    $record | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $Directory $file) -Encoding UTF8
    Write-Host "$($record.Timestamp) $Server $Check $Result"
}

function Invoke-Ext6Check {
    param([string]$Directory, [string]$Server, [string]$Check, [scriptblock]$Action)
    try {
        $detail = & $Action
        if ($null -eq $detail) { throw "No evidence returned for $Check." }
        $result = if ($detail.Pending) { 'PENDING' } else { 'PASS' }
        Write-Ext6Evidence $Directory $Server $Check $result $detail
    }
    catch {
        Write-Ext6Evidence $Directory $Server $Check FAIL "$($_.Exception.Message) $($_.ScriptStackTrace)"
        throw
    }
}
