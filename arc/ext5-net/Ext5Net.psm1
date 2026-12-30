#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

function ConvertTo-Ext5Hashtable {
    param($InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [Collections.IDictionary]) {
        $h = @{}
        foreach ($k in @($InputObject.Keys)) { $h[$k] = ConvertTo-Ext5Hashtable $InputObject[$k] }
        return $h
    }
    if ($InputObject -is [Management.Automation.PSCustomObject]) {
        $h = @{}
        foreach ($p in $InputObject.PSObject.Properties) { $h[$p.Name] = ConvertTo-Ext5Hashtable $p.Value }
        return $h
    }
    if ($InputObject -is [Collections.IEnumerable] -and $InputObject -isnot [string]) {
        return , @($InputObject | ForEach-Object { ConvertTo-Ext5Hashtable $_ })
    }
    $InputObject
}

function ConvertTo-Ext5Utc {
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    [datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal')
}

function ConvertTo-Ext5Cidr {
    param([Parameter(Mandatory)][string]$Address)
    $parts = $Address.Trim().Split('/')
    $ip = $null
    if ($parts.Count -gt 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$ip) -or $parts[0] -match '%') {
        throw "Invalid IP address or prefix '$Address'."
    }
    $max = switch ($ip.AddressFamily) {
        'InterNetwork' { 32 }
        'InterNetworkV6' { 128 }
        default { throw "Unsupported address family for '$Address'." }
    }
    $len = $max
    if ($parts.Count -eq 2) {
        $n = 0
        if (-not [int]::TryParse($parts[1], [ref]$n) -or $n -lt 0 -or $n -gt $max) { throw "Invalid prefix length in '$Address'." }
        $len = $n
    }
    $bytes = $ip.GetAddressBytes()
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bits = $len - 8 * $i
        $mask = if ($bits -ge 8) { 255 } elseif ($bits -le 0) { 0 } else { (255 -shl (8 - $bits)) -band 255 }
        if (($bytes[$i] -band (255 - $mask)) -ne 0) { throw "Address '$Address' has host bits set beyond /$len." }
    }
    "$($ip.ToString())/$len"
}

function ConvertTo-Ext5Long {
    param([Net.IPAddress]$Address)
    $b = $Address.GetAddressBytes()
    [long]$b[0] * 16777216L + [long]$b[1] * 65536L + [long]$b[2] * 256L + [long]$b[3]
}

function Test-Ext5IPv4InCidr {
    param([string]$IP, [string]$Cidr)
    $addr = $null
    if (-not [Net.IPAddress]::TryParse($IP, [ref]$addr) -or $addr.AddressFamily -ne 'InterNetwork') { return $false }
    $parts = (ConvertTo-Ext5Cidr $Cidr).Split('/')
    $net = [Net.IPAddress]::Parse($parts[0])
    if ($net.AddressFamily -ne 'InterNetwork') { return $false }
    $block = [long][math]::Pow(2, 32 - [int]$parts[1])
    $a = ConvertTo-Ext5Long $addr
    ($a - ($a % $block)) -eq (ConvertTo-Ext5Long $net)
}

function Get-Ext5FqdnName {
    param([hashtable]$Config)
    @($Config.Allowlist | ForEach-Object { $_.Fqdns }) | Sort-Object -Unique
}

# Simulates firewall FQDN objects: keep every IPv4 address observed for a name until it ages out.
function Update-Ext5FqdnCache {
    param([hashtable]$Cache, [hashtable]$Observed, [datetime]$Now, [int]$RetentionHours, [int]$MaxPerFqdn)
    if (-not $Cache) { $Cache = @{} }
    if (-not $Observed) { $Observed = @{} }
    $nowUtc = $Now.ToUniversalTime()
    $cutoff = $nowUtc.AddHours(-$RetentionHours)
    $result = @{}
    foreach ($name in (@($Cache.Keys) + @($Observed.Keys) | Sort-Object -Unique)) {
        $entries = @{}
        if ($Cache.ContainsKey($name) -and $Cache[$name]) {
            foreach ($ip in @($Cache[$name].Keys)) { $entries[$ip] = ConvertTo-Ext5Utc $Cache[$name][$ip] }
        }
        if ($Observed.ContainsKey($name)) {
            foreach ($ip in @($Observed[$name])) {
                $parsed = $null
                if (-not [Net.IPAddress]::TryParse("$ip", [ref]$parsed) -or $parsed.AddressFamily -ne 'InterNetwork') {
                    throw "Resolver returned invalid IPv4 address '$ip' for $name."
                }
                $entries[$parsed.ToString()] = $nowUtc
            }
        }
        $kept = @($entries.GetEnumerator() | Where-Object { $_.Value -ge $cutoff } |
            Sort-Object @{ Expression = { $_.Value }; Descending = $true }, @{ Expression = { $_.Key } } |
            Select-Object -First $MaxPerFqdn)
        if ($kept.Count) {
            $h = @{}
            foreach ($e in $kept) { $h[$e.Key] = $e.Value.ToString('o') }
            $result[$name] = $h
        }
    }
    $result
}

function Get-Ext5GroupCState {
    param($State, [datetime]$Now)
    if (-not $State -or $State.State -ne 'Open') {
        return [pscustomobject]@{ Open = $false; Expired = $false; ExpiresUtc = $null }
    }
    $expires = ConvertTo-Ext5Utc $State.ExpiresUtc
    $expired = $Now.ToUniversalTime() -ge $expires
    [pscustomobject]@{ Open = -not $expired; Expired = $expired; ExpiresUtc = $expires }
}

function Get-Ext5RulePlan {
    param([hashtable]$Config, [hashtable]$FqdnCache, [bool]$GroupCOpen)
    $rules = [ordered]@{}
    $add = {
        param($Tier, $Group, $Action, $Remote, $Port, $Protocol, $Source)
        $cidr = ConvertTo-Ext5Cidr $Remote
        $key = '{0}|{1}|{2}|{3}' -f $Action, $cidr, $Port, $Protocol
        if ($rules.Contains($key)) {
            $rules[$key].Sources = @($rules[$key].Sources) + $Source
            return
        }
        $rules[$key] = [pscustomobject]@{
            Key = $key; Tier = $Tier; Group = $Group; Action = $Action; Direction = 'Outbound'
            RemoteIPAddress = $cidr; RemotePort = "$Port"; Protocol = $Protocol; Sources = @($Source)
        }
    }
    foreach ($i in $Config.Infrastructure) { & $add 'Infra' 'I' 'Allow' $i.Remote 'ANY' 'ANY' $i.Id }
    foreach ($name in ($Config.PrivateEndpoints.Keys | Sort-Object)) {
        & $add 'Allow' 'B' 'Allow' $Config.PrivateEndpoints[$name] '443' 'TCP' $name
    }
    foreach ($e in $Config.Allowlist) {
        if ($e.Group -eq 'C' -and -not $GroupCOpen) { continue }
        $ranges = if ($e.Ranges -eq 'Entra') { @($Config.EntraRanges) } else { @() }
        foreach ($port in $e.Ports) {
            foreach ($r in $ranges) { & $add 'Allow' $e.Group 'Allow' $r $port 'TCP' "$($e.Id):EntraRange" }
            foreach ($fqdn in $e.Fqdns) {
                $ips = if ($FqdnCache -and $FqdnCache.ContainsKey($fqdn) -and $FqdnCache[$fqdn]) { @($FqdnCache[$fqdn].Keys | Sort-Object) } else { @() }
                foreach ($ip in $ips) {
                    if (@($ranges | Where-Object { Test-Ext5IPv4InCidr $ip $_ }).Count) { continue }
                    & $add 'Allow' $e.Group 'Allow' $ip $port 'TCP' "$($e.Id):$fqdn"
                }
            }
        }
    }
    & $add 'Deny' 'Z' 'Deny' '0.0.0.0/0' 'ANY' 'ANY' 'Z-DenyAll-IPv4'
    & $add 'Deny' 'Z' 'Deny' '::/0' 'ANY' 'ANY' 'Z-DenyAll-IPv6'
    $list = @($rules.Values)
    if ($list.Count -gt $Config.MaxRulesPerVm) { throw "Rule plan has $($list.Count) entries (limit $($Config.MaxRulesPerVm))." }
    $list
}

function Get-Ext5AclKey {
    param($Acl)
    '{0}|{1}|{2}|{3}' -f "$($Acl.Action)", "$($Acl.RemoteIPAddress)", "$($Acl.RemotePort)", "$($Acl.Protocol)"
}

function Test-Ext5ManagedShape {
    param($Acl, [hashtable]$Weights)
    $band = $Weights["$($Acl.Action)"]
    [bool]($band -and "$($Acl.Direction)" -eq 'Outbound' -and "$($Acl.LocalIPAddress)" -eq 'ANY' -and "$($Acl.LocalPort)" -eq 'ANY' -and
        -not [bool]$Acl.Stateful -and [int]$Acl.IsolationID -eq 0 -and [int]$Acl.Weight -ge $band[0] -and [int]$Acl.Weight -le $band[1])
}

# Computes the minimal change to reach the desired plan. New rules get free weights inside their band;
# shape-conforming rules that are neither desired nor owned are reported as foreign and left untouched.
function Get-Ext5AclChange {
    param([object[]]$Desired = @(), [object[]]$Current = @(), [string[]]$Owned = @(), [hashtable]$Weights, [switch]$IncludeUnowned)
    $want = @{}
    foreach ($r in $Desired) { $want[$r.Key] = $r }
    $own = @{}
    foreach ($k in $Owned) { if ($k) { $own[$k] = $true } }
    $keep = @{}
    $remove = New-Object Collections.ArrayList
    $foreign = New-Object Collections.ArrayList
    foreach ($acl in $Current) {
        $key = Get-Ext5AclKey $acl
        if (-not (Test-Ext5ManagedShape $acl $Weights)) { [void]$foreign.Add($acl); continue }
        if ($want.ContainsKey($key) -and -not $keep.ContainsKey($key)) { $keep[$key] = $acl; continue }
        if ($want.ContainsKey($key) -or $own.ContainsKey($key) -or $IncludeUnowned) { [void]$remove.Add($acl) }
        else { [void]$foreign.Add($acl) }
    }
    $used = @{}
    foreach ($acl in $Current) { if ("$($acl.Direction)" -eq 'Outbound') { $used[[int]$acl.Weight] = $true } }
    $pending = @($Desired | Where-Object { -not $keep.ContainsKey($_.Key) } |
        Sort-Object @{ Expression = { if ($_.Action -eq 'Deny') { 1 } else { 0 } } }, Key)
    $adds = foreach ($r in $pending) {
        $band = $Weights[$r.Action]
        $w = [int]$band[0]
        while ($w -le $band[1] -and $used.ContainsKey($w)) { $w++ }
        if ($w -gt $band[1]) { throw "No free $($r.Action) weight left in band $($band[0])-$($band[1])." }
        $used[$w] = $true
        [pscustomobject]@{
            Key = $r.Key; Tier = $r.Tier; Group = $r.Group; Action = $r.Action; Direction = 'Outbound'
            RemoteIPAddress = $r.RemoteIPAddress; RemotePort = $r.RemotePort; Protocol = $r.Protocol; Sources = $r.Sources; Weight = $w
        }
    }
    [pscustomobject]@{
        Add = @($adds)
        Remove = @($remove | Sort-Object @{ Expression = { if ("$($_.Action)" -eq 'Deny') { 0 } else { 1 } } }, @{ Expression = { [int]$_.Weight } })
        Keep = @($keep.Values)
        Foreign = @($foreign)
    }
}

function Get-Ext5ProbeSet {
    param([hashtable]$Config, [ValidateSet('Baseline', 'Enforced')][string]$Mode, [bool]$GroupCOpen)
    $expect = {
        param($Group)
        if ($Mode -eq 'Baseline') { 'Allow' }
        elseif ($Group -eq 'C') { if ($GroupCOpen) { 'Allow' } else { 'Block' } }
        elseif ($Group -eq 'Blocked') { 'Block' }
        else { 'Allow' }
    }
    $tcp = @()
    foreach ($p in $Config.Probes.Allowed) { $tcp += @{ Id = $p.Id; Kind = 'tcp'; Host = $p.Host; Port = $p.Port; Expect = (& $expect 'A'); ExpectIP = '' } }
    foreach ($name in ($Config.PrivateEndpoints.Keys | Sort-Object)) {
        $tcp += @{ Id = "B-$name"; Kind = 'tcp'; Host = $name; Port = 443; Expect = 'Allow'; ExpectIP = $Config.PrivateEndpoints[$name] }
    }
    foreach ($p in $Config.Probes.GroupC) { $tcp += @{ Id = $p.Id; Kind = 'tcp'; Host = $p.Host; Port = $p.Port; Expect = (& $expect 'C'); ExpectIP = '' } }
    foreach ($p in $Config.Probes.Blocked) { $tcp += @{ Id = $p.Id; Kind = 'tcp'; Host = $p.Host; Port = $p.Port; Expect = (& $expect 'Blocked'); ExpectIP = '' } }
    $http = @()
    foreach ($h in $Config.Probes.Http) { $http += @{ Id = $h.Id; Kind = 'http'; Url = $h.Url; Expect = (& $expect $h.Group); ExpectIP = '' } }
    @{ Tcp = $tcp; Http = $http }
}

function Test-Ext5ProbeResult {
    param([object[]]$Expected, [object[]]$Results)
    $byId = @{}
    foreach ($r in $Results) { $byId[$r.Id] = $r }
    $fail = @()
    foreach ($e in $Expected) {
        $r = $byId[$e.Id]
        if (-not $r) { $fail += "$($e.Id): no probe result"; continue }
        if ($e.ExpectIP -and @($r.IPs) -notcontains $e.ExpectIP) {
            $fail += "$($e.Id): resolved '$(@($r.IPs) -join ',')' instead of private endpoint $($e.ExpectIP)"
        }
        if ($e.Expect -eq 'Allow' -and -not $r.Ok) { $fail += "$($e.Id): unexpectedly blocked ($($r.Error))" }
        if ($e.Expect -eq 'Block') {
            if ($r.Ok) { $fail += "$($e.Id): unexpectedly reachable" }
            elseif ($e.Kind -eq 'tcp' -and -not @($r.IPs).Count) { $fail += "$($e.Id): inconclusive, name did not resolve ($($r.Error))" }
        }
    }
    $fail
}

function ConvertFrom-Ext5AgentCheck {
    param([string[]]$Lines)
    foreach ($line in $Lines) {
        if ("$line" -match '^\s*([\w-]+)\s*\|\s*(https?://[^\s|]+)\s*\|\s*(true|false)\s*\|\s*(true|false)\s*\|\s*([^|]*?)\s*\|\s*(.*?)\s*$') {
            [pscustomobject]@{
                UseCase = $Matches[1]; Endpoint = $Matches[2]; Host = ([uri]$Matches[2]).Host
                Reachable = $Matches[3] -eq 'true'; Private = $Matches[4] -eq 'true'; Tls = $Matches[5]; Proxy = $Matches[6]
            }
        }
    }
}

function Test-Ext5AgentCheck {
    param([object[]]$Rows, [hashtable]$Config, [bool]$GroupCOpen)
    $rows = @($Rows | Where-Object { $_ })
    if (-not $rows.Count) { return @('azcmagent check returned no endpoint rows.') }
    $groupCHosts = @($Config.Allowlist | Where-Object { $_.Group -eq 'C' } | ForEach-Object { $_.Fqdns })
    $fail = @()
    foreach ($r in $rows) {
        $expect = if ($groupCHosts -contains $r.Host) { $GroupCOpen } else { $true }
        if ($r.Reachable -ne $expect) { $fail += "$($r.Host) reachable=$($r.Reachable) (expected $expect)" }
        if ($r.Host -match '\.(his\.arc|guestconfiguration)\.azure\.com$' -and -not $r.Private) {
            $fail += "$($r.Host) is not using the private endpoint"
        }
    }
    foreach ($suffix in 'his.arc.azure.com', 'guestconfiguration.azure.com') {
        if (-not @($rows | Where-Object { $_.Host -like "*.$suffix" -and $_.Private -and $_.Reachable }).Count) {
            $fail += "No reachable private *.$suffix endpoint reported"
        }
    }
    $fail
}

function Assert-Ext5TargetVM {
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

# Self-contained guest scriptblock (runs inside the nested VM through PowerShell Direct).
function Invoke-Ext5GuestProbe {
    param([object[]]$Tcp = @(), [object[]]$Http = @(), [int]$TimeoutMs = 5000)
    $ErrorActionPreference = 'Stop'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $pending = @()
    foreach ($p in $Tcp) {
        $ips = @()
        $err = $null
        $parsed = $null
        if ([Net.IPAddress]::TryParse("$($p.Host)", [ref]$parsed)) { $ips = @($parsed.ToString()) }
        else {
            try {
                $ips = @([Net.Dns]::GetHostAddresses($p.Host) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString })
            }
            catch { $err = "dns: $($_.Exception.GetBaseException().Message)" }
        }
        $client = $null
        $async = $null
        if ($ips.Count) {
            $client = New-Object Net.Sockets.TcpClient ([Net.Sockets.AddressFamily]::InterNetwork)
            $async = $client.BeginConnect($ips[0], [int]$p.Port, $null, $null)
        }
        elseif (-not $err) { $err = 'dns: no IPv4 address' }
        $pending += [pscustomobject]@{ Probe = $p; IPs = $ips; Client = $client; Async = $async; Error = $err }
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs -and @($pending | Where-Object { $_.Async -and -not $_.Async.IsCompleted }).Count) {
        Start-Sleep -Milliseconds 100
    }
    $results = @()
    foreach ($x in $pending) {
        $ok = $false
        $err = $x.Error
        if ($x.Async) {
            if ($x.Async.IsCompleted) {
                try { $x.Client.EndConnect($x.Async); $ok = [bool]$x.Client.Connected }
                catch { $err = "connect: $($_.Exception.GetBaseException().Message)" }
            }
            else { $err = "timeout after $TimeoutMs ms" }
            $x.Client.Close()
        }
        $results += @{ Id = $x.Probe.Id; Kind = 'tcp'; Host = $x.Probe.Host; Port = $x.Probe.Port; IPs = $x.IPs; Ok = $ok; Error = $err }
    }
    foreach ($h in $Http) {
        $status = $null
        $err = $null
        try {
            $resp = Invoke-WebRequest -UseBasicParsing -Uri $h.Url -TimeoutSec 12
            $status = [int]$resp.StatusCode
        }
        catch {
            if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
            $err = $_.Exception.GetBaseException().Message
        }
        $results += @{ Id = $h.Id; Kind = 'http'; Url = $h.Url; Status = $status; IPs = @(); Ok = ($status -eq 200); Error = $err }
    }
    $results
}

function Write-Ext5Evidence {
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
    $record | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $Directory $file) -Encoding UTF8
    Write-Host "$($record.Timestamp) $Server $Check $Result"
}

function Invoke-Ext5Check {
    param([string]$Directory, [string]$Server, [string]$Check, [scriptblock]$Action)
    try {
        $detail = & $Action
        if ($null -eq $detail) { throw "No evidence returned for $Check." }
        $result = if ($detail.Pending) { 'PENDING' } else { 'PASS' }
        Write-Ext5Evidence $Directory $Server $Check $result $detail
    }
    catch {
        Write-Ext5Evidence $Directory $Server $Check FAIL "$($_.Exception.Message) $($_.ScriptStackTrace)"
        throw
    }
}
