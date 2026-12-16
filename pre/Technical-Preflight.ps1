#Requires -Version 7.0
<#
.SYNOPSIS
    Read-only Azure technical pre-flight checks for providers, quotas, ARM/Bicep validation,
    resource locks, Azure RBAC role assignments/effective permissions, and Private Endpoint DNS resolution.

.DESCRIPTION
    The script does not register providers, change quotas, or modify DNS. It emits JSON and CSV
    reports and returns a pipeline-friendly exit code:
      0 = pass (or warnings only, unless -FailOnWarning is used)
      1 = one or more checks failed
      2 = configuration/runtime prerequisite error

    Run DNS checks from the network path that must use the Private Endpoint (for example, a
    self-hosted build agent in the target VNet or connected on-premises network).

    -Stage selects which checks run:
      All          (default) every check.
      ControlPlane Azure checks only; DNS resolution and TCP tests are skipped. Use on hosts outside
                   the private network path, such as hosted CI agents or admin workstations.
      Network      DNS resolution and TCP tests only, compared with dnsChecks[].expectedPrivateIps.
                   Needs no Az modules or Azure sign-in, so it can run on the on-premises appliance
                   or a jump host in the connected network.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ConfigPath = "./preflight.json",

    [Parameter(Mandatory = $false)]
    [string]$OutputDirectory = "./preflight-output",

    [ValidateSet("All", "ControlPlane", "Network")]
    [string]$Stage = "All",

    [switch]$FailOnWarning
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$script:Results = [System.Collections.Generic.List[object]]::new()
$script:RuntimeError = $false
$script:StartedAt = Get-Date
$script:RunId = [guid]::NewGuid().ToString()
$script:LookupCache = @{}
$runControlPlane = $Stage -ne "Network"
$runNetworkTests = $Stage -ne "ControlPlane"

function Get-ObjectProperty {
    param(
        [Parameter(Mandatory)] [AllowNull()] [object]$InputObject,
        [Parameter(Mandatory)] [string]$Name,
        [object]$DefaultValue = $null
    )

    if ($null -eq $InputObject) { return $DefaultValue }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $DefaultValue }
    return $property.Value
}

function Add-Result {
    param(
        [Parameter(Mandatory)] [string]$Category,
        [Parameter(Mandatory)] [string]$Check,
        [Parameter(Mandatory)] [ValidateSet("PASS", "WARN", "FAIL", "SKIP")] [string]$Status,
        [Parameter(Mandatory)] [string]$Evidence,
        [string]$Remediation = ""
    )

    $result = [pscustomobject][ordered]@{
        Timestamp   = (Get-Date).ToUniversalTime().ToString("o")
        Category    = $Category
        Check       = $Check
        Status      = $Status
        Evidence    = $Evidence
        Remediation = $Remediation
    }
    $script:Results.Add($result)

    $color = switch ($Status) {
        "PASS" { "Green" }
        "WARN" { "Yellow" }
        "FAIL" { "Red" }
        default { "DarkGray" }
    }
    Write-Host ("[{0}] [{1}] {2}: {3}" -f $Status, $Category, $Check, $Evidence) -ForegroundColor $color
}

function Resolve-PathFromConfig {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [string]$ConfigDirectory
    )

    if ([System.IO.Path]::IsPathRooted($Path)) { return $Path }
    return [System.IO.Path]::GetFullPath((Join-Path $ConfigDirectory $Path))
}

function Normalize-Location {
    param([string]$Location)
    if ([string]::IsNullOrWhiteSpace($Location)) { return "" }
    return ($Location -replace "\s", "").ToLowerInvariant()
}

function Test-LocationSupported {
    param(
        [AllowEmptyCollection()] [object[]]$SupportedLocations,
        [Parameter(Mandatory)] [string]$Location
    )

    # Global resource types (for example privateDnsZones) report the single location "global".
    $normalized = @($SupportedLocations | ForEach-Object { Normalize-Location ([string]$_) })
    return $normalized.Count -eq 0 -or $normalized -contains "global" -or $normalized -contains (Normalize-Location $Location)
}

function Get-PrivateDnsRecordSetName {
    param(
        [Parameter(Mandatory)] [string]$Fqdn,
        [Parameter(Mandatory)] [string]$ZoneName
    )

    # Service FQDNs map to multi-label records, for example
    # <guid>-agent.myw.disc.prod.migration.windowsazure.com -> <guid>-agent.myw.disc in
    # privatelink.prod.migration.windowsazure.com. Match the privatelink zone before its public
    # suffix so <name>.privatelink.<suffix> does not become "<name>.privatelink".
    $name = $Fqdn.Trim().TrimEnd(".")
    $zone = $ZoneName.Trim().TrimEnd(".")
    $suffixes = @($zone)
    if ($zone.StartsWith("privatelink.", [System.StringComparison]::OrdinalIgnoreCase)) {
        $suffixes += $zone.Substring("privatelink.".Length)
    }
    foreach ($suffix in $suffixes) {
        if ($name.Length -gt ($suffix.Length + 1) -and $name.EndsWith("." + $suffix, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $name.Substring(0, $name.Length - $suffix.Length - 1)
        }
    }
    # Different public and privatelink suffixes, such as vault.azure.net/privatelink.vaultcore.azure.net.
    return $name.Split(".")[0]
}

function Get-InnermostExceptionMessage {
    param([Parameter(Mandatory)] [System.Exception]$Exception)

    $current = $Exception
    while ($null -ne $current.InnerException) { $current = $current.InnerException }
    return $current.Message
}

function Get-CachedValue {
    param(
        [Parameter(Mandatory)] [string]$Key,
        [Parameter(Mandatory)] [scriptblock]$Factory
    )

    # Several dnsChecks share one private endpoint, NIC, zone, or link list.
    if (-not $script:LookupCache.ContainsKey($Key)) { $script:LookupCache[$Key] = & $Factory }
    $value = $script:LookupCache[$Key]
    if ($null -ne $value) { $value }
}

function Get-ResourceIdPart {
    param(
        [Parameter(Mandatory)] [string]$ResourceId,
        [Parameter(Mandatory)] [string]$PartName
    )

    $segments = $ResourceId.Trim("/").Split("/")
    for ($i = 0; $i -lt ($segments.Length - 1); $i++) {
        if ($segments[$i] -ieq $PartName) { return [uri]::UnescapeDataString($segments[$i + 1]) }
    }
    return $null
}

function Test-PrivateIpAddress {
    param([Parameter(Mandatory)] [string]$IpAddress)

    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($IpAddress, [ref]$parsed)) { return $false }
    if ($parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        return $IpAddress.ToLowerInvariant().StartsWith("fc") -or $IpAddress.ToLowerInvariant().StartsWith("fd")
    }

    $bytes = $parsed.GetAddressBytes()
    return (
        $bytes[0] -eq 10 -or
        ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
        ($bytes[0] -eq 192 -and $bytes[1] -eq 168)
    )
}

function Resolve-DnsTarget {
    param(
        [Parameter(Mandatory)] [string]$Fqdn,
        [string]$DnsServer = ""
    )

    $addresses = [System.Collections.Generic.List[string]]::new()
    $aliases = [System.Collections.Generic.List[string]]::new()
    $resolver = ""

    if (Get-Command Resolve-DnsName -ErrorAction SilentlyContinue) {
        $resolveParameters = @{ Name = $Fqdn; Type = "A"; DnsOnly = $true; NoHostsFile = $true; ErrorAction = "Stop" }
        if ([string]::IsNullOrWhiteSpace($DnsServer)) {
            $resolver = "Resolve-DnsName (host DNS servers)"
        }
        else {
            $resolveParameters.Server = $DnsServer
            $resolver = "Resolve-DnsName -Server $DnsServer"
        }
        $records = @(Resolve-DnsName @resolveParameters)
        foreach ($record in $records) {
            $section = [string](Get-ObjectProperty -InputObject $record -Name "Section" -DefaultValue "Answer")
            if ($section -ine "Answer") { continue }
            $ip = Get-ObjectProperty -InputObject $record -Name "IPAddress"
            if (-not [string]::IsNullOrWhiteSpace([string]$ip)) { $addresses.Add([string]$ip) }
            $alias = Get-ObjectProperty -InputObject $record -Name "NameHost"
            if (-not [string]::IsNullOrWhiteSpace([string]$alias)) { $aliases.Add([string]$alias) }
        }
    }
    elseif (-not [string]::IsNullOrWhiteSpace($DnsServer)) {
        throw "dnsServer '$DnsServer' requires Resolve-DnsName (Windows DnsClient module); the .NET fallback can only use the host's default resolver."
    }
    else {
        $resolver = ".NET System.Net.Dns fallback (host resolver)"
        foreach ($address in [System.Net.Dns]::GetHostAddresses($Fqdn)) {
            $addresses.Add($address.IPAddressToString)
        }
    }

    return [pscustomobject]@{
        Resolver  = $resolver
        Addresses = @($addresses | Sort-Object -Unique)
        Aliases   = @($aliases | Sort-Object -Unique)
    }
}

function Test-TcpEndpoint {
    param(
        [Parameter(Mandatory)] [string]$HostName,
        [Parameter(Mandatory)] [int]$Port,
        [int]$TimeoutMilliseconds = 5000
    )

    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        try {
            $task = $client.ConnectAsync($HostName, $Port)
            if (-not $task.Wait($TimeoutMilliseconds)) {
                return [pscustomobject]@{ Connected = $false; RemoteAddress = ""; Error = "Timed out after $TimeoutMilliseconds ms." }
            }
        }
        catch {
            return [pscustomobject]@{ Connected = $false; RemoteAddress = ""; Error = (Get-InnermostExceptionMessage -Exception $_.Exception) }
        }

        $remoteAddress = ""
        $endpoint = $client.Client.RemoteEndPoint -as [System.Net.IPEndPoint]
        if ($null -ne $endpoint) {
            $address = $endpoint.Address
            if ($address.IsIPv4MappedToIPv6) { $address = $address.MapToIPv4() }
            $remoteAddress = $address.ToString()
        }
        return [pscustomobject]@{ Connected = $client.Connected; RemoteAddress = $remoteAddress; Error = "" }
    }
    finally {
        $client.Dispose()
    }
}

function Get-TcpCheckOutcome {
    param(
        [Parameter(Mandatory)] [object]$TcpResult,
        [AllowEmptyCollection()] [string[]]$ExpectedIps,
        [Parameter(Mandatory)] [int]$Port
    )

    # A connection is only Private Endpoint evidence when it lands on an expected private IP.
    $expected = @($ExpectedIps | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if (-not $TcpResult.Connected) {
        return [pscustomobject]@{ Status = "FAIL"; Evidence = ("TCP connection failed: {0}" -f $TcpResult.Error); Remediation = "After DNS passes, inspect route tables, NSGs, firewalls/proxies, service firewall rules, and endpoint approval." }
    }
    $remote = [string]$TcpResult.RemoteAddress
    if ($expected.Count -gt 0 -and $expected -notcontains $remote) {
        return [pscustomobject]@{ Status = "FAIL"; Evidence = ("Connected to {0}:{1}, which is not an expected private endpoint IP ({2})." -f $remote, $Port, ($expected -join ",")); Remediation = "Traffic bypassed the private endpoint. Fix DNS resolution first, then retest from the target network path." }
    }
    if ($expected.Count -eq 0 -and -not (Test-PrivateIpAddress -IpAddress $remote)) {
        return [pscustomobject]@{ Status = "FAIL"; Evidence = ("Connected to public address {0}:{1}; the private endpoint path was not used." -f $remote, $Port); Remediation = "Verify private DNS and run from the intended private network." }
    }
    return [pscustomobject]@{ Status = "PASS"; Evidence = ("TCP connection to {0}:{1} succeeded from the execution host." -f $remote, $Port); Remediation = "" }
}

function Get-PrivateEndpointIpsForFqdn {
    param(
        [Parameter(Mandatory)] [string]$Fqdn,
        [AllowEmptyCollection()] [object[]]$IpConfigurations,
        [AllowEmptyCollection()] [object[]]$CustomDnsConfigs
    )

    # Multi-FQDN endpoints (Azure Site Recovery/Azure Migrate vaults expose five FQDNs) need the
    # IP of the matching FQDN; otherwise any endpoint IP would satisfy every DNS check. NICs report
    # <name>.<suffix>, while Azure Migrate DNS settings use <name>.privatelink.<suffix>.
    $normalize = { param([string]$Name) ($Name.Trim().TrimEnd(".") -replace "(?i)\.privatelink\.", ".") }
    $target = & $normalize $Fqdn
    $all = [System.Collections.Generic.List[string]]::new()
    $mapped = [System.Collections.Generic.List[string]]::new()
    foreach ($ipConfiguration in @($IpConfigurations | Where-Object { $null -ne $_ })) {
        $ip = [string](Get-ObjectProperty -InputObject $ipConfiguration -Name "PrivateIpAddress" -DefaultValue "")
        if ([string]::IsNullOrWhiteSpace($ip)) { continue }
        $all.Add($ip)
        $linkProperties = Get-ObjectProperty -InputObject $ipConfiguration -Name "PrivateLinkConnectionProperties"
        $fqdns = @((Get-ObjectProperty -InputObject $linkProperties -Name "Fqdns" -DefaultValue @()))
        if (@($fqdns | Where-Object { (& $normalize ([string]$_)) -ieq $target }).Count -gt 0) { $mapped.Add($ip) }
    }
    foreach ($customDnsConfig in @($CustomDnsConfigs | Where-Object { $null -ne $_ })) {
        $configFqdn = [string](Get-ObjectProperty -InputObject $customDnsConfig -Name "Fqdn" -DefaultValue "")
        foreach ($ip in @((Get-ObjectProperty -InputObject $customDnsConfig -Name "IpAddresses" -DefaultValue @()))) {
            if ([string]::IsNullOrWhiteSpace([string]$ip)) { continue }
            $all.Add([string]$ip)
            if ((& $normalize $configFqdn) -ieq $target) { $mapped.Add([string]$ip) }
        }
    }

    $mappedIps = [string[]]@($mapped | Sort-Object -Unique)
    $ips = [string[]]@($all | Sort-Object -Unique)
    if ($mappedIps.Count -gt 0) { $ips = $mappedIps }
    return [pscustomobject]@{
        Ips         = $ips
        MatchedFqdn = $mappedIps.Count -gt 0
    }
}

function Get-HostNetworkContext {
    $addresses = [System.Collections.Generic.List[string]]::new()
    $dnsServers = [System.Collections.Generic.List[string]]::new()
    foreach ($adapter in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($adapter.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        if ($adapter.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
        $properties = $adapter.GetIPProperties()
        foreach ($unicast in $properties.UnicastAddresses) {
            if ($unicast.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { $addresses.Add($unicast.Address.ToString()) }
        }
        foreach ($dnsAddress in $properties.DnsAddresses) {
            if ($dnsAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { $dnsServers.Add($dnsAddress.ToString()) }
        }
    }
    return [pscustomobject][ordered]@{
        HostName      = [Environment]::MachineName
        IPv4Addresses = @($addresses | Sort-Object -Unique)
        DnsServers    = @($dnsServers | Select-Object -Unique)
    }
}

# ---------- Azure access-check helpers (pure evaluation; no Azure writes) ----------
function Test-ArmActionGranted {
    param(
        [AllowEmptyCollection()] [object[]]$PermissionSets,
        [Parameter(Mandatory)] [string]$Action,
        [switch]$DataAction
    )
    # Azure RBAC uses wildcard patterns. NotActions/NotDataActions exclude
    # actions from the *same* permission entry; another entry can grant them.
    foreach ($permission in $PermissionSets) {
        $allowProperty = if ($DataAction) { 'dataActions' } else { 'actions' }
        $denyProperty  = if ($DataAction) { 'notDataActions' } else { 'notActions' }
        $allows = @((Get-ObjectProperty -InputObject $permission -Name $allowProperty -DefaultValue @()))
        $denies = @((Get-ObjectProperty -InputObject $permission -Name $denyProperty -DefaultValue @()))
        $matched = @($allows | Where-Object { $Action -like ([string]$_) }).Count -gt 0
        $excluded = @($denies | Where-Object { $Action -like ([string]$_) }).Count -gt 0
        if ($matched -and -not $excluded) { return $true }
    }
    return $false
}

function Test-ArmScope {
    param([string]$Scope, [string]$SubscriptionId)
    # The documented permissions endpoint supports RG and resource scopes.
    # Block cross-subscription/foreign paths and subscription-only paths.
    $escapedSubscription = [regex]::Escape($SubscriptionId)
    if ($Scope -match "[?#]" -or $Scope -match "//") { return $false }
    return $Scope -match "(?i)^/subscriptions/$escapedSubscription(?:/resourceGroups/[a-z0-9_.()\-]+(?:/providers/[a-z0-9.]+/[a-z0-9_.()\-/]+)?)?$"
}

function Test-ScopeAncestor {
    param([string]$Ancestor, [string]$Target)
    $a = $Ancestor.TrimEnd('/')
    $t = $Target.TrimEnd('/')
    return $t -ieq $a -or $t.StartsWith(($a + '/'), [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-CurrentPrincipalObjectId {
    # Used solely for role-assignment display; never log or persist JWT/token.
    $managementUrl = [string]((Get-AzContext).Environment.ResourceManagerUrl)
    if ([string]::IsNullOrWhiteSpace($managementUrl)) { throw 'Cannot determine Azure Resource Manager endpoint for active cloud.' }
    $tokenResponse = Get-AzAccessToken -ResourceUrl $managementUrl -ErrorAction Stop
    $token = $tokenResponse.Token
    if ($token -is [securestring]) {
        $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($token)
        try { $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    }
    $parts = ([string]$token).Split('.')
    if ($parts.Count -lt 2) { throw 'Access token is not a JWT.' }
    $payload = $parts[1].Replace('-', '+').Replace('_', '/')
    $payload = $payload.PadRight($payload.Length + ((4 - $payload.Length % 4) % 4), '=')
    $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
    $objectId = [string](Get-ObjectProperty -InputObject $claims -Name 'oid' -DefaultValue '')
    $parsedId = [guid]::Empty
    if (-not [guid]::TryParse($objectId, [ref]$parsedId)) { throw 'No valid oid claim in current Azure access token.' }
    return $objectId
}

function Get-EffectiveArmPermissions {
    param([Parameter(Mandatory)] [string]$Scope)
    # Invoke-AzRestMethod uses the current Az context, not a client secret.
    $path = "$Scope/providers/Microsoft.Authorization/permissions?api-version=2022-04-01"
    $all = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $managementUrl = [string]((Get-AzContext).Environment.ResourceManagerUrl)
    if (-not $managementUrl) { throw 'Azure cloud endpoint is unavailable.' }
    $managementHost = ([uri]$managementUrl).Host
    while (-not [string]::IsNullOrWhiteSpace($path)) {
        if (-not $seen.Add($path)) { throw 'Repeated nextLink in Azure permissions response.' }
        $response = if ($path.StartsWith("https://", [StringComparison]::OrdinalIgnoreCase)) {
            Invoke-AzRestMethod -Uri ([uri]$path) -Method GET -ErrorAction Stop
        } else {
            Invoke-AzRestMethod -Path $path -Method GET -ErrorAction Stop
        }
        if ([int]$response.StatusCode -lt 200 -or [int]$response.StatusCode -ge 300) {
            throw "Azure permissions API returned HTTP $($response.StatusCode)."
        }
        $body = $response.Content | ConvertFrom-Json -Depth 30
        if ($null -eq $body -or $null -eq $body.value) { throw 'Azure permissions API returned no permission-set value.' }
        foreach ($entry in @($body.value)) { if ($null -ne $entry) { $all.Add($entry) } }
        $next = [string](Get-ObjectProperty -InputObject $body -Name 'nextLink' -DefaultValue '')
        if ([string]::IsNullOrWhiteSpace($next)) { break }
        # Only traverse ARM continuation links; prevent arbitrary hosts.
        $continuationUri = [uri]$next
        if ($continuationUri.Scheme -ne 'https' -or $continuationUri.Host -ine $managementHost) { throw 'Unexpected permissions nextLink host.' }
        if (-not (Test-ScopeAncestor -Ancestor $Scope -Target $continuationUri.AbsolutePath)) { throw 'Unexpected permissions nextLink scope.' }
        $path = $next
    }
    return @($all.ToArray())
}

function Invoke-RbacPreflight {
    param([Parameter(Mandatory)] [object]$Configuration,
          [Parameter(Mandatory)] [string]$SubscriptionId)

    $items = @((Get-ObjectProperty -InputObject $Configuration -Name 'rbacChecks' -DefaultValue @()))
    $requireChecks = [bool](Get-ObjectProperty -InputObject $Configuration -Name 'requireRbacChecks' -DefaultValue $false)
    if ($items.Count -eq 0) {
        Add-Result -Category 'RBAC' -Check 'Azure access checks configured' -Status $(if ($requireChecks) { 'FAIL' } else { 'SKIP' }) -Evidence 'No rbacChecks entries supplied.' -Remediation 'Specify Azure resource-group/resource scopes and required actions for the planned migration stage.'
        return
    }
    $principalId = ''
    $principalLookupError = ''
    $assignments = @()
    try {
        $principalId = Get-CurrentPrincipalObjectId
        # Includes direct assignments and, for users where supported, group assignments.
        $assignments = @(Get-AzRoleAssignment -ObjectId $principalId -ExpandPrincipalGroups -ErrorAction Stop)
        Add-Result -Category 'RBAC' -Check 'Current principal role inventory' -Status 'PASS' -Evidence "ObjectId=$principalId; AssignmentsReturned=$($assignments.Count)"
    }
    catch {
        $principalLookupError = $_.Exception.Message
        Add-Result -Category 'RBAC' -Check 'Current principal role inventory' -Status 'WARN' -Evidence "Unable to enumerate current principal role assignments: $principalLookupError" -Remediation 'Verify Azure Authorization read access and check identity/group/PIM assignments in Azure Portal > Access control (IAM).'
    }
    foreach ($item in $items) {
        $scope = [string](Get-ObjectProperty -InputObject $item -Name 'scope' -DefaultValue '')
        $scope = $scope.TrimEnd('/')
        $name = [string](Get-ObjectProperty -InputObject $item -Name 'name' -DefaultValue $scope)
        if ([string]::IsNullOrWhiteSpace($name)) { $name = 'Unnamed access check' }
        $requiredActions = @((Get-ObjectProperty -InputObject $item -Name 'requiredActions' -DefaultValue @()))
        $requiredData = @((Get-ObjectProperty -InputObject $item -Name 'requiredDataActions' -DefaultValue @()))
        $expectedRoles = @((Get-ObjectProperty -InputObject $item -Name 'expectedRoleNames' -DefaultValue @()))
        if (-not (Test-ArmScope -Scope $scope -SubscriptionId $SubscriptionId)) {
            Add-Result -Category 'RBAC' -Check "$name scope" -Status 'FAIL' -Evidence "Unsupported or out-of-subscription scope: $scope" -Remediation 'Use a subscription, resource group, or resource ARM ID in the selected subscription.'
            continue
        }
        if ($scope -ieq "/subscriptions/$SubscriptionId" -and ($requiredActions.Count -gt 0 -or $requiredData.Count -gt 0)) {
            Add-Result -Category 'RBAC' -Check "$name scope" -Status 'FAIL' -Evidence 'Action checks at subscription-only scope are not supported by the documented resource/RG permissions API.' -Remediation 'Use a resource-group/resource scope for exact operations, or subscription-scoped expectedRoleNames for role inventory only.'
            continue
        }
        if ($requiredActions.Count -eq 0 -and $requiredData.Count -eq 0 -and $expectedRoles.Count -eq 0) {
            Add-Result -Category 'RBAC' -Check "$name requirements" -Status 'FAIL' -Evidence 'No actions, data actions, or expected role names configured.' -Remediation 'Define the exact operations needed for the migration stage.'
            continue
        }
        $invalidOperations = 0
        foreach ($action in @($requiredActions) + @($requiredData)) {
            if ([string]::IsNullOrWhiteSpace([string]$action) -or [string]$action -match '[\*\?\[\]]') {
                Add-Result -Category 'RBAC' -Check "$name requirements" -Status 'FAIL' -Evidence "Invalid required operation: $action. Must be a concrete Azure operation, not a wildcard."
                $invalidOperations++
            }
        }
        if ($invalidOperations -gt 0) { continue }
        if ($requiredActions.Count -gt 0 -or $requiredData.Count -gt 0) {
            try {
                $permissions = @(Get-EffectiveArmPermissions -Scope $scope)
                foreach ($op in $requiredActions) {
                    $operation = [string]$op
                    if ($operation -match '[\*\?\[\]]' -or [string]::IsNullOrWhiteSpace($operation)) { continue }
                    $granted = Test-ArmActionGranted -PermissionSets $permissions -Action $operation
                    Add-Result -Category 'RBAC' -Check "$name ARM $operation" -Status $(if ($granted) {'PASS'} else {'FAIL'}) -Evidence "Scope=$scope; EffectiveAllowed=$granted" -Remediation $(if ($granted) { '' } else { 'Have the customer administrator approve the minimum required Azure role/permission at the correct scope; rerun.' })
                }
                foreach ($op in $requiredData) {
                    $operation = [string]$op
                    if ($operation -match '[\*\?\[\]]' -or [string]::IsNullOrWhiteSpace($operation)) { continue }
                    $granted = Test-ArmActionGranted -PermissionSets $permissions -Action $operation -DataAction
                    Add-Result -Category 'RBAC' -Check "$name DATA $operation" -Status $(if ($granted) {'PASS'} else {'FAIL'}) -Evidence "Scope=$scope; EffectiveAllowed=$granted" -Remediation $(if ($granted) { '' } else { 'Verify the needed data-plane RBAC assignment and scope; data-service runtime tests may still be required.' })
                }
            }
            catch {
                Add-Result -Category 'RBAC' -Check "$name effective permissions" -Status 'FAIL' -Evidence "Scope=$scope; $($_.Exception.Message)" -Remediation 'Verify ARM permissions API access, selected identity, subscription, target scope, and active PIM role; do not treat an unverifiable operation as PASS.'
            }
        }
        if ($expectedRoles.Count -gt 0) {
            if ($principalLookupError) {
                Add-Result -Category 'RBAC' -Check "$name role requirement" -Status 'FAIL' -Evidence 'Expected roles cannot be verified because role inventory failed.' -Remediation 'Verify role assignments including inherited and group-based roles in IAM.'
            }
            else {
                $applicable = @($assignments | Where-Object {
                    $roleScope = [string](Get-ObjectProperty -InputObject $_ -Name 'Scope' -DefaultValue '')
                    # Assignments listed for the subscription include management-group scopes only when
                    # that management group is an ancestor of the subscription.
                    $roleScope -and ((Test-ScopeAncestor -Ancestor $roleScope -Target $scope) -or $roleScope -match '^/providers/Microsoft\.Management/managementGroups/[^/]+$')
                })
                $roleSummary = @($applicable | ForEach-Object { [string](Get-ObjectProperty -InputObject $_ -Name 'RoleDefinitionName' -DefaultValue '') } | Where-Object { $_ } | Sort-Object -Unique)
                # Policy is any-of, not an assumption that a particular role grants all operations.
                $roleMatches = @($roleSummary | Where-Object { $expectedRoles -contains $_ })
                Add-Result -Category 'RBAC' -Check "$name role requirement" -Status $(if ($roleMatches.Count -gt 0) {'PASS'} else {'FAIL'}) -Evidence ("Scope={0}; AllowedRoles={1}; ApplicableRoles={2}; Match={3}" -f $scope, ($expectedRoles -join ','), ($roleSummary -join ','), ($roleMatches -join ',')) -Remediation $(if ($roleMatches.Count -gt 0) { '' } else { 'Confirm direct, inherited, group and activated PIM assignments, or use a role explicitly approved for this migration stage.' })
            }
        }
    }
}

function Write-Report {
    param(
        [Parameter(Mandatory)] [string]$Directory,
        [Parameter(Mandatory)] [object]$Configuration
    )

    New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    $stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
    $baseName = if ($Stage -eq "All") { "technical-preflight-$stamp" } else { "technical-preflight-$($Stage.ToLowerInvariant())-$stamp" }
    $jsonPath = Join-Path $Directory "$baseName.json"
    $csvPath = Join-Path $Directory "$baseName.csv"

    $passCount = @($script:Results | Where-Object Status -eq "PASS").Count
    $warnCount = @($script:Results | Where-Object Status -eq "WARN").Count
    $failCount = @($script:Results | Where-Object Status -eq "FAIL").Count
    $skipCount = @($script:Results | Where-Object Status -eq "SKIP").Count

    $report = [ordered]@{
        SchemaVersion = "1.2"
        RunId         = $script:RunId
        Stage         = $Stage
        StartedAtUtc  = $script:StartedAt.ToUniversalTime().ToString("o")
        EndedAtUtc    = (Get-Date).ToUniversalTime().ToString("o")
        Host          = [Environment]::MachineName
        ExecutionHost = Get-HostNetworkContext
        PowerShell    = $PSVersionTable.PSVersion.ToString()
        Subscription  = Get-ObjectProperty -InputObject $Configuration -Name "subscriptionId" -DefaultValue ""
        Location      = Get-ObjectProperty -InputObject $Configuration -Name "location" -DefaultValue ""
        Summary       = [ordered]@{
            Pass = $passCount
            Warn = $warnCount
            Fail = $failCount
            Skip = $skipCount
        }
        Results       = @($script:Results)
    }

    $report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $jsonPath -Encoding utf8
    $script:Results | Export-Csv -LiteralPath $csvPath -Encoding utf8

    Write-Host ""
    Write-Host ("Summary: PASS={0}, WARN={1}, FAIL={2}, SKIP={3}" -f $passCount, $warnCount, $failCount, $skipCount) -ForegroundColor Cyan
    Write-Host "JSON report: $jsonPath"
    Write-Host "CSV report : $csvPath"

    return [pscustomobject]@{
        JsonPath  = $jsonPath
        CsvPath   = $csvPath
        PassCount = $passCount
        WarnCount = $warnCount
        FailCount = $failCount
    }
}

# ---------- Load configuration ----------
try {
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Configuration file not found: $ConfigPath"
    }
    $resolvedConfigPath = (Resolve-Path -LiteralPath $ConfigPath).Path
    $configDirectory = Split-Path -Parent $resolvedConfigPath
    $config = Get-Content -LiteralPath $resolvedConfigPath -Raw | ConvertFrom-Json -Depth 20
    $subscriptionId = [string](Get-ObjectProperty -InputObject $config -Name "subscriptionId")
    $location = [string](Get-ObjectProperty -InputObject $config -Name "location")
    if ($runControlPlane -and [string]::IsNullOrWhiteSpace($subscriptionId)) { throw "config.subscriptionId is required." }
    if ($runControlPlane -and [string]::IsNullOrWhiteSpace($location)) { throw "config.location is required." }
    $resolvedOutputDirectory = Resolve-PathFromConfig -Path $OutputDirectory -ConfigDirectory (Get-Location).Path
    New-Item -ItemType Directory -Path $resolvedOutputDirectory -Force | Out-Null
}
catch {
    Write-Error $_.Exception.Message
    exit 2
}

# ---------- Prerequisites ----------
$dnsChecks = @(Get-ObjectProperty -InputObject $config -Name "dnsChecks" -DefaultValue @())
$checkVmQuota = [bool](Get-ObjectProperty -InputObject $config -Name "checkVmQuota" -DefaultValue $true)
$requiredModules = [System.Collections.Generic.List[string]]::new()
if ($runControlPlane) {
    @("Az.Accounts", "Az.Resources") | ForEach-Object { $requiredModules.Add($_) }
    if ($checkVmQuota) { $requiredModules.Add("Az.Compute") }
    if ($dnsChecks.Count -gt 0) {
        $requiredModules.Add("Az.Network")
        $requiredModules.Add("Az.PrivateDns")
    }
}

$missingModules = [System.Collections.Generic.List[string]]::new()
foreach ($moduleName in @($requiredModules | Sort-Object -Unique)) {
    $module = Get-Module -ListAvailable -Name $moduleName | Sort-Object Version -Descending | Select-Object -First 1
    if ($null -eq $module) {
        $missingModules.Add($moduleName)
        Add-Result -Category "Runtime" -Check "PowerShell module $moduleName" -Status "FAIL" -Evidence "Module is not installed." -Remediation "Install-Module $moduleName -Scope CurrentUser"
        continue
    }
    try {
        Import-Module $moduleName -ErrorAction Stop
        Add-Result -Category "Runtime" -Check "PowerShell module $moduleName" -Status "PASS" -Evidence ("Version {0}" -f $module.Version)
    }
    catch {
        $missingModules.Add($moduleName)
        Add-Result -Category "Runtime" -Check "PowerShell module $moduleName" -Status "FAIL" -Evidence ("Version {0} at {1} failed to import: {2}" -f $module.Version, $module.ModuleBase, $_.Exception.Message) -Remediation "Reinstall the module (Install-Module $moduleName -Scope CurrentUser -Force) from your approved repository, or remove the damaged version."
    }
}

if ($missingModules.Count -gt 0) {
    $script:RuntimeError = $true
}

if ($runNetworkTests) {
    $hostContext = Get-HostNetworkContext
    $hostEvidence = "Stage={0}; Host={1}; IPv4={2}; DnsServers={3}" -f $Stage, $hostContext.HostName, ($hostContext.IPv4Addresses -join ","), ($hostContext.DnsServers -join ",")
    if (@($hostContext.DnsServers).Count -gt 0) {
        Add-Result -Category "Runtime" -Check "Execution host network context" -Status "PASS" -Evidence $hostEvidence
    }
    else {
        Add-Result -Category "Runtime" -Check "Execution host network context" -Status "WARN" -Evidence "$hostEvidence (no IPv4 DNS server detected)" -Remediation "Verify the resolver configuration of the host that represents the migration network path."
    }
    if ($dnsChecks.Count -eq 0 -and -not $runControlPlane) {
        Add-Result -Category "Runtime" -Check "Network stage configuration" -Status "FAIL" -Evidence "-Stage Network requires at least one dnsChecks entry." -Remediation "Add dnsChecks with fqdn, expectedPrivateIps, and optional tcpPort/dnsServer."
        $script:RuntimeError = $true
    }
}

if (-not $runControlPlane) {
    Add-Result -Category "Runtime" -Check "Azure control-plane checks" -Status "SKIP" -Evidence "Skipped by -Stage Network: identity, RBAC, scope, providers, quota, template, private endpoint, and private DNS zone checks." -Remediation "Run -Stage ControlPlane (or All) from a host with Azure access to cover these checks."
}

# ---------- Azure context ----------
if ($runControlPlane -and -not $script:RuntimeError) {
    try {
        $context = Get-AzContext
        if ($null -eq $context -or $null -eq (Get-ObjectProperty -InputObject $context -Name "Account")) {
            throw "No Azure context. Authenticate before running (interactive: Connect-AzAccount; CI: workload identity or managed identity)."
        }
        $context = Set-AzContext -SubscriptionId $subscriptionId -ErrorAction Stop
        $contextSubscription = Get-ObjectProperty -InputObject $context -Name "Subscription"
        $contextAccount = Get-ObjectProperty -InputObject $context -Name "Account"
        $contextTenant = Get-ObjectProperty -InputObject $context -Name "Tenant"
        Add-Result -Category "Identity" -Check "Azure subscription context" -Status "PASS" -Evidence ("Subscription={0}; Account={1}; Tenant={2}" -f (Get-ObjectProperty -InputObject $contextSubscription -Name "Id"), (Get-ObjectProperty -InputObject $contextAccount -Name "Id"), (Get-ObjectProperty -InputObject $contextTenant -Name "Id"))
    }
    catch {
        Add-Result -Category "Identity" -Check "Azure subscription context" -Status "FAIL" -Evidence $_.Exception.Message -Remediation "Authenticate with the pipeline identity and verify it can read the target subscription."
        $script:RuntimeError = $true
    }
}

# ---------- Current-account RBAC and migration privileges ----------
if ($runControlPlane -and -not $script:RuntimeError) {
    Invoke-RbacPreflight -Configuration $config -SubscriptionId $subscriptionId
}

# ---------- Location and resource group ----------
$resourceGroupName = [string](Get-ObjectProperty -InputObject $config -Name "resourceGroupName" -DefaultValue "")
if ($runControlPlane -and -not $script:RuntimeError) {
    try {
        $targetLocation = Get-AzLocation | Where-Object { (Normalize-Location $_.Location) -eq (Normalize-Location $location) } | Select-Object -First 1
        if ($null -eq $targetLocation) {
            Add-Result -Category "Scope" -Check "Target location" -Status "FAIL" -Evidence "Location '$location' was not returned by Get-AzLocation." -Remediation "Use the canonical Azure region name and verify the cloud/environment."
        }
        else {
            Add-Result -Category "Scope" -Check "Target location" -Status "PASS" -Evidence ("{0} ({1})" -f $targetLocation.DisplayName, $targetLocation.Location)
        }
    }
    catch {
        Add-Result -Category "Scope" -Check "Target location" -Status "FAIL" -Evidence $_.Exception.Message
    }

    if (-not [string]::IsNullOrWhiteSpace($resourceGroupName)) {
        try {
            $rg = Get-AzResourceGroup -Name $resourceGroupName -ErrorAction Stop
            Add-Result -Category "Scope" -Check "Resource group exists" -Status "PASS" -Evidence ("{0}; Location={1}; State={2}" -f $rg.ResourceGroupName, $rg.Location, $rg.ProvisioningState)
        }
        catch {
            Add-Result -Category "Scope" -Check "Resource group exists" -Status "FAIL" -Evidence $_.Exception.Message -Remediation "Create the resource group in a prior approved stage, or correct resourceGroupName."
        }

        try {
            $locks = @(Get-AzResourceLock -ResourceGroupName $resourceGroupName -ErrorAction Stop)
            if ($locks.Count -eq 0) {
                Add-Result -Category "Governance" -Check "Resource group locks" -Status "PASS" -Evidence "No locks were returned for the resource group."
            }
            foreach ($lock in $locks) {
                $lockProperties = Get-ObjectProperty -InputObject $lock -Name "Properties"
                $level = [string](Get-ObjectProperty -InputObject $lockProperties -Name "Level" -DefaultValue (Get-ObjectProperty -InputObject $lock -Name "Level" -DefaultValue "Unknown"))
                $lockName = [string](Get-ObjectProperty -InputObject $lock -Name "Name" -DefaultValue "Unnamed")
                $lockedType = [string](Get-ObjectProperty -InputObject $lock -Name "ResourceType" -DefaultValue "")
                $lockedName = [string](Get-ObjectProperty -InputObject $lock -Name "ResourceName" -DefaultValue "")
                $lockTarget = if ($lockedType -and $lockedName) { "$lockedType/$lockedName" } else { "resource group $resourceGroupName" }
                $lockNotes = [string](Get-ObjectProperty -InputObject $lockProperties -Name "Notes" -DefaultValue "")
                $lockDetail = "Level={0}; LockedResource={1}; Notes={2}" -f $level, $lockTarget, $lockNotes
                if ($level -ieq "ReadOnly") {
                    Add-Result -Category "Governance" -Check "Resource lock $lockName" -Status "FAIL" -Evidence "$lockDetail; deployment writes can be blocked." -Remediation "Use an approved lock-handling procedure; do not remove locks silently in pre-flight."
                }
                else {
                    Add-Result -Category "Governance" -Check "Resource lock $lockName" -Status "WARN" -Evidence "$lockDetail; deletion operations can be blocked." -Remediation "Confirm the planned change does not require deletion or replacement."
                }
            }
        }
        catch {
            Add-Result -Category "Governance" -Check "Resource group locks" -Status "WARN" -Evidence $_.Exception.Message -Remediation "Grant read access to locks or validate locks in a separate governance stage."
        }
    }
}

# ---------- Resource providers and resource-type location support ----------
if ($runControlPlane -and -not $script:RuntimeError) {
    try {
        $providers = @(Get-AzResourceProvider -ListAvailable)
        $requiredProviders = @((Get-ObjectProperty -InputObject $config -Name "requiredProviders" -DefaultValue @("Microsoft.Resources", "Microsoft.Network")))
        foreach ($namespace in $requiredProviders) {
            $provider = $providers | Where-Object ProviderNamespace -IEQ ([string]$namespace) | Select-Object -First 1
            if ($null -eq $provider) {
                Add-Result -Category "Provider" -Check ([string]$namespace) -Status "FAIL" -Evidence "Provider namespace was not returned." -Remediation "Verify the namespace and subscription cloud."
                continue
            }

            $state = [string](Get-ObjectProperty -InputObject $provider -Name "RegistrationState" -DefaultValue "Unknown")
            switch -Regex ($state) {
                "^Registered$" {
                    Add-Result -Category "Provider" -Check ([string]$namespace) -Status "PASS" -Evidence "RegistrationState=Registered"
                    break
                }
                "^Registering$" {
                    Add-Result -Category "Provider" -Check ([string]$namespace) -Status "WARN" -Evidence "RegistrationState=Registering" -Remediation "Do not register every provider. Confirm the target region is ready by running template validation."
                    break
                }
                default {
                    Add-Result -Category "Provider" -Check ([string]$namespace) -Status "FAIL" -Evidence ("RegistrationState={0}" -f $state) -Remediation ("After approval, register only the needed provider: Register-AzResourceProvider -ProviderNamespace {0}" -f $namespace)
                }
            }
        }

        $requiredResourceTypes = @((Get-ObjectProperty -InputObject $config -Name "requiredResourceTypes" -DefaultValue @()))
        foreach ($fullType in $requiredResourceTypes) {
            $parts = ([string]$fullType).Split("/", 2)
            if ($parts.Count -ne 2) {
                Add-Result -Category "Provider" -Check ([string]$fullType) -Status "FAIL" -Evidence "Expected providerNamespace/resourceType format."
                continue
            }
            # The -ListAvailable inventory already carries every resource type and its locations.
            $providerTypes = @($providers | Where-Object ProviderNamespace -IEQ $parts[0] | ForEach-Object { @($_.ResourceTypes) })
            $resourceType = $providerTypes | Where-Object ResourceTypeName -IEQ $parts[1] | Select-Object -First 1
            if ($null -eq $resourceType) {
                Add-Result -Category "Provider" -Check ([string]$fullType) -Status "FAIL" -Evidence "Resource type was not returned by the provider."
                continue
            }
            $supportedLocations = @($resourceType.Locations)
            if (Test-LocationSupported -SupportedLocations $supportedLocations -Location $location) {
                $scopeDescription = if ($supportedLocations.Count -eq 0) { "global/no location list" } elseif (@($supportedLocations | Where-Object { (Normalize-Location ([string]$_)) -eq "global" }).Count -gt 0) { "global resource type (location 'global')" } else { "supported in $location" }
                Add-Result -Category "Provider" -Check ([string]$fullType) -Status "PASS" -Evidence $scopeDescription
            }
            else {
                Add-Result -Category "Provider" -Check ([string]$fullType) -Status "FAIL" -Evidence ("Target region '$location' is not in the provider's location list.") -Remediation "Select a supported region or resource type/SKU."
            }
        }
    }
    catch {
        Add-Result -Category "Provider" -Check "Provider inventory" -Status "FAIL" -Evidence $_.Exception.Message
    }
}

# ---------- Compute quota ----------
if ($runControlPlane -and -not $script:RuntimeError -and $checkVmQuota) {
    try {
        $quotaWarnPercent = [double](Get-ObjectProperty -InputObject $config -Name "quotaWarnPercent" -DefaultValue 80)
        $vmUsage = @(Get-AzVMUsage -Location $location -ErrorAction Stop)
        $highUsage = [System.Collections.Generic.List[string]]::new()

        foreach ($usage in $vmUsage) {
            $limit = [double](Get-ObjectProperty -InputObject $usage -Name "Limit" -DefaultValue 0)
            $current = [double](Get-ObjectProperty -InputObject $usage -Name "CurrentValue" -DefaultValue 0)
            if ($limit -le 0) { continue }
            $percent = [math]::Round(($current / $limit) * 100, 2)
            if ($percent -ge $quotaWarnPercent) {
                $nameObject = Get-ObjectProperty -InputObject $usage -Name "Name"
                $displayName = [string](Get-ObjectProperty -InputObject $nameObject -Name "LocalizedValue" -DefaultValue (Get-ObjectProperty -InputObject $nameObject -Name "Value" -DefaultValue "Unknown quota"))
                $highUsage.Add(("{0}={1}/{2} ({3}%)" -f $displayName, $current, $limit, $percent))
            }
        }

        if ($highUsage.Count -eq 0) {
            Add-Result -Category "Quota" -Check "VM quota utilization threshold" -Status "PASS" -Evidence ("No nonzero-limit VM quota is at or above {0}% in {1}." -f $quotaWarnPercent, $location)
        }
        else {
            Add-Result -Category "Quota" -Check "VM quota utilization threshold" -Status "WARN" -Evidence ($highUsage -join "; ") -Remediation "Request quota increases before the deployment window and keep capacity checks separate from quota checks."
        }

        $quotaRequirements = @((Get-ObjectProperty -InputObject $config -Name "quotaRequirements" -DefaultValue @()))
        foreach ($requirement in $quotaRequirements) {
            $requiredName = [string](Get-ObjectProperty -InputObject $requirement -Name "name")
            $minimumHeadroom = [double](Get-ObjectProperty -InputObject $requirement -Name "minimumHeadroom" -DefaultValue 0)
            $match = $vmUsage | Where-Object {
                $nameObject = Get-ObjectProperty -InputObject $_ -Name "Name"
                ([string](Get-ObjectProperty -InputObject $nameObject -Name "LocalizedValue" -DefaultValue "") -ieq $requiredName) -or
                ([string](Get-ObjectProperty -InputObject $nameObject -Name "Value" -DefaultValue "") -ieq $requiredName)
            } | Select-Object -First 1

            if ($null -eq $match) {
                Add-Result -Category "Quota" -Check $requiredName -Status "FAIL" -Evidence "Quota name was not returned for the region." -Remediation "Use Get-AzVMUsage -Location <region> to copy the exact localized/value name into the configuration."
                continue
            }

            $limit = [double](Get-ObjectProperty -InputObject $match -Name "Limit" -DefaultValue 0)
            $current = [double](Get-ObjectProperty -InputObject $match -Name "CurrentValue" -DefaultValue 0)
            $headroom = $limit - $current
            if ($headroom -ge $minimumHeadroom) {
                Add-Result -Category "Quota" -Check $requiredName -Status "PASS" -Evidence ("Current={0}; Limit={1}; Headroom={2}; RequiredHeadroom={3}" -f $current, $limit, $headroom, $minimumHeadroom)
            }
            else {
                Add-Result -Category "Quota" -Check $requiredName -Status "FAIL" -Evidence ("Current={0}; Limit={1}; Headroom={2}; RequiredHeadroom={3}" -f $current, $limit, $headroom, $minimumHeadroom) -Remediation "Request a quota increase or reduce the planned deployment size before proceeding."
            }
        }
    }
    catch {
        Add-Result -Category "Quota" -Check "VM quota query" -Status "FAIL" -Evidence $_.Exception.Message -Remediation "Verify Az.Compute, region spelling, subscription context, and Reader access."
    }
}

# ---------- ARM/Bicep server-side validation and what-if ----------
$templateConfig = Get-ObjectProperty -InputObject $config -Name "template"
if ($runControlPlane -and -not $script:RuntimeError -and $null -ne $templateConfig) {
    $templateFileSetting = [string](Get-ObjectProperty -InputObject $templateConfig -Name "file" -DefaultValue "")
    if ([string]::IsNullOrWhiteSpace($templateFileSetting)) {
        Add-Result -Category "Deployment" -Check "Template validation" -Status "SKIP" -Evidence "template.file is empty."
    }
    elseif ([string]::IsNullOrWhiteSpace($resourceGroupName)) {
        Add-Result -Category "Deployment" -Check "Template validation" -Status "FAIL" -Evidence "resourceGroupName is required for resource-group template validation."
    }
    else {
        try {
            $templatePath = Resolve-PathFromConfig -Path $templateFileSetting -ConfigDirectory $configDirectory
            if (-not (Test-Path -LiteralPath $templatePath -PathType Leaf)) { throw "Template file not found: $templatePath" }

            $deploymentParameters = @{
                ResourceGroupName = $resourceGroupName
                TemplateFile      = $templatePath
                ErrorAction       = "Stop"
            }
            $parameterFileSetting = [string](Get-ObjectProperty -InputObject $templateConfig -Name "parametersFile" -DefaultValue "")
            if (-not [string]::IsNullOrWhiteSpace($parameterFileSetting)) {
                $parameterPath = Resolve-PathFromConfig -Path $parameterFileSetting -ConfigDirectory $configDirectory
                if (-not (Test-Path -LiteralPath $parameterPath -PathType Leaf)) { throw "Parameter file not found: $parameterPath" }
                $deploymentParameters.TemplateParameterFile = $parameterPath
            }

            $validation = @(Test-AzResourceGroupDeployment @deploymentParameters)
            if ($validation.Count -eq 0) {
                Add-Result -Category "Deployment" -Check "ARM/Bicep server-side validation" -Status "PASS" -Evidence "Template validation returned no errors."
            }
            else {
                $messages = @($validation | ForEach-Object { [string](Get-ObjectProperty -InputObject $_ -Name "Message" -DefaultValue ($_ | Out-String).Trim()) })
                Add-Result -Category "Deployment" -Check "ARM/Bicep server-side validation" -Status "FAIL" -Evidence ($messages -join " | ") -Remediation "Correct schema, parameters, RBAC, provider registration, scope, API version, or naming conflicts."
            }

            $runWhatIf = [bool](Get-ObjectProperty -InputObject $templateConfig -Name "runWhatIf" -DefaultValue $true)
            if ($runWhatIf -and (Get-Command Get-AzResourceGroupDeploymentWhatIfResult -ErrorAction SilentlyContinue)) {
                $whatIfParameters = $deploymentParameters.Clone()
                $whatIfParameters.ResultFormat = "ResourceIdOnly"
                $whatIf = Get-AzResourceGroupDeploymentWhatIfResult @whatIfParameters
                $changes = @((Get-ObjectProperty -InputObject $whatIf -Name "Changes" -DefaultValue @()))
                $changeTypes = @($changes | ForEach-Object { [string](Get-ObjectProperty -InputObject $_ -Name "ChangeType" -DefaultValue "Unknown") })
                $deleteCount = @($changeTypes | Where-Object { $_ -ieq "Delete" }).Count
                $allowDeletes = [bool](Get-ObjectProperty -InputObject $templateConfig -Name "allowDeletes" -DefaultValue $false)
                if ($deleteCount -gt 0 -and -not $allowDeletes) {
                    Add-Result -Category "Deployment" -Check "ARM/Bicep what-if" -Status "FAIL" -Evidence ("{0} change(s), including {1} delete(s)." -f $changes.Count, $deleteCount) -Remediation "Review the what-if output. Explicitly set template.allowDeletes=true only after approval."
                }
                else {
                    Add-Result -Category "Deployment" -Check "ARM/Bicep what-if" -Status "PASS" -Evidence ("{0} predicted change(s); Delete={1}." -f $changes.Count, $deleteCount)
                }
            }
            elseif ($runWhatIf) {
                Add-Result -Category "Deployment" -Check "ARM/Bicep what-if" -Status "WARN" -Evidence "Get-AzResourceGroupDeploymentWhatIfResult is unavailable in the installed Az.Resources version." -Remediation "Update Az.Resources or run az deployment group what-if in the pipeline."
            }
            else {
                Add-Result -Category "Deployment" -Check "ARM/Bicep what-if" -Status "SKIP" -Evidence "Disabled by configuration."
            }
        }
        catch {
            Add-Result -Category "Deployment" -Check "Template validation/what-if" -Status "FAIL" -Evidence $_.Exception.Message -Remediation "Run Test-AzResourceGroupDeployment and what-if interactively to inspect the full provider error."
        }
    }
}
elseif ($runControlPlane -and -not $script:RuntimeError) {
    Add-Result -Category "Deployment" -Check "Template validation" -Status "SKIP" -Evidence "No template section was supplied."
}

# ---------- Private Endpoint DNS ----------
if (-not $script:RuntimeError) {
    foreach ($dnsCheck in $dnsChecks) {
        $fqdn = [string](Get-ObjectProperty -InputObject $dnsCheck -Name "fqdn" -DefaultValue "")
        if ([string]::IsNullOrWhiteSpace($fqdn)) {
            Add-Result -Category "DNS" -Check "Private Endpoint target" -Status "FAIL" -Evidence "dnsChecks[].fqdn is required."
            continue
        }
        $dnsServer = [string](Get-ObjectProperty -InputObject $dnsCheck -Name "dnsServer" -DefaultValue "")
        $dnsCheckName = if ([string]::IsNullOrWhiteSpace($dnsServer)) { $fqdn } else { "$fqdn via $dnsServer" }

        $configuredIps = @(@((Get-ObjectProperty -InputObject $dnsCheck -Name "expectedPrivateIps" -DefaultValue @())) | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)
        $expectedIps = [System.Collections.Generic.List[string]]::new()
        foreach ($ip in $configuredIps) { $expectedIps.Add($ip) }

        $peName = [string](Get-ObjectProperty -InputObject $dnsCheck -Name "privateEndpointName" -DefaultValue "")
        $peResourceGroup = [string](Get-ObjectProperty -InputObject $dnsCheck -Name "privateEndpointResourceGroup" -DefaultValue "")
        if ($runControlPlane -and -not [string]::IsNullOrWhiteSpace($peName) -and -not [string]::IsNullOrWhiteSpace($peResourceGroup)) {
            try {
                $privateEndpoint = Get-CachedValue -Key "pe|$peResourceGroup|$peName" -Factory { Get-AzPrivateEndpoint -Name $peName -ResourceGroupName $peResourceGroup -ErrorAction Stop }
                $provisioningState = [string](Get-ObjectProperty -InputObject $privateEndpoint -Name "ProvisioningState" -DefaultValue "Unknown")
                if ($provisioningState -ieq "Succeeded") {
                    Add-Result -Category "PrivateEndpoint" -Check $peName -Status "PASS" -Evidence "ProvisioningState=Succeeded"
                }
                else {
                    Add-Result -Category "PrivateEndpoint" -Check $peName -Status "FAIL" -Evidence ("ProvisioningState={0}" -f $provisioningState)
                }

                $connections = @()
                $connections += @((Get-ObjectProperty -InputObject $privateEndpoint -Name "PrivateLinkServiceConnections" -DefaultValue @()))
                $connections += @((Get-ObjectProperty -InputObject $privateEndpoint -Name "ManualPrivateLinkServiceConnections" -DefaultValue @()))
                $statuses = @($connections | Where-Object { $null -ne $_ } | ForEach-Object {
                    $state = Get-ObjectProperty -InputObject $_ -Name "PrivateLinkServiceConnectionState"
                    [string](Get-ObjectProperty -InputObject $state -Name "Status" -DefaultValue "Unknown")
                })
                if ($statuses.Count -gt 0 -and @($statuses | Where-Object { $_ -ine "Approved" }).Count -eq 0) {
                    Add-Result -Category "PrivateEndpoint" -Check "$peName connection approval" -Status "PASS" -Evidence ("Status={0}" -f ($statuses -join ","))
                }
                else {
                    Add-Result -Category "PrivateEndpoint" -Check "$peName connection approval" -Status "FAIL" -Evidence ("Status={0}" -f (($statuses | Where-Object { $_ }) -join ",")) -Remediation "Approve the private endpoint connection on the target resource."
                }

                $customDnsConfigs = @((Get-ObjectProperty -InputObject $privateEndpoint -Name "CustomDnsConfigs" -DefaultValue @()))
                $ipConfigurations = [System.Collections.Generic.List[object]]::new()
                foreach ($nicReference in @((Get-ObjectProperty -InputObject $privateEndpoint -Name "NetworkInterfaces" -DefaultValue @()))) {
                    $nicId = [string](Get-ObjectProperty -InputObject $nicReference -Name "Id" -DefaultValue "")
                    if ([string]::IsNullOrWhiteSpace($nicId)) { continue }
                    $nicResourceGroup = Get-ResourceIdPart -ResourceId $nicId -PartName "resourceGroups"
                    $nicName = Get-ResourceIdPart -ResourceId $nicId -PartName "networkInterfaces"
                    if ([string]::IsNullOrWhiteSpace($nicResourceGroup) -or [string]::IsNullOrWhiteSpace($nicName)) { continue }
                    $nic = Get-CachedValue -Key "nic|$nicResourceGroup|$nicName" -Factory { Get-AzNetworkInterface -ResourceGroupName $nicResourceGroup -Name $nicName -ErrorAction Stop }
                    foreach ($ipConfiguration in @((Get-ObjectProperty -InputObject $nic -Name "IpConfigurations" -DefaultValue @()))) {
                        if ($null -ne $ipConfiguration) { $ipConfigurations.Add($ipConfiguration) }
                    }
                }

                $endpointIps = Get-PrivateEndpointIpsForFqdn -Fqdn $fqdn -IpConfigurations $ipConfigurations.ToArray() -CustomDnsConfigs $customDnsConfigs
                foreach ($ip in @($endpointIps.Ips)) { if (-not [string]::IsNullOrWhiteSpace([string]$ip)) { $expectedIps.Add([string]$ip) } }
                if (-not $endpointIps.MatchedFqdn -and @($endpointIps.Ips).Count -gt 1) {
                    Add-Result -Category "PrivateEndpoint" -Check "$peName IP for $fqdn" -Status "WARN" -Evidence ("No NIC IP configuration or custom DNS entry lists this FQDN; comparing with all endpoint IPs ({0})." -f (@($endpointIps.Ips) -join ",")) -Remediation "Use the FQDN from the endpoint DNS configuration (Azure Migrate: Download DNS settings) so each name is compared with its own IP."
                }
                if ($configuredIps.Count -gt 0 -and $endpointIps.MatchedFqdn -and @($configuredIps | Where-Object { @($endpointIps.Ips) -contains $_ }).Count -eq 0) {
                    Add-Result -Category "PrivateEndpoint" -Check "$peName expectedPrivateIps for $fqdn" -Status "WARN" -Evidence ("Configured={0}; EndpointNic={1}" -f ($configuredIps -join ","), (@($endpointIps.Ips) -join ",")) -Remediation "Update dnsChecks[].expectedPrivateIps; -Stage Network compares DNS answers only with the configured IPs."
                }
            }
            catch {
                Add-Result -Category "PrivateEndpoint" -Check $peName -Status "FAIL" -Evidence $_.Exception.Message -Remediation "Verify Reader access, resource group, endpoint name, NIC access, and connection status."
            }
        }

        $expected = @($expectedIps | Sort-Object -Unique)
        if ($runNetworkTests) {
            try {
                $dnsResult = Resolve-DnsTarget -Fqdn $fqdn -DnsServer $dnsServer
                $resolved = @($dnsResult.Addresses)
                if ($resolved.Count -eq 0) {
                    Add-Result -Category "DNS" -Check $dnsCheckName -Status "FAIL" -Evidence ("{0} returned no A/AAAA addresses." -f $dnsResult.Resolver) -Remediation "Check private zone records, VNet links, and conditional forwarding."
                }
                elseif ($expected.Count -gt 0) {
                    $matching = @($resolved | Where-Object { $expected -contains $_ })
                    if ($matching.Count -gt 0) {
                        Add-Result -Category "DNS" -Check $dnsCheckName -Status "PASS" -Evidence ("Resolver={0}; Resolved={1}; ExpectedPE={2}; Aliases={3}" -f $dnsResult.Resolver, ($resolved -join ","), ($expected -join ","), ($dnsResult.Aliases -join ","))
                    }
                    else {
                        Add-Result -Category "DNS" -Check $dnsCheckName -Status "FAIL" -Evidence ("Resolver={0}; Resolved={1}; ExpectedPE={2}; Aliases={3}" -f $dnsResult.Resolver, ($resolved -join ","), ($expected -join ","), ($dnsResult.Aliases -join ",")) -Remediation "Run from the target VNet path; verify the zone A record, zone group, VNet link, and DNS forwarder."
                    }
                }
                else {
                    $privateAddresses = @($resolved | Where-Object { Test-PrivateIpAddress $_ })
                    if ($privateAddresses.Count -eq $resolved.Count) {
                        Add-Result -Category "DNS" -Check $dnsCheckName -Status "WARN" -Evidence ("Resolver={0}; resolved only to private address(es) {1}, but no endpoint IP was supplied/discovered for authoritative comparison." -f $dnsResult.Resolver, ($resolved -join ",")) -Remediation "Provide expectedPrivateIps or privateEndpointName/privateEndpointResourceGroup."
                    }
                    else {
                        Add-Result -Category "DNS" -Check $dnsCheckName -Status "FAIL" -Evidence ("Resolver={0}; resolved address(es) are not all private: {1}" -f $dnsResult.Resolver, ($resolved -join ",")) -Remediation "Verify the private DNS zone and execute the check from the intended private network."
                    }
                }
            }
            catch {
                $serverDescription = if ([string]::IsNullOrWhiteSpace($dnsServer)) { "host DNS servers" } else { $dnsServer }
                Add-Result -Category "DNS" -Check $dnsCheckName -Status "FAIL" -Evidence ("DnsServer={0}; {1}" -f $serverDescription, $_.Exception.Message) -Remediation "Check resolver reachability, conditional forwarding, VNet links, and private DNS A records."
            }
        }

        $dnsZoneName = [string](Get-ObjectProperty -InputObject $dnsCheck -Name "privateDnsZoneName" -DefaultValue "")
        $dnsZoneResourceGroup = [string](Get-ObjectProperty -InputObject $dnsCheck -Name "privateDnsZoneResourceGroup" -DefaultValue "")
        if ($runControlPlane -and -not [string]::IsNullOrWhiteSpace($dnsZoneName) -and -not [string]::IsNullOrWhiteSpace($dnsZoneResourceGroup)) {
            $zone = $null
            try {
                $zone = Get-CachedValue -Key "zone|$dnsZoneResourceGroup|$dnsZoneName" -Factory { Get-AzPrivateDnsZone -Name $dnsZoneName -ResourceGroupName $dnsZoneResourceGroup -ErrorAction Stop }
                Add-Result -Category "DNS" -Check "Private DNS zone $dnsZoneName" -Status "PASS" -Evidence ("ResourceId={0}" -f $zone.ResourceId)
            }
            catch {
                Add-Result -Category "DNS" -Check "Private DNS zone $dnsZoneName" -Status "FAIL" -Evidence $_.Exception.Message -Remediation "Verify the zone name, resource group, and Reader permissions."
            }

            if ($null -ne $zone) {
                $recordSetName = [string](Get-ObjectProperty -InputObject $dnsCheck -Name "recordSetName" -DefaultValue "")
                if ([string]::IsNullOrWhiteSpace($recordSetName)) { $recordSetName = Get-PrivateDnsRecordSetName -Fqdn $fqdn -ZoneName $dnsZoneName }
                try {
                    $recordSet = Get-AzPrivateDnsRecordSet -ResourceGroupName $dnsZoneResourceGroup -ZoneName $dnsZoneName -Name $recordSetName -RecordType A -ErrorAction Stop
                    $recordIps = @($recordSet.Records | ForEach-Object { [string](Get-ObjectProperty -InputObject $_ -Name "Ipv4Address" -DefaultValue "") } | Where-Object { $_ } | Sort-Object -Unique)
                    if ($recordIps.Count -eq 0) {
                        Add-Result -Category "DNS" -Check "A record $recordSetName.$dnsZoneName" -Status "FAIL" -Evidence "Record set contains no IPv4 addresses."
                    }
                    elseif ($expected.Count -eq 0 -or @($recordIps | Where-Object { $expected -contains $_ }).Count -gt 0) {
                        Add-Result -Category "DNS" -Check "A record $recordSetName.$dnsZoneName" -Status "PASS" -Evidence ("Addresses={0}; TTL={1}" -f ($recordIps -join ","), $recordSet.Ttl)
                    }
                    else {
                        Add-Result -Category "DNS" -Check "A record $recordSetName.$dnsZoneName" -Status "FAIL" -Evidence ("Record={0}; ExpectedPE={1}" -f ($recordIps -join ","), ($expected -join ",")) -Remediation "Repair the private DNS zone group or stale A record through the approved IaC workflow."
                    }
                }
                catch {
                    Add-Result -Category "DNS" -Check "A record $recordSetName.$dnsZoneName" -Status "FAIL" -Evidence $_.Exception.Message -Remediation "Create the record through the private endpoint's DNS zone group (or the approved DNS process), and verify recordSetName."
                }

                $queryVnetResourceId = [string](Get-ObjectProperty -InputObject $dnsCheck -Name "queryVnetResourceId" -DefaultValue "")
                if (-not [string]::IsNullOrWhiteSpace($queryVnetResourceId)) {
                    $linkCheckName = "VNet link $dnsZoneName -> $(($queryVnetResourceId.TrimEnd('/') -split '/')[-1])"
                    try {
                        $links = @(Get-CachedValue -Key "links|$dnsZoneResourceGroup|$dnsZoneName" -Factory { @(Get-AzPrivateDnsVirtualNetworkLink -ResourceGroupName $dnsZoneResourceGroup -ZoneName $dnsZoneName -ErrorAction Stop) })
                        $link = $links | Where-Object { ([string](Get-ObjectProperty -InputObject $_ -Name "VirtualNetworkId" -DefaultValue "")).TrimEnd("/") -ieq $queryVnetResourceId.TrimEnd("/") } | Select-Object -First 1
                        if ($null -eq $link) {
                            Add-Result -Category "DNS" -Check $linkCheckName -Status "FAIL" -Evidence "No link found for $queryVnetResourceId" -Remediation "Link the private DNS zone to every VNet containing clients that must resolve the endpoint."
                        }
                        else {
                            $linkState = [string](Get-ObjectProperty -InputObject $link -Name "VirtualNetworkLinkState" -DefaultValue "Unknown")
                            $provisioning = [string](Get-ObjectProperty -InputObject $link -Name "ProvisioningState" -DefaultValue "Unknown")
                            if ($linkState -ieq "Completed" -and $provisioning -ieq "Succeeded") {
                                Add-Result -Category "DNS" -Check $linkCheckName -Status "PASS" -Evidence ("Name={0}; LinkState={1}; ProvisioningState={2}; ResolutionPolicy={3}" -f $link.Name, $linkState, $provisioning, (Get-ObjectProperty -InputObject $link -Name "ResolutionPolicy" -DefaultValue "Default"))
                            }
                            else {
                                Add-Result -Category "DNS" -Check $linkCheckName -Status "FAIL" -Evidence ("Name={0}; LinkState={1}; ProvisioningState={2}" -f $link.Name, $linkState, $provisioning)
                            }
                        }
                    }
                    catch {
                        Add-Result -Category "DNS" -Check $linkCheckName -Status "FAIL" -Evidence $_.Exception.Message -Remediation "Verify Reader access to the private DNS zone virtual network links."
                    }
                }
            }
        }

        $tcpPort = [int](Get-ObjectProperty -InputObject $dnsCheck -Name "tcpPort" -DefaultValue 0)
        if ($runNetworkTests -and $tcpPort -gt 0) {
            try {
                $tcpResult = Test-TcpEndpoint -HostName $fqdn -Port $tcpPort
                $outcome = Get-TcpCheckOutcome -TcpResult $tcpResult -ExpectedIps $expected -Port $tcpPort
                Add-Result -Category "Connectivity" -Check "$fqdn`:$tcpPort" -Status $outcome.Status -Evidence $outcome.Evidence -Remediation $outcome.Remediation
            }
            catch {
                Add-Result -Category "Connectivity" -Check "$fqdn`:$tcpPort" -Status "FAIL" -Evidence (Get-InnermostExceptionMessage -Exception $_.Exception)
            }
        }
    }

    if (-not $runNetworkTests -and $dnsChecks.Count -gt 0) {
        Add-Result -Category "DNS" -Check "DNS resolution and TCP tests" -Status "SKIP" -Evidence ("Skipped by -Stage ControlPlane for {0} dnsChecks entries." -f $dnsChecks.Count) -Remediation "Run -Stage Network (or All) from the network path that must use the private endpoints, such as the on-premises appliance or a self-hosted agent."
    }
}

# ---------- Finalize ----------
$reportResult = Write-Report -Directory $resolvedOutputDirectory -Configuration $config
if ($script:RuntimeError) { exit 2 }
if ($reportResult.FailCount -gt 0) { exit 1 }
if ($FailOnWarning -and $reportResult.WarnCount -gt 0) { exit 1 }
exit 0
