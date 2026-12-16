# Offline PowerShell 7 mock tests. Does not authenticate or modify Azure.
# Run: pwsh -NoProfile -File ./Test-RbacPreflight.ps1
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'Technical-Preflight.ps1'
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$tokens,[ref]$parseErrors)
if (@($parseErrors).Count -gt 0) { throw "PowerShell parse errors: $($parseErrors | Out-String)" }
$helperNames = @('Get-ObjectProperty','Test-ArmActionGranted','Test-ArmScope','Test-ScopeAncestor','Get-EffectiveArmPermissions','Invoke-RbacPreflight',
    'Normalize-Location','Test-LocationSupported','Get-PrivateDnsRecordSetName','Get-InnermostExceptionMessage','Test-PrivateIpAddress',
    'Test-TcpEndpoint','Get-TcpCheckOutcome','Get-PrivateEndpointIpsForFqdn')
foreach ($name in $helperNames) {
    $definition = $ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst]},$true) |
        Where-Object Name -eq $name | Select-Object -First 1
    if ($null -eq $definition) { throw "Function $name missing." }
    . ([scriptblock]::Create($definition.Extent.Text))
}
$script:passed = 0
function Assert-True { param([bool]$Test,[string]$Message)
    if (-not $Test) { throw "FAIL: $Message" }; $script:passed++
}
$rules = @(
    [pscustomobject]@{actions=@('Microsoft.Compute/*');notActions=@('Microsoft.Compute/virtualMachines/delete');dataActions=@();notDataActions=@()},
    [pscustomobject]@{actions=@('Microsoft.Compute/virtualMachines/delete');notActions=@();dataActions=@('Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read');notDataActions=@()}
)
Assert-True (Test-ArmActionGranted -PermissionSets $rules -Action 'Microsoft.Compute/virtualMachines/read') 'Wildcard allow'
Assert-True (Test-ArmActionGranted -PermissionSets $rules -Action 'Microsoft.Compute/virtualMachines/delete') 'Second grant overcomes first exclusion'
Assert-True (-not (Test-ArmActionGranted -PermissionSets $rules -Action 'Microsoft.Network/privateEndpoints/write')) 'Missing permission denied'
Assert-True (Test-ArmActionGranted -PermissionSets $rules -Action 'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read' -DataAction) 'Data action check'
$onlyExcluded = @($rules[0])
Assert-True (-not (Test-ArmActionGranted -PermissionSets $onlyExcluded -Action 'Microsoft.Compute/virtualMachines/delete')) 'NotActions exclusion'
Assert-True (-not (Test-ArmActionGranted -PermissionSets @() -Action 'Microsoft.Compute/virtualMachines/read')) 'Empty permissions fail closed'
$sub = '00000000-0000-0000-0000-000000000000'
$rg = "/subscriptions/$sub/resourceGroups/rg-migrate"
Assert-True (Test-ArmScope -Scope $rg -SubscriptionId $sub) 'Valid RG scope'
Assert-True (Test-ArmScope -Scope "/subscriptions/$sub" -SubscriptionId $sub) 'Valid subscription scope for role-only'
Assert-True (-not (Test-ArmScope -Scope '/subscriptions/other/resourceGroups/rg' -SubscriptionId $sub)) 'Foreign subscription denied'
Assert-True (-not (Test-ArmScope -Scope "$rg?api-version=2022-04-01" -SubscriptionId $sub)) 'Reject path with query'
Assert-True (Test-ScopeAncestor -Ancestor "/subscriptions/$sub" -Target $rg) 'Inherited subscription role'
Assert-True (-not (Test-ScopeAncestor -Ancestor "${rg}2" -Target $rg)) 'Unrelated RG role not inherited'

function Get-AzContext { [pscustomobject]@{Environment=[pscustomobject]@{ResourceManagerUrl='https://management.azure.com/'}} }
function Invoke-AzRestMethod { [CmdletBinding()] param([string]$Path,[uri]$Uri,[string]$Method)
    $actual = if ($Uri) { [string]$Uri } else { $Path }
    if ($actual -notlike '*Microsoft.Authorization/permissions*') { throw "Unexpected REST path: $actual" }
    [pscustomobject]@{StatusCode=200;Content='{"value":[{"actions":["Microsoft.Compute/virtualMachines/write"],"notActions":[],"dataActions":[],"notDataActions":[]}]}' }
}
$effective = @(Get-EffectiveArmPermissions -Scope $rg)
Assert-True ($effective.Count -eq 1) 'Mock permissions API response parsed'
Assert-True (Test-ArmActionGranted -PermissionSets $effective -Action 'Microsoft.Compute/virtualMachines/write') 'Effective operation passes'
Assert-True (-not (Test-ArmActionGranted -PermissionSets $effective -Action 'Microsoft.Network/networkInterfaces/write')) 'Missing action fails'

function Get-CurrentPrincipalObjectId { '11111111-1111-1111-1111-111111111111' }
function Get-AzRoleAssignment { [CmdletBinding()] param([string]$ObjectId,[switch]$ExpandPrincipalGroups)
    [pscustomobject]@{ Scope="/subscriptions/$sub";RoleDefinitionName='Azure Migrate Execute Expert' }
}
$script:Results = [System.Collections.Generic.List[object]]::new()
function Add-Result { param([string]$Category,[string]$Check,[string]$Status,[string]$Evidence,[string]$Remediation='')
    $script:Results.Add([pscustomobject]@{Category=$Category;Check=$Check;Status=$Status;Evidence=$Evidence;Remediation=$Remediation})
}
$config = [pscustomobject]@{requireRbacChecks=$true;rbacChecks=@(
    [pscustomobject]@{name='Action scope';scope=$rg;requiredActions=@('Microsoft.Compute/virtualMachines/write','Microsoft.Network/networkInterfaces/write');requiredDataActions=@();expectedRoleNames=@()},
    [pscustomobject]@{name='Role scope';scope="/subscriptions/$sub";requiredActions=@();requiredDataActions=@();expectedRoleNames=@('Azure Migrate Execute Expert')}
)}
Invoke-RbacPreflight -Configuration $config -SubscriptionId $sub
Assert-True (@($script:Results | Where-Object { $_.Check -like '*ARM Microsoft.Compute/virtualMachines/write' -and $_.Status -eq 'PASS' }).Count -eq 1) 'Configured granted action passes'
Assert-True (@($script:Results | Where-Object { $_.Check -like '*ARM Microsoft.Network/networkInterfaces/write' -and $_.Status -eq 'FAIL' }).Count -eq 1) 'Configured missing action fails'
Assert-True (@($script:Results | Where-Object { $_.Check -like '*role requirement' -and $_.Status -eq 'PASS' }).Count -eq 1) 'Role name matched at ancestor scope'
$script:Results.Clear()
Invoke-RbacPreflight -Configuration ([pscustomobject]@{requireRbacChecks=$true;rbacChecks=@()}) -SubscriptionId $sub
Assert-True (@($script:Results | Where-Object Status -eq 'FAIL').Count -eq 1) 'Required RBAC checks cannot be silently skipped'

function Get-AzRoleAssignment { [CmdletBinding()] param([string]$ObjectId,[switch]$ExpandPrincipalGroups)
    [pscustomobject]@{ Scope='/providers/Microsoft.Management/managementGroups/mg-landingzones';RoleDefinitionName='Azure Migrate Owner' }
}
$script:Results.Clear()
Invoke-RbacPreflight -Configuration ([pscustomobject]@{requireRbacChecks=$true;rbacChecks=@(
    [pscustomobject]@{name='MG role';scope=$rg;requiredActions=@();requiredDataActions=@();expectedRoleNames=@('Azure Migrate Owner')}
)}) -SubscriptionId $sub
Assert-True (@($script:Results | Where-Object { $_.Check -eq 'MG role role requirement' -and $_.Status -eq 'PASS' }).Count -eq 1) 'Management-group role assignment is inherited'

# Region support: global resource types such as privateDnsZones report only "global".
Assert-True (Test-LocationSupported -SupportedLocations @('global') -Location 'westus2') 'Global resource type supported in any region'
Assert-True (Test-LocationSupported -SupportedLocations @('East US','West US 2') -Location 'westus2') 'Display-name region match'
Assert-True (-not (Test-LocationSupported -SupportedLocations @('East US') -Location 'westus2')) 'Unsupported region fails'

# Private DNS record names for multi-label Azure Migrate / Site Recovery FQDNs.
$migrateZone = 'privatelink.prod.migration.windowsazure.com'
Assert-True ((Get-PrivateDnsRecordSetName -Fqdn 'abc-agent.myw.disc.prod.migration.windowsazure.com' -ZoneName $migrateZone) -eq 'abc-agent.myw.disc') 'Public FQDN maps to multi-label record'
Assert-True ((Get-PrivateDnsRecordSetName -Fqdn 'abc-agent.myw.disc.privatelink.prod.migration.windowsazure.com' -ZoneName $migrateZone) -eq 'abc-agent.myw.disc') 'Privatelink FQDN maps to multi-label record'
Assert-True ((Get-PrivateDnsRecordSetName -Fqdn 'kv1.vault.azure.net' -ZoneName 'privatelink.vaultcore.azure.net') -eq 'kv1') 'Different public suffix falls back to first label'

# Multi-FQDN private endpoints compare each FQDN with its own NIC IP.
$asrFqdns = 'prot2','rcm1','id1','tel1','srs1'
$ipConfigs = for ($i = 0; $i -lt $asrFqdns.Count; $i++) {
    [pscustomobject]@{ PrivateIpAddress = "10.30.1.$(8 + $i)"; PrivateLinkConnectionProperties = [pscustomobject]@{ Fqdns = @("123-asr-pod01-$($asrFqdns[$i]).myw.siterecovery.windowsazure.com") } }
}
$srs = Get-PrivateEndpointIpsForFqdn -Fqdn '123-asr-pod01-srs1.myw.privatelink.siterecovery.windowsazure.com' -IpConfigurations $ipConfigs -CustomDnsConfigs @()
Assert-True ($srs.MatchedFqdn -and @($srs.Ips).Count -eq 1 -and $srs.Ips[0] -eq '10.30.1.12') 'Privatelink FQDN maps to its own endpoint IP'
$unknown = Get-PrivateEndpointIpsForFqdn -Fqdn 'other.myw.siterecovery.windowsazure.com' -IpConfigurations $ipConfigs -CustomDnsConfigs @()
Assert-True ((-not $unknown.MatchedFqdn) -and @($unknown.Ips).Count -eq 5) 'Unmapped FQDN falls back to all endpoint IPs'
Assert-True (@((Get-PrivateEndpointIpsForFqdn -Fqdn 'x.example' -IpConfigurations @() -CustomDnsConfigs @()).Ips).Count -eq 0) 'No endpoint IPs yields an empty list'

# TCP evidence must prove the private endpoint path, not just an open port.
$publicHit = Get-TcpCheckOutcome -TcpResult ([pscustomobject]@{Connected=$true;RemoteAddress='20.60.103.196';Error=''}) -ExpectedIps @('10.30.1.5') -Port 443
Assert-True ($publicHit.Status -eq 'FAIL') 'Connection to a non-endpoint IP fails'
$privateHit = Get-TcpCheckOutcome -TcpResult ([pscustomobject]@{Connected=$true;RemoteAddress='10.30.1.5';Error=''}) -ExpectedIps @('10.30.1.5') -Port 443
Assert-True ($privateHit.Status -eq 'PASS') 'Connection to the endpoint IP passes'
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
try {
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $open = Test-TcpEndpoint -HostName '127.0.0.1' -Port $port
    Assert-True ($open.Connected -and $open.RemoteAddress -eq '127.0.0.1') 'TCP test reports the IPv4 remote address'
}
finally { $listener.Stop() }
$closed = Test-TcpEndpoint -HostName '127.0.0.1' -Port $port -TimeoutMilliseconds 3000
Assert-True ((-not $closed.Connected) -and $closed.Error -and $closed.Error -notlike 'Exception calling*') 'TCP failure reports the socket error'

# -Stage Network runs without Az modules or an Azure context.
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("preflight-test-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tempRoot | Out-Null
try {
    $networkConfig = Join-Path $tempRoot 'network.json'
    '{"dnsChecks":[{"fqdn":"preflight-offline-test.invalid","expectedPrivateIps":["10.0.0.4"]}]}' | Set-Content -LiteralPath $networkConfig -Encoding utf8
    $pwshPath = (Get-Command pwsh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $pwshPath) { $pwshPath = (Get-Process -Id $PID).Path }
    & $pwshPath -NoProfile -File $scriptPath -ConfigPath $networkConfig -OutputDirectory (Join-Path $tempRoot 'out') -Stage Network *> $null
    $networkExit = $LASTEXITCODE
    $report = Get-ChildItem (Join-Path $tempRoot 'out') -Filter 'technical-preflight-network-*.json' | Select-Object -First 1 | Get-Content -Raw | ConvertFrom-Json
    Assert-True ($networkExit -eq 1 -and $report.Stage -eq 'Network') 'Network stage completes without Azure and reports the DNS failure'
    Assert-True (@($report.Results | Where-Object { $_.Check -like 'PowerShell module*' -or $_.Category -eq 'Identity' }).Count -eq 0) 'Network stage needs no Az modules or Azure sign-in'
    Assert-True (@($report.Results | Where-Object { $_.Category -eq 'DNS' -and $_.Check -eq 'preflight-offline-test.invalid' -and $_.Status -eq 'FAIL' }).Count -eq 1) 'Network stage resolves the configured FQDN'
}
finally {
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "PASS: $script:passed offline assertions; PowerShell syntax parsed." -ForegroundColor Green
