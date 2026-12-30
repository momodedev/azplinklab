#Requires -Version 5.1
# Workstation runner: ships the ext5-net toolkit to m2 through Azure Run Command, or (Cloud) checks the Arc resources in ARM.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preflight', 'Plan', 'Deploy', 'Verify', 'Maintenance', 'Refresh', 'Rollback', 'Report', 'Stage', 'Cloud')]
    [string]$Step,
    [ValidateSet('Open', 'Close')]
    [string]$GroupC,
    [ValidateRange(15, 480)]
    [int]$DurationMinutes,
    [ValidateRange(0, 15)]
    [int]$HeartbeatWaitMinutes,
    [string]$AzureCli = 'az'
)
$ErrorActionPreference = 'Stop'
if (($Step -eq 'Maintenance') -ne [bool]$GroupC) { throw 'Use -GroupC Open|Close with -Step Maintenance only.' }
if ($PSBoundParameters.ContainsKey('DurationMinutes') -and $GroupC -ne 'Open') { throw 'Use -DurationMinutes with -Step Maintenance -GroupC Open only.' }

Import-Module "$PSScriptRoot\Ext5Net.psm1" -Force
$config = Import-PowerShellDataFile "$PSScriptRoot\Ext5Net.psd1"
$vmTarget = @('--resource-group', $config.ResourceGroup, '--name', $config.HostName)

function Invoke-Ext5Azure {
    param([string[]]$Command)
    $lines = & $AzureCli @($Command + @('--subscription', $config.Subscription, '--only-show-errors', '--output', 'json'))
    if ($LASTEXITCODE -ne 0) { throw "Azure CLI '$($Command[0]) $($Command[1])' failed (exit $LASTEXITCODE)." }
    if ($lines) { ($lines -join "`n") | ConvertFrom-Json }
}

$account = Invoke-Ext5Azure @('account', 'show')
if ($account.id -ne $config.Subscription -or $account.tenantId -ne $config.TenantId -or $account.state -ne 'Enabled') {
    throw "Sign in to enabled subscription $($config.Subscription) in tenant $($config.TenantId) (Contoso)."
}

if ($Step -eq 'Cloud') {
    $outDir = Join-Path $PSScriptRoot 'evidence'
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    $failed = @()
    foreach ($t in $config.Targets) {
        try {
            Invoke-Ext5Check $outDir $t.Name 'Cloud' {
                $url = "https://management.azure.com/subscriptions/$($config.Subscription)/resourceGroups/$($config.ResourceGroup)/providers/Microsoft.HybridCompute/machines/$($t.Name)?api-version=2025-01-13"
                $m = Invoke-Ext5Azure @('rest', '--method', 'get', '--url', $url)
                $p = $m.properties
                $esu = $p.licenseProfile.esuProfile
                $lp = Invoke-Ext5Azure @('rest', '--method', 'get', '--url', ($url -replace '\?', '/licenseProfiles/default?'))
                $assigned = "$($lp.properties.esuProfile.assignedLicense)"
                $license = if ($assigned) { Invoke-Ext5Azure @('rest', '--method', 'get', '--url', "https://management.azure.com${assigned}?api-version=2025-01-13") }
                $ld = $license.properties.licenseDetails
                $fail = @()
                if ($p.status -ne 'Connected') { $fail += "status '$($p.status)'" }
                if ($p.privateLinkScopeResourceId -ne $config.PrivateLinkScope) { $fail += "private link scope '$($p.privateLinkScopeResourceId)'" }
                if ([version]$p.agentVersion -lt [version]$config.MinAgentVersion) { $fail += "agent $($p.agentVersion)" }
                if ($esu.esuEligibility -ne 'Eligible') { $fail += "ESU eligibility '$($esu.esuEligibility)'" }
                if ($esu.licenseAssignmentState -ne 'Assigned' -or -not $assigned) { $fail += "ESU license assignment '$($esu.licenseAssignmentState)' ($assigned)" }
                if ($license -and $ld.state -ne 'Activated') { $fail += "ESU license $($license.name) is '$($ld.state)'" }
                if ($fail.Count) { throw ($fail -join '; ') }
                Write-Host "$($t.Name) Cloud PASS: $($p.status) via $(($p.privateLinkScopeResourceId -split '/')[-1]), agent $($p.agentVersion), ESU $($esu.esuEligibility)/$($esu.licenseAssignmentState) license=$($license.name) ($($ld.state), $($ld.edition) $($ld.processors) $($ld.type)), lastStatusChange=$($p.lastStatusChange)"
                @{
                    Id = $m.id; Status = $p.status; LastStatusChange = $p.lastStatusChange; AgentVersion = $p.agentVersion
                    PrivateLinkScope = $p.privateLinkScopeResourceId; OsSku = $p.osSku
                    Esu = @{ Eligibility = $esu.esuEligibility; Assignment = $esu.licenseAssignmentState; ServerType = $esu.serverType; License = $assigned; LicenseDetails = $ld }
                }
            }
        }
        catch { $failed += "$($t.Name): $($_.Exception.Message)" }
    }
    if ($failed.Count) { throw "Cloud check failed: $($failed -join ' | ')" }
    return
}

$vm = Invoke-Ext5Azure (@('vm', 'get-instance-view') + $vmTarget)
if ($vm.name -ne $config.HostName -or $vm.location -ne $config.Region -or $vm.storageProfile.osDisk.osType -ne 'Windows') {
    throw "Unexpected host VM identity ($($vm.name) / $($vm.location))."
}
$power = ($vm.instanceView.statuses | Where-Object code -like 'PowerState/*').code
if ($power -ne 'PowerState/running') { throw "$($config.HostName) is $power; start it first." }
if ($vm.instanceView.vmAgent.statuses.code -notcontains 'ProvisioningState/succeeded') { throw 'Azure VM agent on m2 is not ready.' }

Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$stream = New-Object IO.MemoryStream
$zip = [IO.Compression.ZipArchive]::new($stream, 'Create', $true)
try {
    foreach ($file in 'Ext5Net.psd1', 'Ext5Net.psm1', 'Invoke-Ext5NetHost.ps1', 'Test-Ext5Net.ps1') {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$PSScriptRoot\$file", $file)
    }
}
finally { $zip.Dispose() }
$payload = [Convert]::ToBase64String($stream.ToArray())
$stream.Dispose()

$opts = "Step = '$Step'"
if ($GroupC) { $opts += "; GroupC = '$GroupC'" }
if ($PSBoundParameters.ContainsKey('DurationMinutes')) { $opts += "; DurationMinutes = $DurationMinutes" }
if ($PSBoundParameters.ContainsKey('HeartbeatWaitMinutes')) { $opts += "; HeartbeatWaitMinutes = $HeartbeatWaitMinutes" }

$bootstrap = @'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $folder = Join-Path $env:TEMP ('CSC-Ext5Net-' + [guid]::NewGuid().ToString('N'))
    $zipFile = "$folder.zip"
    try {
        [IO.File]::WriteAllBytes($zipFile, [Convert]::FromBase64String('__PAYLOAD__'))
        [IO.Compression.ZipFile]::ExtractToDirectory($zipFile, $folder)
        $opts = @{ __OPTS__ }
        & "$folder\Invoke-Ext5NetHost.ps1" @opts
    }
    finally {
        if (Test-Path -LiteralPath $zipFile) { Remove-Item -LiteralPath $zipFile -Force }
        if (Test-Path -LiteralPath $folder) {
            Get-ChildItem -LiteralPath $folder -File | Remove-Item -Force
            Remove-Item -LiteralPath $folder -Force
        }
    }
    'CSC-EXT5-RESULT OK'
}
catch {
    Write-Output "ERROR: $($_.Exception.Message) $($_.ScriptStackTrace)"
    'CSC-EXT5-RESULT FAILED'
    exit 1
}
'@
$bootstrap = $bootstrap.Replace('__OPTS__', $opts).Replace('__PAYLOAD__', $payload)

$tempScript = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($tempScript, $bootstrap)
    $res = Invoke-Ext5Azure (@('vm', 'run-command', 'invoke') + $vmTarget + @('--command-id', 'RunPowerShellScript', '--scripts', "@$tempScript"))
    $stdout = ($res.value | Where-Object code -like '*StdOut*').message
    $stderr = ($res.value | Where-Object code -like '*StdErr*').message
    $stdout
    if ($stderr -or "$stdout" -notmatch 'CSC-EXT5-RESULT OK\s*$') {
        throw "m2 step '$Step' failed or returned incomplete output: $stderr"
    }
}
finally {
    if (Test-Path -LiteralPath $tempScript) { Remove-Item -LiteralPath $tempScript -Force }
}
