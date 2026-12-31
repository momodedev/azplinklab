#Requires -Version 5.1
# Workstation runner: ships the ext6-wsus toolkit to m2 through Azure Run Command, or works on the Arc resources in ARM
# (AzureHarden = remove Azure Update Manager from the ESU servers; Cloud = read-only WSUS-only compliance check).
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Preflight', 'Harden', 'AzureHarden', 'Approve', 'Install', 'Verify', 'Cloud', 'Report', 'Rollback', 'Stage')]
    [string]$Step,
    [ValidateRange(5, 80)]
    [int]$MaxMinutes,
    [switch]$ProveBlocklist,
    [string]$AzureCli = 'az'
)
$ErrorActionPreference = 'Stop'
if ($ProveBlocklist -and $Step -ne 'AzureHarden') { throw 'Use -ProveBlocklist with -Step AzureHarden only.' }
if ($PSBoundParameters.ContainsKey('MaxMinutes') -and $Step -notin 'Approve', 'Install') { throw 'Use -MaxMinutes with -Step Approve or Install only.' }

Import-Module "$PSScriptRoot\Ext6Wsus.psm1" -Force
$config = Import-PowerShellDataFile "$PSScriptRoot\Ext6Wsus.psd1"
$vmTarget = @('--resource-group', $config.ResourceGroup, '--name', $config.HostName)
$api = '2025-01-13'
$rgUrl = "https://management.azure.com/subscriptions/$($config.Subscription)/resourceGroups/$($config.ResourceGroup)"

function Invoke-Ext6AzureRaw {
    param([string[]]$Command)
    $ErrorActionPreference = 'Continue'
    $all = & $AzureCli @($Command + @('--subscription', $config.Subscription, '--only-show-errors', '--output', 'json')) 2>&1
    $exit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    @{
        Exit = $exit
        Out = (@($all | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join "`n")
        Err = (@($all | Where-Object { $_ -is [Management.Automation.ErrorRecord] } | ForEach-Object { "$_" }) -join "`n")
    }
}

function Invoke-Ext6Azure {
    param([string[]]$Command)
    $r = Invoke-Ext6AzureRaw $Command
    if ($r.Exit -ne 0) { throw "Azure CLI '$($Command[0]) $($Command[1])' failed (exit $($r.Exit)): $($r.Err)" }
    if ($r.Out) { $r.Out | ConvertFrom-Json }
}

# GET that returns $null for a missing resource instead of failing.
function Get-Ext6Arm {
    param([string]$Url)
    $r = Invoke-Ext6AzureRaw @('rest', '--method', 'get', '--url', $Url)
    if ($r.Exit -eq 0) { if ($r.Out) { return ($r.Out | ConvertFrom-Json) } else { return $null } }
    if ($r.Err -match 'NotFound|\(404\)|could not be found|was not found') { return $null }
    throw "GET $Url failed: $($r.Err)"
}

function Invoke-Ext6ArmBody {
    param([string]$Method, [string]$Url, $Body)
    $tmp = [IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllText($tmp, ($Body | ConvertTo-Json -Depth 8 -Compress), [Text.UTF8Encoding]::new($false))
        Invoke-Ext6AzureRaw @('rest', '--method', $Method, '--url', $Url, '--body', "@$tmp", '--headers', 'Content-Type=application/json')
    }
    finally { Remove-Item -LiteralPath $tmp -Force }
}

function Wait-Ext6ArmGone {
    param([string]$Url, [int]$TimeoutMinutes = 20)
    $deadline = [datetime]::UtcNow.AddMinutes($TimeoutMinutes)
    while ($true) {
        $x = Get-Ext6Arm $Url
        if (-not $x) { return }
        if ([datetime]::UtcNow -ge $deadline) { throw "Resource still present after $TimeoutMinutes min ($($x.properties.provisioningState)): $Url" }
        Start-Sleep -Seconds 15
    }
}

function Get-Ext6ArmState {
    param([string]$Name)
    $mUrl = "$rgUrl/providers/Microsoft.HybridCompute/machines/$Name"
    $m = Get-Ext6Arm "${mUrl}?api-version=$api"
    if (-not $m) { throw "Arc machine $Name not found." }
    $ext = @((Get-Ext6Arm "$mUrl/extensions?api-version=$api").value)
    $asg = Get-Ext6Arm "https://management.azure.com$($m.id)/providers/Microsoft.Maintenance/configurationAssignments?api-version=2023-04-01"
    @{ Url = $mUrl; Machine = $m; Extensions = $ext; Assignments = @($asg.value | Where-Object { $_ }) }
}

function Invoke-Ext6Graph {
    param([string]$Query)
    $r = Invoke-Ext6ArmBody 'post' 'https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2021-03-01' @{ subscriptions = @($config.Subscription); query = $Query }
    if ($r.Exit -ne 0) { throw "Resource Graph query failed: $($r.Err)" }
    @(($r.Out | ConvertFrom-Json).data)
}

$account = Invoke-Ext6Azure @('account', 'show')
if ($account.id -ne $config.Subscription -or $account.tenantId -ne $config.TenantId -or $account.state -ne 'Enabled') {
    throw "Sign in to enabled subscription $($config.Subscription) in tenant $($config.TenantId) (Contoso)."
}

if ($Step -in 'AzureHarden', 'Cloud') {
    $outDir = Join-Path $PSScriptRoot 'evidence'
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    $failed = @()
    if ($Step -eq 'AzureHarden') {
        foreach ($t in $config.Targets) {
            try {
                Invoke-Ext6Check $outDir $t.Name 'AzureHarden' {
                    $s = Get-Ext6ArmState $t.Name
                    $agentBlocked = @(ConvertTo-Ext6ExtensionId @($s.Machine.properties.agentConfiguration.extensionsBlockList))
                    $missing = @($config.Blocklist | Where-Object { $agentBlocked -notcontains $_ })
                    if ($missing.Count) { throw "Local azcmagent blocklist not reported to ARM yet (missing $($missing -join ', ')); run -Step Harden first." }
                    $removed = @()
                    foreach ($e in $s.Extensions) {
                        $id = "$($e.properties.publisher)/$($e.properties.type)"
                        if ($config.Blocklist -contains $id) {
                            $r = Invoke-Ext6AzureRaw @('rest', '--method', 'delete', '--url', "https://management.azure.com$($e.id)?api-version=$api")
                            if ($r.Exit -ne 0) { throw "DELETE $($e.name) failed: $($r.Err)" }
                            Wait-Ext6ArmGone "https://management.azure.com$($e.id)?api-version=$api"
                            $removed += "$id ($($e.name), was $($e.properties.provisioningState))"
                        }
                    }
                    $ps = $s.Machine.properties.osProfile.windowsConfiguration.patchSettings
                    $patched = $false
                    if ($ps.assessmentMode -eq 'AutomaticByPlatform' -or $ps.patchMode -eq 'AutomaticByPlatform') {
                        $body = @{ properties = @{ osProfile = @{ windowsConfiguration = @{ patchSettings = @{ assessmentMode = 'ImageDefault'; patchMode = 'Manual' } } } } }
                        $r = Invoke-Ext6ArmBody 'patch' "$($s.Url)?api-version=$api" $body
                        if ($r.Exit -ne 0) { throw "PATCH patchSettings failed: $($r.Err)" }
                        $patched = $true
                    }
                    $unassigned = @()
                    foreach ($a in $s.Assignments) {
                        $r = Invoke-Ext6AzureRaw @('rest', '--method', 'delete', '--url', "https://management.azure.com$($a.id)?api-version=2023-04-01")
                        if ($r.Exit -ne 0) { throw "DELETE maintenance assignment $($a.name) failed: $($r.Err)" }
                        $unassigned += "$($a.properties.maintenanceConfigurationId)"
                    }
                    $after = Get-Ext6ArmState $t.Name
                    $left = @($after.Extensions | Where-Object { $config.Blocklist -contains "$($_.properties.publisher)/$($_.properties.type)" })
                    if ($left.Count) { throw "Update Manager extension still present: $(@($left | ForEach-Object name) -join ', ')" }
                    Write-Host "$($t.Name) AzureHarden: removed=[$($removed -join '; ')] patchSettingsReset=$patched maintenanceAssignmentsRemoved=$($unassigned.Count) remaining extensions=[$(@($after.Extensions | ForEach-Object { "$($_.name):$($_.properties.provisioningState)" }) -join ', ')]"
                    @{ Removed = $removed; PatchSettingsBefore = $ps; PatchSettingsReset = $patched; AssignmentsRemoved = $unassigned; Extensions = @($after.Extensions | ForEach-Object { "$($_.properties.publisher)/$($_.properties.type) $($_.properties.provisioningState)" }) }
                }
            }
            catch { $failed += "$($t.Name): $($_.Exception.Message)" }
        }
        if ($ProveBlocklist -and -not $failed.Count) {
            # Negative test: ask ARM to (re)install the Update Manager extension; the local agent blocklist must refuse it.
            $t = $config.Targets[0]
            try {
                Invoke-Ext6Check $outDir $t.Name 'BlocklistProof' {
                    $url = "$rgUrl/providers/Microsoft.HybridCompute/machines/$($t.Name)/extensions/WindowsPatchExtension?api-version=$api"
                    $body = @{ location = $config.Region; properties = @{ publisher = 'Microsoft.CPlat.Core'; type = 'WindowsPatchExtension'; autoUpgradeMinorVersion = $true } }
                    $outcome = $null
                    $message = $null
                    try {
                        $r = Invoke-Ext6ArmBody 'put' $url $body
                        if ($r.Exit -ne 0) { $outcome = 'RejectedByArm'; $message = $r.Err }
                        else {
                            $deadline = [datetime]::UtcNow.AddMinutes(25)
                            while ($true) {
                                Start-Sleep -Seconds 20
                                $e = Get-Ext6Arm $url
                                $ps = "$($e.properties.provisioningState)"
                                if ($ps -in 'Failed', 'Succeeded') {
                                    $outcome = $ps
                                    $message = "$($e.properties.instanceView.status.message) $($e.properties.instanceView.status.displayStatus)".Trim()
                                    break
                                }
                                if ([datetime]::UtcNow -ge $deadline) { $outcome = "Timeout($ps)"; break }
                            }
                        }
                    }
                    finally {
                        if (Get-Ext6Arm $url) {
                            [void](Invoke-Ext6AzureRaw @('rest', '--method', 'delete', '--url', $url))
                            Wait-Ext6ArmGone $url
                        }
                    }
                    Write-Host "$($t.Name) BlocklistProof: install attempt outcome=$outcome; message: $message"
                    if ($outcome -eq 'Succeeded') { throw 'WindowsPatchExtension installed despite the local blocklist.' }
                    if ($outcome -notin 'Failed', 'RejectedByArm' -or "$message" -notmatch '(?i)block|allow ?list|not allowed|disallowed') {
                        throw "Install attempt did not fail because of the blocklist (outcome $outcome): $message"
                    }
                    @{ Outcome = $outcome; Message = $message; CleanedUp = $true }
                }
            }
            catch { $failed += "$($t.Name) BlocklistProof: $($_.Exception.Message)" }
        }
    }
    else {
        $pattern = $config.UpdatePolicyPattern
        $policies = @(Invoke-Ext6Azure @('policy', 'assignment', 'list', '--resource-group', $config.ResourceGroup, '--disable-scope-strict-match') |
            Where-Object { "$($_.displayName) $($_.description) $($_.policyDefinitionId)" -match $pattern })
        $installs = Invoke-Ext6Graph ("patchinstallationresources | where type =~ 'microsoft.hybridcompute/machines/patchinstallationresults' and id has '/resourcegroups/$($config.ResourceGroup.ToLowerInvariant())/' " +
            "| project id, machine = tostring(split(id, '/')[8]), properties")
        $assess = Invoke-Ext6Graph ("patchassessmentresources | where type =~ 'microsoft.hybridcompute/machines/patchassessmentresults' and id has '/resourcegroups/$($config.ResourceGroup.ToLowerInvariant())/' " +
            "| project machine = tostring(split(id, '/')[8]), lastModified = tostring(properties.lastModifiedDateTime)")
        foreach ($t in $config.Targets) {
            try {
                Invoke-Ext6Check $outDir $t.Name 'Cloud' {
                    $s = Get-Ext6ArmState $t.Name
                    $p = $s.Machine.properties
                    $mine = @($installs | Where-Object { $_.machine -eq $t.Name })
                    $fail = @(Test-Ext6ArmUpdateState -Machine $s.Machine -Extension $s.Extensions -Assignment $s.Assignments -InstallResult $mine -PolicyAssignment $policies -Blocklist $config.Blocklist)
                    $esu = $p.licenseProfile.esuProfile
                    $lp = Get-Ext6Arm "$($s.Url)/licenseProfiles/default?api-version=$api"
                    $assigned = "$($lp.properties.esuProfile.assignedLicense)"
                    if ([version]$p.agentVersion -lt [version]$config.MinAgentVersion) { $fail += "agent $($p.agentVersion)" }
                    if ($esu.esuEligibility -ne 'Eligible') { $fail += "ESU eligibility '$($esu.esuEligibility)'" }
                    if ($esu.licenseAssignmentState -ne 'Assigned' -or -not $assigned) { $fail += "ESU license assignment '$($esu.licenseAssignmentState)'" }
                    if ($fail.Count) { throw ($fail -join '; ') }
                    $lastAssess = @($assess | Where-Object { $_.machine -eq $t.Name } | ForEach-Object lastModified) -join ','
                    Write-Host "$($t.Name) Cloud PASS: $($p.status), blocklist=[$(@(ConvertTo-Ext6ExtensionId @($p.agentConfiguration.extensionsBlockList)) -join ', ')], update extensions=0, patchSettings=$($p.osProfile.windowsConfiguration.patchSettings | ConvertTo-Json -Compress), maintenance assignments=0, AUM installs=0, update policies=0, ESU $($esu.esuEligibility)/$($esu.licenseAssignmentState), last AUM assessment=$(if ($lastAssess) { $lastAssess } else { 'none' })"
                    @{
                        Status = $p.status; AgentVersion = $p.agentVersion; AgentConfiguration = $p.agentConfiguration; PatchSettings = $p.osProfile.windowsConfiguration.patchSettings
                        Extensions = @($s.Extensions | ForEach-Object { "$($_.properties.publisher)/$($_.properties.type) $($_.properties.provisioningState)" })
                        MaintenanceAssignments = $s.Assignments.Count; InstallResults = $mine.Count; LastAssessment = $lastAssess
                        UpdatePolicies = @($policies | ForEach-Object displayName); Esu = @{ Eligibility = $esu.esuEligibility; Assignment = $esu.licenseAssignmentState; License = $assigned }
                    }
                }
            }
            catch { $failed += "$($t.Name): $($_.Exception.Message)" }
        }
    }
    if ($failed.Count) { throw "$Step failed: $($failed -join ' | ')" }
    return
}

$vm = Invoke-Ext6Azure (@('vm', 'get-instance-view') + $vmTarget)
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
    foreach ($file in 'Ext6Wsus.psd1', 'Ext6Wsus.psm1', 'Invoke-Ext6WsusHost.ps1', 'Ext6Wsus-GuestInstall.ps1') {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$PSScriptRoot\$file", $file)
    }
}
finally { $zip.Dispose() }
$payload = [Convert]::ToBase64String($stream.ToArray())
$stream.Dispose()

$opts = "Step = '$Step'"
if ($PSBoundParameters.ContainsKey('MaxMinutes')) { $opts += "; MaxMinutes = $MaxMinutes" }

$bootstrap = @'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $folder = Join-Path $env:TEMP ('CSC-Ext6Wsus-' + [guid]::NewGuid().ToString('N'))
    $zipFile = "$folder.zip"
    try {
        [IO.File]::WriteAllBytes($zipFile, [Convert]::FromBase64String('__PAYLOAD__'))
        [IO.Compression.ZipFile]::ExtractToDirectory($zipFile, $folder)
        $opts = @{ __OPTS__ }
        & "$folder\Invoke-Ext6WsusHost.ps1" @opts
    }
    finally {
        if (Test-Path -LiteralPath $zipFile) { Remove-Item -LiteralPath $zipFile -Force }
        if (Test-Path -LiteralPath $folder) {
            Get-ChildItem -LiteralPath $folder -File | Remove-Item -Force
            Remove-Item -LiteralPath $folder -Force
        }
    }
    'CSC-EXT6-RESULT OK'
}
catch {
    Write-Output "ERROR: $($_.Exception.Message) $($_.ScriptStackTrace)"
    'CSC-EXT6-RESULT FAILED'
    exit 1
}
'@
$bootstrap = $bootstrap.Replace('__OPTS__', $opts).Replace('__PAYLOAD__', $payload)

$tempScript = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($tempScript, $bootstrap)
    $res = Invoke-Ext6Azure (@('vm', 'run-command', 'invoke') + $vmTarget + @('--command-id', 'RunPowerShellScript', '--scripts', "@$tempScript"))
    $stdout = ($res.value | Where-Object code -like '*StdOut*').message
    $stderr = ($res.value | Where-Object code -like '*StdErr*').message
    Write-Host $stdout
    if ($stderr -or "$stdout" -notmatch 'CSC-EXT6-RESULT OK\s*$') {
        throw "m2 step '$Step' failed or returned incomplete output: $stderr"
    }
}
finally {
    if (Test-Path -LiteralPath $tempScript) { Remove-Item -LiteralPath $tempScript -Force }
}
