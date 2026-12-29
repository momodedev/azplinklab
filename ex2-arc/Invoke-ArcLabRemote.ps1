#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Inventory','Preflight','Media','Guests','Domain','Wsus','Sync','Scan','Baseline','Agent','Verify','Negative','Private','PrivateFailure','Exclude','Wave','DisableGpo','Cloud','Install','Edition','Stage','Report')]
    [string]$Step,
    [ValidateSet('LAB-W16-01','LAB-W16-03')][string]$GuestName,
    [switch]$StartHost,
    [switch]$IncludeWave,
    [switch]$ExcludedOnly,
    [switch]$PilotOnly,
    [ValidatePattern('^KB[0-9]{6,8}$')][string]$ApprovedKB,
    [string]$AzureCli = 'az'
)
$ErrorActionPreference = 'Stop'
if ($ExcludedOnly -and ($IncludeWave -or $Step -notin 'Preflight','Guests','Domain','Baseline','Scan')) {
    throw 'Use -ExcludedOnly without -IncludeWave for Preflight, Guests, Domain, Baseline or Scan only.'
}
if (($Step -eq 'Edition') -ne [bool]$GuestName) { throw 'Use -GuestName with -Step Edition only.' }
Import-Module "$PSScriptRoot\ArcLab.psm1" -Force
$config = Import-PowerShellDataFile "$PSScriptRoot\ArcLab.psd1"
$target = @('--resource-group',$config.ResourceGroup,'--name',$config.HostName)

function Invoke-Azure {
    param([string[]]$Command)
    $lines = & $AzureCli @Command --subscription $config.Subscription --only-show-errors --output json
    if ($LASTEXITCODE -ne 0) { throw "Azure CLI $($Command[0]) $($Command[1]) failed (exit $LASTEXITCODE)." }
    if ($lines) { ($lines -join "`n") | ConvertFrom-Json }
}

$account = Invoke-Azure @('account','show')
if ($account.id -ne $config.Subscription -or $account.tenantId -ne $config.TenantId -or $account.state -ne 'Enabled') {
    throw 'Sign in to the enabled lab subscription in Contoso (MngEnvMCAP400868.onmicrosoft.com).'
}
if ($PilotOnly -and ($IncludeWave -or $Step -notin 'Verify','Cloud')) { throw 'Use -PilotOnly with Verify or Cloud, without -IncludeWave.' }
if ($Step -eq 'Cloud') {
    $out = Join-Path $PSScriptRoot 'evidence'
    New-Item -ItemType Directory -Path $out -Force | Out-Null
    $root = "https://management.azure.com/subscriptions/$($config.Subscription)/resourceGroups/$($config.ResourceGroup)/providers/Microsoft.HybridCompute/machines"
    foreach ($guest in $config.Guests) {
        if ($guest.OS -ne 'WS2016' -or ($guest.Role -eq 'Wave' -and -not $IncludeWave) -or ($PilotOnly -and $guest.Role -ne 'Manual')) { continue }
        $name = $guest.Name
        Invoke-ArcCheck $out $name 'Cloud' {
            $url = "$root/$name"
            $machine = Invoke-Azure @('rest','--method','get','--url',"${url}?api-version=2025-01-13")
            $props = $machine.properties
            Assert-ArcAgent @{ status = $props.status; resourceId = $machine.id; location = $machine.location; version = $props.agentVersion } $config $name
            if ($config.PrivateLinkScope -and $props.privateLinkScopeResourceId -ne $config.PrivateLinkScope) {
                throw "Incorrect private link scope: $($props.privateLinkScopeResourceId)"
            }
            # Unassigned machines can have no licenseProfiles/default child resource (HTTP 404).
            $esu = Get-EsuObservation $props.licenseProfile.esuProfile
            $jobs = Invoke-Azure @('rest','--method','get','--url',"$url/providers/Microsoft.Maintenance/configurationAssignments?api-version=2023-09-01-preview")
            if ($null -eq $jobs.value -or $jobs.nextLink -or @($jobs.value).Count) { throw 'Check maintenance configuration assignments in Azure; expected none.' }
            $patch = $props.osProfile.windowsConfiguration.patchSettings
            if ($patch.patchMode -eq 'AutomaticByPlatform') { throw 'Unexpected Azure-managed automatic patching.' }
            $esu | Format-List | Out-Host
            @{ Id = $machine.id; Status = $props.status; Agent = $props.agentVersion; Edition = $props.osEdition; OS = $props.osSku
                ESU = $esu; Patch = $patch; DirectAssignments = 0; Scope = $props.privateLinkScopeResourceId }
        }
    }
    return
}

if (($Step -eq 'Install') -ne [bool]$ApprovedKB) { throw 'Specify -ApprovedKB KBnnnnnnn only with -Step Install.' }
$vm = Invoke-Azure (@('vm','get-instance-view') + $target)
if ($vm.name -ne $config.HostName -or $vm.location -ne $config.Region -or $vm.storageProfile.osDisk.osType -ne 'Windows') {
    throw 'Unexpected Azure VM name, region or operating system.'
}
$power = ($vm.instanceView.statuses | Where-Object code -like 'PowerState/*').code
if ($StartHost -and $power -in 'PowerState/deallocated','PowerState/stopped') {
    Invoke-Azure (@('vm','start') + $target) | Out-Null
    $vm = Invoke-Azure (@('vm','get-instance-view') + $target)
    $power = ($vm.instanceView.statuses | Where-Object code -like 'PowerState/*').code
}
if ($Step -eq 'Inventory') {
    [pscustomobject]@{ Name = $vm.name; Power = $power; Security = $vm.securityProfile.securityType
        OS = $vm.instanceView.osName; Size = $vm.hardwareProfile.vmSize; Agent = $vm.instanceView.vmAgent.statuses.displayStatus }
    foreach ($rp in 'Microsoft.HybridCompute','Microsoft.GuestConfiguration','Microsoft.HybridConnectivity') {
        $provider = Invoke-Azure @('provider','show','--namespace',$rp)
        "$rp : $($provider.registrationState)"
    }
    return
}
if ($power -ne 'PowerState/running') { throw "m2 is $power. Start only with explicit -StartHost." }
if ($vm.securityProfile.securityType -and $vm.securityProfile.securityType -ne 'Standard') { throw 'Standard security required.' }
if ($vm.instanceView.vmAgent.statuses.code -notcontains 'ProvisioningState/succeeded') { throw 'Azure VM agent not ready; retry later.' }

# Only the named toolkit files travel through Run Command. No guest or Azure credentials.
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
$stream = New-Object IO.MemoryStream
$zip = [IO.Compression.ZipArchive]::new($stream,'Create',$true)
try {
    foreach ($file in 'ArcLab.psd1','ArcLab.psm1','Invoke-ArcLab.ps1','New-ArcGuests.ps1','Set-ArcDomain.ps1','Set-ArcWsus.ps1','Set-ArcEdition.ps1','Connect-ArcPilot.ps1','Test-ArcLab.ps1','unattend.xml') {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,"$PSScriptRoot\$file",$file)
    }
}
finally { $zip.Dispose() }
$payload = [Convert]::ToBase64String($stream.ToArray())
$stream.Dispose()
$bootstrap = @'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $folder = Join-Path $env:TEMP ('CSC-Arc-' + [guid]::NewGuid())
    $zipFile = "$folder.zip"
    try {
        [IO.File]::WriteAllBytes($zipFile,[Convert]::FromBase64String('__PAYLOAD__'))
        [IO.Compression.ZipFile]::ExtractToDirectory($zipFile,$folder)
        $options = @{ Step = '__STEP__'; IncludeWave = $__WAVE__; ExcludedOnly = $__EXCLUDED__; PilotOnly = $__PILOT__ }
        if ('__KB__') { $options.ApprovedKB = '__KB__' }
        if ('__GUEST__') { $options.GuestName = '__GUEST__' }
        & "$folder\Invoke-ArcLab.ps1" @options
    }
    finally {
        if (Test-Path -LiteralPath $zipFile) { Remove-Item -LiteralPath $zipFile }
        if (Test-Path -LiteralPath $folder) {
            Get-ChildItem -LiteralPath $folder -File | Remove-Item -Force
            Remove-Item -LiteralPath $folder
        }
    }
    'CSC-ARC-RESULT OK'
}
catch { Write-Output "$($_.Exception.Message) $($_.ScriptStackTrace)"; 'CSC-ARC-RESULT FAILED'; exit 1 }
'@
$bootstrap = $bootstrap.Replace('__STEP__',$Step).Replace('__WAVE__',$IncludeWave.ToString()).Replace('__EXCLUDED__',$ExcludedOnly.ToString()).Replace('__PILOT__',$PilotOnly.ToString()).Replace('__KB__',$ApprovedKB).Replace('__GUEST__',$GuestName).Replace('__PAYLOAD__',$payload)
$temp = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($temp,$bootstrap)
    $result = Invoke-Azure (@('vm','run-command','invoke') + $target + @('--command-id','RunPowerShellScript','--scripts',"@$temp"))
    $stdout = ($result.value | Where-Object code -like '*StdOut*').message
    $stderr = ($result.value | Where-Object code -like '*StdErr*').message
    $stdout
    if ($stderr -or $stdout -notmatch 'CSC-ARC-RESULT OK\s*$') { throw "m2 step $Step failed or returned incomplete output: $stderr" }
}
finally { Remove-Item -LiteralPath $temp }
