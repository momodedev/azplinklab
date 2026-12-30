#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Inventory','Preflight','Edition','Agent','Connect','Verify','Scan','Cloud','Stage','Report')]
    [string]$Step,
    [switch]$StartHost,
    [switch]$AllowIneligible,
    [string]$AzureCli = 'az'
)
$ErrorActionPreference = 'Stop'
if ($AllowIneligible -and $Step -ne 'Cloud') {
    throw 'Use -AllowIneligible with -Step Cloud only.'
}
if ($StartHost -and $Step -ne 'Inventory') {
    throw 'Use -StartHost with -Step Inventory only.'
}

Import-Module "$PSScriptRoot\Ex3Arc.psm1" -Force
$config = Import-PowerShellDataFile "$PSScriptRoot\Ex3Arc.psd1"
$guestName = $config.Guest.Name
$vmTarget = @('--resource-group', $config.ResourceGroup, '--name', $config.HostName)

function Invoke-Ex3Azure {
    param([string[]]$Command, [switch]$NoJson)
    $argsList = @($Command) + @('--subscription', $config.Subscription, '--only-show-errors')
    if (-not $NoJson) { $argsList += @('--output', 'json') }
    $lines = & $AzureCli @argsList
    if ($LASTEXITCODE -ne 0) {
        throw "Azure CLI '$($Command[0]) $($Command[1])' failed (exit $LASTEXITCODE)."
    }
    if (-not $NoJson -and $lines) { ($lines -join "`n") | ConvertFrom-Json }
}

$account = Invoke-Ex3Azure @('account', 'show')
if ($account.id -ne $config.Subscription -or $account.tenantId -ne $config.TenantId -or $account.state -ne 'Enabled') {
    throw "Sign in to enabled subscription $($config.Subscription) in tenant $($config.TenantId)."
}

if ($Step -eq 'Cloud') {
    $outDir = Join-Path $PSScriptRoot 'evidence'
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    $machineUrl = "https://management.azure.com/subscriptions/$($config.Subscription)/resourceGroups/$($config.ResourceGroup)/providers/Microsoft.HybridCompute/machines/$guestName"
    Invoke-Ex3Check $outDir $guestName 'Cloud' {
        $machine = Invoke-Ex3Azure @('rest', '--method', 'get', '--url', "${machineUrl}?api-version=2025-01-13")
        $p = $machine.properties
        Assert-Ex3ArcAgent @{
            status = $p.status
            resourceId = $machine.id
            location = $machine.location
            tenantId = $config.TenantId
            version = $p.agentVersion
        } $config $guestName
        if ($config.PrivateLinkScope -and $p.privateLinkScopeResourceId -ne $config.PrivateLinkScope) {
            throw "Unexpected Private Link Scope: '$($p.privateLinkScopeResourceId)'"
        }
        $esu = Get-Ex3EsuObservation $p.licenseProfile.esuProfile -RequireEligible:(-not $AllowIneligible)
        if (-not $AllowIneligible -and ("$($p.detectedProperties.productType)" -ne '8' -or $p.osSku -ne 'Windows Server 2016 Datacenter')) {
            throw "Expected OS SKU 'Windows Server 2016 Datacenter' with productType '8'; found osSku='$($p.osSku)', productType='$($p.detectedProperties.productType)'."
        }
        $maint = Invoke-Ex3Azure @('rest', '--method', 'get', '--url', "$machineUrl/providers/Microsoft.Maintenance/configurationAssignments?api-version=2023-09-01-preview")
        if ($null -eq $maint.value -or $maint.nextLink -or @($maint.value).Count -gt 0) {
            throw 'Unexpected Azure Maintenance configuration assignments detected on LAB-W16-02.'
        }
        $patch = $p.osProfile.windowsConfiguration.patchSettings
        if ($patch -and $patch.patchMode -eq 'AutomaticByPlatform') {
            throw 'Unexpected AutomaticByPlatform patching mode on LAB-W16-02.'
        }
        $esu | Format-List | Out-Host
        @{
            Id = $machine.id
            Status = $p.status
            AgentVersion = $p.agentVersion
            OsSku = $p.osSku
            OsEdition = $p.osEdition
            OsVersion = $p.osVersion
            ProductType = $p.detectedProperties.productType
            CloudProvider = $p.detectedProperties.cloudprovider
            LicenseChannel = $p.licenseProfile.licenseChannel
            WindowsLicenseStatus = $p.licenseProfile.licenseStatus
            ESU = $esu
            PrivateLinkScope = $p.privateLinkScopeResourceId
            Tags = $machine.tags
            DirectMaintenanceAssignments = 0
        }
    }
    return
}

$vm = Invoke-Ex3Azure (@('vm', 'get-instance-view') + $vmTarget)
if ($vm.name -ne $config.HostName -or $vm.location -ne $config.Region -or $vm.storageProfile.osDisk.osType -ne 'Windows') {
    throw "Unexpected host VM identity ($($vm.name) / $($vm.location))."
}
$power = ($vm.instanceView.statuses | Where-Object code -like 'PowerState/*').code
if ($StartHost -and $power -in 'PowerState/deallocated','PowerState/stopped') {
    Invoke-Ex3Azure (@('vm', 'start') + $vmTarget) | Out-Null
    $vm = Invoke-Ex3Azure (@('vm', 'get-instance-view') + $vmTarget)
    $power = ($vm.instanceView.statuses | Where-Object code -like 'PowerState/*').code
}
if ($Step -eq 'Inventory') {
    [pscustomobject]@{
        Host = $vm.name
        Power = $power
        OS = $vm.instanceView.osName
        Size = $vm.hardwareProfile.vmSize
        VmAgent = ($vm.instanceView.vmAgent.statuses.displayStatus -join ',')
    }
    foreach ($rp in 'Microsoft.HybridCompute','Microsoft.GuestConfiguration','Microsoft.HybridConnectivity') {
        $prov = Invoke-Ex3Azure @('provider', 'show', '--namespace', $rp)
        "$rp : $($prov.registrationState)"
    }
    return
}
if ($power -ne 'PowerState/running') { throw "$($config.HostName) is $power; start explicitly with -Step Inventory -StartHost." }
if ($vm.instanceView.vmAgent.statuses.code -notcontains 'ProvisioningState/succeeded') {
    throw 'Azure VM agent on m2 is not ready.'
}

Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$stream = New-Object IO.MemoryStream
$zip = [IO.Compression.ZipArchive]::new($stream, 'Create', $true)
try {
    foreach ($file in 'Ex3Arc.psd1','Ex3Arc.psm1','Invoke-Ex3ArcHost.ps1','Set-Ex3Edition.ps1','Connect-Ex3Arc.ps1','Test-Ex3Arc.ps1') {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$PSScriptRoot\$file", $file)
    }
}
finally { $zip.Dispose() }
$payload = [Convert]::ToBase64String($stream.ToArray())
$stream.Dispose()

$bootstrap = @'
param([string]$ProtectedToken = '')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $folder = Join-Path $env:TEMP ('CSC-Ex3Arc-' + [guid]::NewGuid().ToString('N'))
    $zipFile = "$folder.zip"
    try {
        [IO.File]::WriteAllBytes($zipFile, [Convert]::FromBase64String('__PAYLOAD__'))
        [IO.Compression.ZipFile]::ExtractToDirectory($zipFile, $folder)
        $opts = @{ Step = '__STEP__' }
        if ($ProtectedToken) { $opts.AccessToken = $ProtectedToken }
        & "$folder\Invoke-Ex3ArcHost.ps1" @opts
    }
    finally {
        $ProtectedToken = $null
        if (Test-Path -LiteralPath $zipFile) { Remove-Item -LiteralPath $zipFile -Force }
        if (Test-Path -LiteralPath $folder) {
            Get-ChildItem -LiteralPath $folder -File | Remove-Item -Force
            Remove-Item -LiteralPath $folder -Force
        }
    }
    'CSC-EX3-RESULT OK'
}
catch {
    Write-Output "$($_.Exception.Message) $($_.ScriptStackTrace)"
    'CSC-EX3-RESULT FAILED'
    exit 1
}
'@
$bootstrap = $bootstrap.Replace('__STEP__', $Step).Replace('__PAYLOAD__', $payload)

if ($Step -eq 'Connect') {
    # Deliver short-lived ARM access token via encrypted Managed Run Command protectedParameters.
    $rcName = 'ex3-arc-' + ([guid]::NewGuid().ToString('N').Substring(0, 10))
    $rcUrl = "https://management.azure.com/subscriptions/$($config.Subscription)/resourceGroups/$($config.ResourceGroup)/providers/Microsoft.Compute/virtualMachines/$($config.HostName)/runCommands/${rcName}?api-version=2023-03-01"
    $bodyFile = [IO.Path]::GetTempFileName()
    try {
        $tok = Invoke-Ex3Azure @('account', 'get-access-token', '--resource', 'https://management.azure.com/')
        if (-not $tok.accessToken) { throw 'Failed to obtain ARM access token for Azure Arc onboarding.' }
        $bodyObj = @{
            location = $config.Region
            properties = @{
                asyncExecution = $false
                source = @{ script = $bootstrap }
                protectedParameters = @( @{ name = 'ProtectedToken'; value = $tok.accessToken } )
                timeoutInSeconds = 3600
                treatFailureAsDeploymentFailure = $true
            }
        }
        $tok = $null
        [IO.File]::WriteAllText($bodyFile, ($bodyObj | ConvertTo-Json -Depth 8))
        $bodyObj = $null
        Invoke-Ex3Azure @('rest', '--method', 'put', '--url', $rcUrl, '--body', "@$bodyFile", '--output', 'none') -NoJson | Out-Null
        [IO.File]::WriteAllBytes($bodyFile, [byte[]]@())
        Remove-Item -LiteralPath $bodyFile -Force

        $deadline = [datetime]::UtcNow.AddMinutes(45)
        do {
            Start-Sleep -Seconds 6
            $show = Invoke-Ex3Azure @('vm', 'run-command', 'show', '--resource-group', $config.ResourceGroup, '--vm-name', $config.HostName, '--name', $rcName, '--expand', 'instanceView')
            $execState = $show.instanceView.executionState
        } while ($execState -in $null, 'Pending', 'Running' -and [datetime]::UtcNow -lt $deadline)

        $stdout = $show.instanceView.output
        $stderr = $show.instanceView.error
        if ($stdout) { $stdout }
        if ($execState -ne 'Succeeded' -or $show.instanceView.exitCode -ne 0 -or $stderr -or "$stdout" -notmatch 'CSC-EX3-RESULT OK\s*$') {
            throw "m2 Managed Run Command '$Step' failed (state=$execState, exit=$($show.instanceView.exitCode)): $stderr"
        }
    }
    finally {
        if (Test-Path -LiteralPath $bodyFile) {
            [IO.File]::WriteAllBytes($bodyFile, [byte[]]@())
            Remove-Item -LiteralPath $bodyFile -Force
        }
        try {
            Invoke-Ex3Azure @('vm', 'run-command', 'delete', '--resource-group', $config.ResourceGroup, '--vm-name', $config.HostName, '--name', $rcName, '--yes', '--output', 'none') -NoJson | Out-Null
        }
        catch { Write-Warning "Cleanup of Managed Run Command $rcName reported: $($_.Exception.Message)" }
    }
    return
}

$tempScript = [IO.Path]::GetTempFileName()
try {
    [IO.File]::WriteAllText($tempScript, $bootstrap)
    $res = Invoke-Ex3Azure (@('vm', 'run-command', 'invoke') + $vmTarget + @('--command-id', 'RunPowerShellScript', '--scripts', "@$tempScript"))
    $stdout = ($res.value | Where-Object code -like '*StdOut*').message
    $stderr = ($res.value | Where-Object code -like '*StdErr*').message
    $stdout
    if ($stderr -or "$stdout" -notmatch 'CSC-EX3-RESULT OK\s*$') {
        throw "m2 step '$Step' failed or returned incomplete output: $stderr"
    }
}
finally {
    if (Test-Path -LiteralPath $tempScript) { Remove-Item -LiteralPath $tempScript -Force }
}
