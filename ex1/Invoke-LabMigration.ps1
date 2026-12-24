#Requires -Version 5.1
<#
.SYNOPSIS
    Check or advance the two ex1 physical-server migrations. Status is read-only.
.DESCRIPTION
    Requires Azure CLI sign-in and the existing Catalyst vault, appliance and cache.
    Replicate only creates missing items. Retry restarts a failed enablement job.
    Test and Cutover are separate, confirmed actions for one source at a time.
    No action deletes or resets a machine.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [ValidateSet('Status','Replicate','Retry','Test','Cutover')]
    [string]$Action = 'Status',
    [ValidateSet('LAB-RHEL7','LAB-RHEL10')]
    [string]$VMName
)

$ErrorActionPreference = 'Stop'
if ($Action -ne 'Status' -and !$VMName) { throw 'Select one source with -VMName.' }

$subscription = '95642268-5116-484d-9b88-7dfce8c20ce4'
$group = "/subscriptions/$subscription/resourceGroups/rg-infra-winmig-apac-v-chengzhiz-poc"
$targetGroup = "/subscriptions/$subscription/resourceGroups/rg-infra-winmig-apac-v-chengzhiz-ex1"
$network = "$group/providers/Microsoft.Network/virtualNetworks/vnet-southeastasia-2"
$testNetworkId = "$group/providers/Microsoft.Network/virtualNetworks/vnet-ex1-isolated"
$subnet = 'snet-southeastasia-1'
$cache = "$group/providers/Microsoft.Storage/storageAccounts/migrate95642lsa48355"
$vault = "$group/providers/Microsoft.RecoveryServices/vaults/azurecatalystp1-MigrateVault-959450133"
$fabric = "$vault/replicationFabrics/azurecatalystp1-migratevault-959450133-vmwarefabric"
$container = "$fabric/replicationProtectionContainers/azurecatal525creplicationcontainer"
$site = "$group/providers/Microsoft.OffAzure/serverSites/azurecatal525cphysicalsite"
$sources = @(
    @{ Name='LAB-RHEL7'; IP='192.168.0.11'; Target='ex1-centos7'; GB=64; Id='192-168-0-11-85f5e091-daa1-5a9d-a0fa-518375be8f25' }
    @{ Name='LAB-RHEL10'; IP='192.168.0.12'; Target='ex1-alma10'; GB=80; Id='192-168-0-12-5054774e-df0a-5852-862e-5da662195273' }
)
$token = az account get-access-token --subscription $subscription --query accessToken -o tsv
if ($LASTEXITCODE -or !$token) { throw 'Azure CLI sign-in failed.' }
$headers = @{ Authorization = "Bearer $token" }

function Get-ArmResource([string]$Id, [string]$Version = '2025-08-01') {
    Invoke-RestMethod -Headers $headers -Uri "https://management.azure.com${Id}?api-version=$Version"
}

function Get-VaultList([string]$Collection) {
    $page = Get-ArmResource "$vault/$Collection"
    while ($true) {
        $page.value
        if (!$page.nextLink) { break }
        if (!$page.nextLink.StartsWith("https://management.azure.com$vault/", [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Unexpected vault pagination URL.'
        }
        $page = Invoke-RestMethod -Headers $headers -Uri $page.nextLink
    }
}

$items = @(Get-VaultList 'replicationProtectedItems')
$jobs = @(Get-VaultList 'replicationJobs')
foreach ($source in $sources) {
    if ($VMName -and $source.Name -ne $VMName) { continue }
    $machineId = "$site/machines/$($source.Id)"
    $itemId = "$container/replicationProtectedItems/$($source.Id)"
    # Both machines are named localhost.localdomain. Never match jobs by display name.
    $matchesById = @($items | Where-Object {
        $_.id -eq $itemId -or $_.properties.providerSpecificDetails.fabricDiscoveryMachineId -eq $machineId
    })
    if ($matchesById.Count -gt 1) { throw "Ambiguous protection for $machineId." }
    # The list response omits VM NICs, even when target networking is configured.
    $item = if ($matchesById.Count) { Get-ArmResource $itemId }
    $p = $item.properties
    $details = $p.providerSpecificDetails
    if ($item -and ($item.id -ne $itemId -or $details.fabricDiscoveryMachineId -ne $machineId -or
        $details.instanceType -ne 'InMageRcm')) { throw "Unexpected replication mapping for $machineId." }
    $sourceJobs = @($jobs | Where-Object {
        ($details.internalIdentifier -and $_.properties.targetObjectId -eq $details.internalIdentifier) -or
        ($p.currentScenario.jobId -and $_.id -eq $p.currentScenario.jobId)
    } | Sort-Object { $_.properties.startTime } -Descending)
    $job = $sourceJobs[0]

    if ($Action -eq 'Status') {
        $errors = @($p.healthErrors | ForEach-Object { $_.errorMessage })
        if ($job) {
            $job = Get-ArmResource "$vault/replicationJobs/$($job.name)"
            $errors += @(($job.properties.errors + $job.properties.tasks.errors) | ForEach-Object {
                if ($_.serviceErrorDetails.message) { "$($_.serviceErrorDetails.code): $($_.serviceErrorDetails.message)" }
                $_.providerErrorDetails.errorMessage
            })
        }
        $state = if ($item) { $p.protectionStateDescription } else { 'Not protected' }
        [pscustomobject]@{
            Source = $source.Name; IP = $source.IP; PlannedTarget = $source.Target; Target = $details.targetVmName
            State = $state; Health = $p.replicationHealth; Agent = $details.mobilityAgentDetails.version
            InitialPercent = $details.initialReplicationProgressPercentage
            RecoveryPointUtc = $details.lastRecoveryPointReceived; RpoSeconds = $details.lastRpoInSeconds
            TestState = $p.testFailoverStateDescription; LastTest = $p.lastSuccessfulTestFailoverTime
            LastMigration = $p.lastSuccessfulFailoverTime; ActiveLocation = $p.activeLocation
            JobId = $job.name; Job = $job.properties.scenarioName; JobState = $job.properties.state
            Task = ($job.properties.tasks | Where-Object state -in 'InProgress','Failed' | ForEach-Object friendlyName) -join ', '
            Errors = ($errors | Where-Object { $_ } | Select-Object -Unique) -join '; '
        }
        continue
    }

    $method = 'Post'
    if ($Action -eq 'Retry') {
        if (!$item -or !$job -or $job.properties.scenarioName -ne 'EnableDr' -or
            $job.properties.targetObjectId -ne $details.internalIdentifier) { throw 'No matching enablement job.' }
        $job = Get-ArmResource "$vault/replicationJobs/$($job.name)"
        if ($job.properties.state -ne 'Failed' -or $job.properties.allowedActions -notcontains 'Restart' -or
            $p.activeLocation -ne 'Primary' -or $details.lastRecoveryPointId) {
            throw 'Only restartable failed enablement jobs without a recovery point can be retried.'
        }
        $path = "$vault/replicationJobs/$($job.name)/restart"
        $operation = "Retry failed enablement job $($job.name)"
    } elseif ($Action -eq 'Replicate') {
        if ($item) { throw "Protection already exists ($($p.protectionStateDescription)). Check Status; do not resubmit." }
        $machine = Get-ArmResource $machineId '2023-06-06'
        $m = $machine.properties
        $disk = $m.disks[0]
        if ($machine.id -ne $machineId -or ($m.ipAddresses -split ',') -notcontains $source.IP -or
            $m.staticDiscovery.discoveryScopeStatus -ne 'DiscoverySucceeded' -or $m.isDeleted -or
            $m.disks.Count -ne 1 -or $disk.generatedId -ne 'RootDisk' -or $disk.maxSizeInBytes -ne $source.GB * 1GB -or
            $m.runAsAccountId -notlike "$site/runasaccounts/*") { throw 'Source identity, discovery, disk or account changed.' }
        $servers = @((Get-ArmResource $fabric).properties.customDetails.processServers | Where-Object {
            $_.name -eq 'rhllinuxexapl1' -and $_.health -eq 'Normal' -and $_.ipAddresses -contains '192.168.0.30'
        })
        if ($servers.Count -ne 1 -or !$servers[0].id) { throw 'Expected one healthy LAB-REPLICATION process server.' }
        $method = 'Put'
        $path = $itemId
        $properties = @{
            policyId = "$vault/replicationPolicies/24-hour-replication-policy"
            protectableItemId = $machineId
            providerSpecificDetails = @{
                instanceType = 'InMageRcm'; fabricDiscoveryMachineId = $machineId
                processServerId = $servers[0].id; runAsAccountId = $m.runAsAccountId
                targetVmName = $source.Target; targetVmSize = 'Standard_D2s_v5'
                targetResourceGroupId = $targetGroup; targetNetworkId = $network; targetSubnetName = $subnet
                licenseType = 'NoLicenseType'; linuxLicenseType = 'NoLicenseType'
                targetBootDiagnosticsStorageAccountId = $cache
                targetVmSecurityProfile = @{
                    targetVmSecurityType = 'None'; targetVmTpm = 'Disabled'
                    targetVmSecureBoot = 'Disabled'; targetVmConfidentialEncryption = 'Disabled'
                }
                disksToInclude = @(@{
                    diskId = $disk.generatedId; logStorageAccountId = $cache
                    diskType = 'StandardSSD_LRS'; diskSizeInGB = $source.GB; sectorSizeInBytes = 0
                })
            }
        }
        $operation = 'Enable replication and push the Mobility service'
    } else {
        $disk = $details.protectedDisks | Select-Object -First 1
        if (!$item -or $p.protectionState -ne 'Protected' -or $p.replicationHealth -ne 'Normal' -or
            $p.activeLocation -ne 'Primary' -or $details.resyncRequired -ne 'false' -or !$details.lastRecoveryPointId -or
            $details.targetVmName -ne $source.Target -or $details.targetResourceGroupId -ne $targetGroup -or
            $details.targetVmSize -ne 'Standard_D2s_v5' -or $details.primaryNicIpAddress -ne $source.IP -or
            $details.protectedDisks.Count -ne 1 -or $disk.isInitialReplicationComplete -ne 'true' -or
            $disk.diskSizeInGB -ne $source.GB -or $disk.diskType -ne 'StandardSSD_LRS' -or $disk.isOSDisk -ne 'true' -or
            $details.targetNetworkId -ne $network -or $details.vmNics.Count -ne 1 -or $details.vmNics[0].targetSubnetName -ne $subnet) {
            throw 'Not ready: verify protection, health, recovery point and target settings.'
        }
        # ASR starts conversion before it attaches a NIC to the test subnet.
        if ($items | Where-Object { $_.name -in $sources.Id -and $_.properties.testFailoverState -ne 'None' }) {
            throw 'An ex1 test is active or awaiting cleanup. Do not overlap tests or cut over.'
        }
        $provider = @{ instanceType = 'InMageRcm' }
        $properties = @{ failoverDirection = 'PrimaryToRecovery'; providerSpecificDetails = $provider }
        if ($Action -eq 'Test') {
            if ($p.allowedOperations -notcontains 'TestFailover') { throw 'Test migration is not currently allowed.' }
            $vnet = Get-ArmResource $testNetworkId '2024-05-01'
            if ($vnet.location -ne 'southeastasia' -or $vnet.properties.provisioningState -ne 'Succeeded' -or
                $vnet.properties.virtualNetworkPeerings.Count -or $vnet.properties.addressSpace.addressPrefixes.Count -ne 1 -or
                $vnet.properties.addressSpace.addressPrefixes[0] -ne '10.247.41.0/24' -or
                $vnet.properties.subnets.Count -ne 1 -or $vnet.properties.subnets[0].name -ne $subnet -or
                $vnet.properties.subnets[0].properties.provisioningState -ne 'Succeeded' -or
                $vnet.properties.subnets[0].properties.addressPrefix -ne '10.247.41.0/24' -or
                $vnet.properties.subnets[0].properties.defaultOutboundAccess -ne $false -or
                $vnet.properties.subnets[0].properties.routeTable -or $vnet.properties.subnets[0].properties.natGateway -or
                $vnet.properties.subnets[0].properties.ipConfigurations.Count) { throw 'Use an empty, isolated single-subnet test VNet.' }
            $path = "$itemId/testFailover"
            $properties.networkType = 'VmNetworkAsInput'
            $properties.networkId = $testNetworkId
            $provider.networkId = $testNetworkId
            $provider.recoveryPointId = $details.lastRecoveryPointId
            $operation = "Start test migration to $testNetworkId"
        } else {
            $enable = $sourceJobs | Where-Object { $_.properties.scenarioName -eq 'EnableDr' } | Select-Object -First 1
            if ($p.allowedOperations -notcontains 'UnplannedFailover' -or !$p.lastSuccessfulTestFailoverTime -or
                !$enable -or $enable.properties.state -ne 'Succeeded' -or
                [datetimeoffset]$p.lastSuccessfulTestFailoverTime -le [datetimeoffset]$enable.properties.startTime) {
                throw 'Complete and validate a successful test migration and its cleanup before cutover.'
            }
            $path = "$itemId/unplannedFailover"
            $properties.sourceSiteOperations = 'Required'
            $provider.performShutdown = $true
            $operation = 'FINAL CUTOVER: request source shutdown and migrate using latest data'
        }
    }
    if ($PSCmdlet.ShouldProcess("$($source.Name) ($($source.IP)) -> $($source.Target)", $operation)) {
        $request = @{ Method = $method; Headers = $headers; Uri = "https://management.azure.com${path}?api-version=2025-08-01" }
        if ($Action -ne 'Retry') {
            $request.ContentType = 'application/json'
            $request.Body = @{ properties = $properties } | ConvertTo-Json -Depth 8
        }
        $response = Invoke-WebRequest -UseBasicParsing @request
        [pscustomobject]@{ Source = $source.Name; Action = $Action; HttpStatus = $response.StatusCode }
    }
}
