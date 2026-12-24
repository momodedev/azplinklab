#Requires -Version 5.1
<#
.SYNOPSIS
    Verify a test or final Azure VM, including its source filesystem identity and SSH service.
.DESCRIPTION
    Runs read-only guest checks through Azure VM Run Command. Requires a working Azure Linux Agent.
    A VM power state alone is not proof that a migrated guest booted correctly.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('LAB-RHEL7','LAB-RHEL10')]
    [string]$VMName,
    [switch]$TestMigration
)

$ErrorActionPreference = 'Stop'
$subscription = '95642268-5116-484d-9b88-7dfce8c20ce4'
$group = 'rg-infra-winmig-apac-v-chengzhiz-ex1'
$source = & "$PSScriptRoot\Invoke-LabMigration.ps1" -VMName $VMName
$expected = if ($VMName -eq 'LAB-RHEL7') {
    @{ Name='ex1-centos7'; Root='35c8a8d7-1e89-4aa5-bfcc-41a43d6a130c'; OS='centos:7'; GB=64 }
} else {
    @{ Name='ex1-alma10'; Root='75bef18f-93b3-41ff-80d6-4252072965ed'; OS='almalinux:10.0'; GB=80 }
}
if ($source.Target -ne $expected.Name) { throw "No matching replication target for $VMName." }
$name = $source.Target
if ($TestMigration) {
    $name += '-test'
} elseif (!$source.LastMigration -or $source.ActiveLocation -ne 'Recovery') {
    throw 'ASR has not confirmed final failover to Azure.'
}

$vm = az vm show --subscription $subscription -g $group -n $name -d -o json | ConvertFrom-Json
if ($LASTEXITCODE -or !$vm) { throw "Cannot read Azure VM $name." }
if ($vm.location -ne 'southeastasia' -or $vm.provisioningState -ne 'Succeeded' -or
    $vm.powerState -ne 'VM running' -or $vm.storageProfile.osDisk.osType -ne 'Linux' -or
    $vm.hardwareProfile.vmSize -ne 'Standard_D2s_v5' -or $vm.publicIps -or !$vm.privateIps -or
    $vm.networkProfile.networkInterfaces.Count -ne 1) {
    throw "Unexpected VM state, sizing or network configuration on $name."
}
$nicId = $vm.networkProfile.networkInterfaces[0].id
$nic = az network nic show --ids $nicId -o json | ConvertFrom-Json
if ($LASTEXITCODE -or $nic.ipConfigurations.Count -ne 1 -or $nic.ipConfigurations[0].publicIpAddress -or
    $nic.ipConfigurations[0].privateIpAddress -ne $vm.privateIps) {
    throw "Cannot verify a private-only NIC for $name."
}
$network = if ($TestMigration) { 'vnet-ex1-isolated' } else { 'vnet-southeastasia-2' }
$subnetId = "/subscriptions/$subscription/resourceGroups/rg-infra-winmig-apac-v-chengzhiz-poc/providers/Microsoft.Network/virtualNetworks/$network/subnets/snet-southeastasia-1"
if ($nic.ipConfigurations[0].subnet.id -ne $subnetId) {
    throw "Unexpected subnet for $name."
}
$disk = az disk show --ids $vm.storageProfile.osDisk.managedDisk.id -o json | ConvertFrom-Json
if ($LASTEXITCODE -or $disk.sku.name -ne 'StandardSSD_LRS' -or $disk.diskSizeGB -ne $expected.GB -or
    $disk.hyperVGeneration -ne 'V2' -or $disk.managedBy -ne $vm.id) {
    throw "Unexpected OS disk for $name."
}

$probe = @'
set -eu
. /etc/os-release
printf 'OS=%s:%s\n' "$ID" "$VERSION_ID"
printf 'ROOT=%s\n' "$(findmnt -n -o UUID /)"
printf 'KERNEL=%s\n' "$(uname -r)"
printf 'HOSTNAME=%s\n' "$(hostname)"
systemctl is-active --quiet sshd
ss -lnt | grep -q ':22 '
ip -4 route show default | grep -q '^default '
ip -o -4 addr show scope global | awk '{split($4, ip, "/"); print "IP=" ip[1]}'
echo GUEST_CHECKS_PASSED
'@
# Keep quotes and newlines intact through Windows az.cmd.
$encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($probe -replace "`r", '')))
$result = az vm run-command invoke --subscription $subscription -g $group -n $name `
    --command-id RunShellScript --scripts "echo $encoded | base64 -d | bash" -o json | ConvertFrom-Json
if ($LASTEXITCODE -or !$result) { throw "Guest checks unavailable for $name. Check the Azure Linux Agent and boot diagnostics." }
$lines = ($result.value | Where-Object code -like '*/StdOut/*').message -split '\r?\n'
if ($lines -notcontains "ROOT=$($expected.Root)" -or $lines -notcontains "OS=$($expected.OS)" -or
    $lines -notcontains "IP=$($vm.privateIps)" -or $lines -notcontains 'GUEST_CHECKS_PASSED') {
    throw "Guest identity, sshd, private IP or default route check failed for $name. Inspect Run Command and boot diagnostics."
}
[pscustomobject]@{
    Source = $VMName; AzureVM = $name; PrivateIP = $vm.privateIps; OS = $expected.OS
    RootUUID = $expected.Root; Guest = ($lines -match '^(HOSTNAME|KERNEL)=') -join '; '
    SshListener = 'Active'; DefaultRoute = 'Present'
}
