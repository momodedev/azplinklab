#Requires -Version 5.1
<#
.SYNOPSIS
    Repair the specific prerequisites reported by ex1 ASR jobs 28176, 661 and EP0924.
    Does not restart replication or change the source kernel or hostname.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidateSet('CacheIdentity','AlmaOpenSSL','AlmaWhich')]
    [string]$Repair
)

$ErrorActionPreference = 'Stop'
$subscription = '95642268-5116-484d-9b88-7dfce8c20ce4'
$group = 'rg-infra-winmig-apac-v-chengzhiz-poc'
$base = "/subscriptions/$subscription/resourceGroups/$group/providers"
if ($Repair -eq 'CacheIdentity') {
    $vault = "$base/Microsoft.RecoveryServices/vaults/azurecatalystp1-MigrateVault-959450133"
    $cache = "$base/Microsoft.Storage/storageAccounts/migrate95642lsa48355"
    $roles = 'Contributor','Storage Blob Data Contributor'
    $uri = "https://management.azure.com${vault}?api-version=2024-04-01"
    $token = az account get-access-token --subscription $subscription --query accessToken -o tsv
    if ($LASTEXITCODE -or !$token) { throw 'Azure CLI sign-in failed.' }
    $headers = @{ Authorization = "Bearer $token" }
    $current = Invoke-RestMethod -Uri $uri -Headers $headers
    $storage = az storage account show --ids $cache -o json | ConvertFrom-Json
    if ($LASTEXITCODE -or $storage.sku.name -ne 'Standard_LRS' -or $storage.location -ne 'southeastasia' -or
        $current.location -ne 'southeastasia' -or $current.identity.type -like '*UserAssigned*') {
        throw 'Unexpected vault identity, cache SKU or location. Review manually.'
    }
    if (!$PSCmdlet.ShouldProcess($cache, "Enable vault identity and grant $($roles -join ' and ')")) { return }
    if (!$current.identity.principalId) {
        $null = Invoke-RestMethod -Uri $uri -Method Patch -Headers $headers -ContentType 'application/json' `
            -Body '{"identity":{"type":"SystemAssigned"}}'
        $deadline = (Get-Date).AddMinutes(3)
        do {
            Start-Sleep 5
            $current = Invoke-RestMethod -Uri $uri -Headers $headers
        } until ($current.identity.principalId -or (Get-Date) -ge $deadline)
    }
    $principal = $current.identity.principalId
    if (!$principal -or $current.identity.type -ne 'SystemAssigned') { throw 'Vault identity not provisioned.' }
    $existing = az role assignment list --subscription $subscription --scope $cache -o json | ConvertFrom-Json
    if ($LASTEXITCODE) { throw 'Cannot read cache role assignments.' }
    foreach ($role in $roles) {
        if ($existing | Where-Object { $_.principalId -eq $principal -and $_.roleDefinitionName -eq $role -and $_.scope -eq $cache }) {
            Write-Output "Already assigned on cache: $role"
            continue
        }
        $assignment = az role assignment create --subscription $subscription --assignee-object-id $principal `
            --assignee-principal-type ServicePrincipal --role $role --scope $cache -o json | ConvertFrom-Json
        if ($LASTEXITCODE -or $assignment.scope -ne $cache -or $assignment.principalId -ne $principal) {
            throw "Could not confirm $role on cache."
        }
        Write-Output "Assigned on cache: $role"
    }
    return
}

if ($Repair -eq 'AlmaWhich') {
    $package = 'which'
    $marker = 'EX1_WHICH_RPM_OK'
} else {
    $package = 'openssl'
    $marker = 'EX1_OPENSSL_TLS12_OK'
}
if (!$PSCmdlet.ShouldProcess('LAB-RHEL10 (192.168.0.12)', "Install signed AlmaLinux 10.0 $package RPM")) { return }
$probe = @'
set -eu
export LC_ALL=C
. /etc/os-release
test "$ID:$VERSION_ID" = almalinux:10.0
test "$(findmnt -n -o UUID /)" = 75bef18f-93b3-41ff-80d6-4252072965ed
package=__PACKAGE__
if [ "$package" = which ]; then
    rpmdb --verifydb
    version=2.21-44.el10_0.x86_64
else
    version=3.2.2-16.el10.alma.1.x86_64
fi
if ! command -v "$package" >/dev/null; then
    if [ "$package" = openssl ]; then rpm -q "openssl-libs-$version"; fi
    pkg=$(mktemp --suffix=.rpm)
    trap 'rm -f "$pkg"' EXIT
    curl -fsSL --proto '=https' --proto-redir '=https' --max-time 90 "https://repo.almalinux.org/vault/10.0/BaseOS/x86_64/os/Packages/$package-$version.rpm" -o "$pkg"
    rpmkeys --import /etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10
    signature=$(rpmkeys --checksig "$pkg")
    printf '%s\n' "$signature" | grep 'signatures OK$'
    test "$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$pkg")" = "$package-$version"
    rpm -i "$pkg"
fi
if [ "$package" = which ]; then
    rpm -q which
    test "$(which rpm)" = /usr/bin/rpm
    "$(which rpm)" -q rpm
    echo EX1_WHICH_RPM_OK
else
    openssl version
    openssl ciphers -v | grep -q 'TLSv1.2'
    echo EX1_OPENSSL_TLS12_OK
fi
'@
$probe = $probe.Replace('__PACKAGE__', $package)
$hostScript = @'
$ErrorActionPreference = 'Stop'
Set-Location D:\NestedLab\scripts
Import-Module .\NestedLab.psm1 -DisableNameChecking
$config = Import-LabConfig -Path .\NestedLab.config.psd1
$probe = 'echo __PROBE__ | base64 -d | bash'
(Invoke-LabSsh -Config $config -IPAddress 192.168.0.12 -Script $probe -TimeoutSec 150).StdOut
'@
$encodedProbe = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($probe -replace "`r", '')))
$hostScript = $hostScript.Replace('__PROBE__', $encodedProbe)
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($hostScript))
$result = az vm run-command invoke --subscription $subscription -g $group -n m2 --command-id RunPowerShellScript `
    --scripts "powershell.exe -NoProfile -EncodedCommand $encoded" -o json | ConvertFrom-Json
$stdout = ($result.value | Where-Object code -like '*/StdOut/*').message
if ($LASTEXITCODE -or ($stdout -split '\r?\n') -notcontains $marker) {
    throw "AlmaLinux $package validation failed: $($result.value.message -join ' ')"
}
$stdout
