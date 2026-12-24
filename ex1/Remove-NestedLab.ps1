#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Removes lab VMs (and optionally media and lab data) from the Hyper-V host. Supports -WhatIf.
.DESCRIPTION
    Turns off and deletes the selected lab VMs together with their checkpoints and the VM/data-disk folders
    under the configured storage paths. The InternalNAT switch and WinNAT configuration are never touched.
    VMs not tagged by these scripts are refused unless -Force is used.
.EXAMPLE
    .\Remove-NestedLab.ps1 -VMName LAB-RHEL10 -WhatIf
.EXAMPLE
    .\Remove-NestedLab.ps1 -IncludeMedia -IncludeLabData -Confirm:$false
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'NestedLab.config.psd1'),
    [string[]]$VMName,
    # Also delete the ISO files listed in the configuration and their checksum records.
    [switch]$IncludeMedia,
    # Also delete logs, evidence, the host SSH key pair and work files under LabRoot (the scripts folder is kept).
    [switch]$IncludeLabData,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
# Load Hyper-V outside -WhatIf, otherwise its alias creation is reported as "What if" noise.
$requestedWhatIf = $WhatIfPreference
$WhatIfPreference = $false
Import-Module Hyper-V
$WhatIfPreference = $requestedWhatIf
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking
$config = Import-LabConfig -Path $ConfigPath
$exitCode = 0
try {
    foreach ($definition in @(Get-LabVMDefinition -Config $config -Name $VMName)) {
        $exists = [bool](Get-VM -Name $definition.Name -ErrorAction SilentlyContinue)
        $folders = @(Join-Path $definition.StoragePath $definition.Name) + @($definition.DataDisks | Where-Object { $_ } | ForEach-Object { Join-Path $_.StoragePath $definition.Name })
        $leftovers = @($folders | Where-Object { Test-Path -LiteralPath $_ })
        if (-not $exists -and $leftovers.Count -eq 0) { Write-Host "$($definition.Name): nothing to remove"; continue }
        if ($PSCmdlet.ShouldProcess($definition.Name, 'Delete VM, checkpoints and disks')) {
            Remove-LabVirtualMachine -Definition $definition -Force:$Force -Confirm:$false
            Write-Host "$($definition.Name): removed"
        }
    }

    if ($IncludeMedia) {
        foreach ($key in $config.Media.Keys) {
            $path = Get-LabMediaPath -Config $config -MediaKey $key
            foreach ($file in @($path, "$path.sha256", "$path.partial")) {
                if ((Test-Path -LiteralPath $file) -and $PSCmdlet.ShouldProcess($file, 'Delete media file')) { Remove-Item -LiteralPath $file -Force; Write-Host "Deleted $file" }
            }
        }
        $manifest = Join-Path $config.IsoRoot 'nestedlab-media.json'
        if ((Test-Path -LiteralPath $manifest) -and $PSCmdlet.ShouldProcess($manifest, 'Delete media manifest')) { Remove-Item -LiteralPath $manifest -Force }
    }

    if ($IncludeLabData) {
        foreach ($folder in 'logs', 'evidence', 'ssh', 'work') {
            $path = Join-Path $config.LabRoot $folder
            if ((Test-Path -LiteralPath $path) -and $PSCmdlet.ShouldProcess($path, 'Delete lab data folder')) { Remove-Item -LiteralPath $path -Recurse -Force; Write-Host "Deleted $path" }
        }
    }
}
catch {
    Write-Host "Removal failed: $($_.Exception.Message)" -ForegroundColor Red
    $exitCode = 1
}
exit $exitCode
