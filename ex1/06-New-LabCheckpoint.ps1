#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Step 06: creates a named Hyper-V checkpoint of the lab VMs (design section 18, "Rollback").
.DESCRIPTION
    The design asks for a clean pre-discovery baseline per test case, so a run can be restored instead of
    reinstalled. Production checkpoints are used (no memory state); Hyper-V falls back to a standard
    checkpoint when the guest cannot quiesce. An existing checkpoint with the same name is left untouched.
    Restore later with: Restore-VMSnapshot -VMName <VM> -Name <CheckpointName> -Confirm:$false
    Do not restore a Linux VM that is registered for replication without cleaning up the replication
    relationship first (design section 15).
.EXAMPLE
    .\06-New-LabCheckpoint.ps1 -CheckpointName baseline-pre-discovery
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'NestedLab.config.psd1'),
    [string[]]$VMName,
    [ValidatePattern('^[\w.-]+$')][string]$CheckpointName = 'baseline-pre-discovery'
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking
$config = Import-LabConfig -Path $ConfigPath
Start-LabLog -StepName '06-checkpoint' -Config $config

$exitCode = 0
try {
    $report = New-Object System.Collections.Generic.List[object]
    foreach ($definition in @(Get-LabVMDefinition -Config $config -Name $VMName)) {
        $name = $definition.Name
        $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
        if (-not $vm) { Write-LabLog "$($name): not deployed, skipped" -Level WARN; continue }
        $existing = Get-VMSnapshot -VMName $name -Name $CheckpointName -ErrorAction SilentlyContinue
        if ($existing) {
            Write-LabLog "$($name): checkpoint '$CheckpointName' already exists ($($existing.CreationTime)), kept"
            $report.Add([pscustomobject]@{ VM = $name; Checkpoint = $CheckpointName; Kind = "existing, VM state $($existing.State)"; Created = $existing.CreationTime; Action = 'kept' })
            continue
        }
        Checkpoint-VM -Name $name -SnapshotName $CheckpointName
        # The new checkpoint can take a moment to become visible to Get-VMSnapshot.
        $created = Wait-LabCondition -Activity "$name checkpoint '$CheckpointName'" -TimeoutSec 180 -IntervalSec 3 -Condition {
            Get-VMSnapshot -VMName $name -Name $CheckpointName -ErrorAction SilentlyContinue
        }
        Set-LabVMState -VMName $name -Values @{ LastCheckpoint = $CheckpointName }
        # Get-VMSnapshot labels production checkpoints "Standard"; a recorded state of Off (no memory) identifies them.
        # Production checkpoints fall back to standard (memory included) when the guest cannot quiesce.
        $kind = if ($created.State -eq 'Off' -and $vm.State -eq 'Running') { 'production, no memory state' } else { "standard, VM state $($created.State)" }
        Write-LabLog "$($name): created checkpoint '$CheckpointName' ($kind)" -Level PASS
        $report.Add([pscustomobject]@{ VM = $name; Checkpoint = $CheckpointName; Kind = $kind; Created = $created.CreationTime; Action = 'created' })
    }
    Write-LabTable -InputObject $report.ToArray()
}
catch {
    Write-LabLog "Checkpoint step failed: $(Format-LabError $_)" -Level ERROR
    $exitCode = 1
}
finally { Stop-LabLog }
exit $exitCode
