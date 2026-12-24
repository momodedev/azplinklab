#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Step 05: captures Linux identity evidence at an experiment checkpoint (design sections 6.4, 7.3, 11.2,
    12.1, 14 and 16).
.DESCRIPTION
    Records, per Linux VM, the raw output of hostname, hostnamectl (status/static/transient/pretty),
    hostname -f, /etc/hostname, /etc/hosts, /proc/sys/kernel/hostname, nmcli, os-release, uname -r, the
    DMI product UUID, addressing and time state, plus the FQDN the guest reports to Hyper-V through KVP.
    Nothing on the guests is changed. Output: <LabRoot>\evidence\<VM>\<timestamp>-<Label>.txt and .json.
    Run it before discovery, after discovery, before/after a hostname change and after migration so the
    six-case matrix in design section 15 can be filled in from evidence instead of memory.
.EXAMPLE
    .\05-Get-LinuxIdentityEvidence.ps1 -Label pre-discovery
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'NestedLab.config.psd1'),
    [string[]]$VMName,
    [ValidatePattern('^[\w.-]+$')][string]$Label = 'manual'
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking
$config = Import-LabConfig -Path $ConfigPath
Start-LabLog -StepName '05-linux-evidence' -Config $config

$exitCode = 0
try {
    $definitions = @(Get-LabVMDefinition -Config $config -OsFamily Linux -Name $VMName)
    $summaries = New-Object System.Collections.Generic.List[object]
    foreach ($definition in $definitions) {
        $vm = Get-VM -Name $definition.Name -ErrorAction SilentlyContinue
        if (-not $vm -or $vm.State -ne 'Running') {
            Write-LabLog "$($definition.Name): not running, skipped" -Level WARN
            $exitCode = 1
            continue
        }
        try { $summaries.Add((Get-LabLinuxIdentity -Config $config -Definition $definition -Label $Label)) }
        catch {
            Write-LabLog "$($definition.Name): evidence capture failed: $(Format-LabError $_)" -Level ERROR
            $exitCode = 1
        }
    }
    if ($summaries.Count -gt 0) {
        Write-LabTable -InputObject $summaries.ToArray() -Property VMName, Label, StaticHostname, TransientHostname, KernelHostname, HostnameF, EtcHostname, KvpFqdn
        Write-LabTable -InputObject $summaries.ToArray() -Property VMName, OsPrettyName, Kernel, ProductUuid
    }
}
catch {
    Write-LabLog "Evidence step failed: $(Format-LabError $_)" -Level ERROR
    $exitCode = 1
}
finally { Stop-LabLog }
exit $exitCode
