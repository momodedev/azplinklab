#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Deploys the complete nested Hyper-V lab on the host (Azure VM m2): steps 00 to 06 in order.
.DESCRIPTION
    00 prerequisites -> 01 media -> 02 Windows appliances -> 03 RHEL sources -> 04 connectivity
    -> 06 baseline checkpoint "baseline-pre-discovery". Step 03 already captures the first-boot hostname
    evidence (05 can be run again at any later experiment checkpoint). Every step is idempotent, so the
    script can simply be rerun after fixing a failure.
.EXAMPLE
    .\Deploy-NestedLab.ps1 -GuestPassword (Read-Host -AsSecureString 'Guest password') `
                           -RedHatOfflineToken (Read-Host -AsSecureString 'Red Hat offline token')
.EXAMPLE
    .\Deploy-NestedLab.ps1 -SkipLinux     # appliances only (no Red Hat token needed)
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'NestedLab.config.psd1'),
    [Security.SecureString]$GuestPassword,
    [Security.SecureString]$RedHatOfflineToken,
    [switch]$SkipWindows,
    [switch]$SkipLinux,
    [switch]$SkipCheckpoint,
    [switch]$IgnorePrerequisiteFailures
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking
$config = Import-LabConfig -Path $ConfigPath
Start-LabLog -StepName 'deploy' -Config $config
$steps = New-Object System.Collections.Generic.List[object]

function Invoke-LabStep {
    param([string]$Title, [string]$Script, [hashtable]$Arguments = @{}, [switch]$ContinueOnFailure)

    Write-LabLog "---- $Title ($Script)"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    & (Join-Path $PSScriptRoot $Script) -ConfigPath $config.ConfigPath @Arguments | Out-Host
    $code = [int]$LASTEXITCODE
    $steps.Add([pscustomobject]@{ Step = $Title; Result = $(if ($code -eq 0) { 'OK' } else { "FAILED ($code)" }); Minutes = [math]::Round($clock.Elapsed.TotalMinutes, 1) })
    if ($code -ne 0 -and -not $ContinueOnFailure) { throw "$Title failed; see the step log under $(Join-Path $config.LabRoot 'logs')." }
    $code
}

$exitCode = 0
try {
    if ($SkipWindows -and $SkipLinux) { throw 'Nothing to deploy: both -SkipWindows and -SkipLinux were specified.' }
    $families = @()
    if (-not $SkipWindows) { $families += 'Windows' }
    if (-not $SkipLinux) { $families += 'Linux' }
    $selected = @($config.VirtualMachines | Where-Object { $families -contains $_.OsFamily })
    $vmNames = @($selected | ForEach-Object { $_.Name })
    $mediaKeys = @($selected | ForEach-Object { $_.Media } | Select-Object -Unique)

    $password = Resolve-LabSecret -Value $GuestPassword -EnvironmentVariable 'NESTEDLAB_GUEST_PASSWORD' -Prompt 'Guest administrator/root password'
    # A Red Hat token is only needed when official RHEL media is configured and not yet downloaded.
    $missingRedHatMedia = @($mediaKeys | Where-Object { $config.Media[$_].ContainsKey('RedHatVersion') -and -not (Test-Path -LiteralPath (Get-LabMediaPath -Config $config -MediaKey $_)) })
    $token = $null
    if ($missingRedHatMedia.Count -gt 0) { $token = Resolve-LabSecret -Value $RedHatOfflineToken -EnvironmentVariable 'NESTEDLAB_REDHAT_OFFLINE_TOKEN' -Prompt 'Red Hat offline token (Enter to skip if the ISOs are already in place)' -Optional }

    $null = Invoke-LabStep -Title 'Host prerequisites' -Script '00-Test-HostPrerequisites.ps1' -ContinueOnFailure:$IgnorePrerequisiteFailures
    $mediaArguments = @{ Media = $mediaKeys }
    if ($token) { $mediaArguments.RedHatOfflineToken = $token }
    $null = Invoke-LabStep -Title 'Installation media' -Script '01-Get-LabMedia.ps1' -Arguments $mediaArguments
    if (-not $SkipWindows) { $null = Invoke-LabStep -Title 'Windows appliance VMs' -Script '02-New-LabWindowsVM.ps1' -Arguments @{ GuestPassword = $password } }
    if (-not $SkipLinux) { $null = Invoke-LabStep -Title 'RHEL source VMs' -Script '03-New-LabLinuxVM.ps1' -Arguments @{ GuestPassword = $password } }
    $validation = Invoke-LabStep -Title 'Connectivity validation' -Script '04-Test-LabConnectivity.ps1' -Arguments @{ VMName = $vmNames; GuestPassword = $password } -ContinueOnFailure
    if ($validation -ne 0) { throw 'Connectivity validation reported failures; the baseline checkpoint was not taken.' }
    if (-not $SkipCheckpoint) { $null = Invoke-LabStep -Title 'Baseline checkpoint' -Script '06-New-LabCheckpoint.ps1' -Arguments @{ VMName = $vmNames } }
    Write-LabLog 'Nested lab deployment completed.' -Level PASS
}
catch {
    Write-LabLog "Deployment stopped: $(Format-LabError $_)" -Level ERROR
    $exitCode = 1
}
finally {
    if ($steps.Count -gt 0) { Write-LabTable -InputObject $steps.ToArray() }
    Stop-LabLog
}
exit $exitCode
