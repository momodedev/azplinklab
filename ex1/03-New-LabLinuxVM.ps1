#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Step 03: installs LAB-RHEL7 and LAB-RHEL10 unattended WITHOUT configuring a hostname
    (design phases 2, 3 and 4 / sections 6, 7 and 8.1).
.DESCRIPTION
    The media come from the VM definitions: official RHEL 7.9 / 10.0, or the binary-compatible stand-ins
    CentOS 7.9 / AlmaLinux 10.0 (same Anaconda kickstart and systemd hostname handling).
    For each Linux VM the script:
      1. renders the kickstart template (static IPv4 on InternalNAT, root and labadmin credentials, the host's
         SSH public key, and deliberately no hostname) and packs it into a small ISO labelled OEMDRV, which
         Anaconda loads automatically, so the boot menu never has to be edited;
      2. creates the Gen2 VM as in design 6.2/7.2 (Secure Boot off, static memory, DVD first) and starts it;
      3. waits for the kickstart "poweroff", detaches both ISOs, deletes the rendered kickstart (it holds the
         password) and boots from disk;
      4. waits for SSH, verifies the OS (and the RHEL 10 kernel floor) and captures the initial hostname
         evidence of design 6.4/7.3 without changing any hostname setting.
    Reruns resume from the stage recorded in the VM notes. Use -Rebuild to reinstall from scratch.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'NestedLab.config.psd1'),
    [string[]]$VMName,
    [Security.SecureString]$GuestPassword,
    [switch]$Rebuild
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking
$config = Import-LabConfig -Path $ConfigPath
Start-LabLog -StepName '03-linux-vms' -Config $config
$workRoot = Join-Path $config.LabRoot 'work'
$screenshotRoot = Join-Path $config.LabRoot 'logs\screens'

function Assert-VerifiedMedia {
    param([string]$MediaKey)
    $path = Get-LabMediaPath -Config $config -MediaKey $MediaKey
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing $path. Run 01-Get-LabMedia.ps1 -Media $MediaKey first (RHEL media also needs -RedHatOfflineToken)." }
    $manifestPath = Join-Path $config.IsoRoot 'nestedlab-media.json'
    $entry = $null
    if (Test-Path -LiteralPath $manifestPath) { $entry = (Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json) | Where-Object { $_.Media -eq $MediaKey } | Select-Object -First 1 }
    if (-not $entry -or $entry.Verification -notlike 'matches*' -or $entry.Sha256 -ne (Get-LabFileSha256 -Path $path)) {
        throw "$path has not been verified against the published SHA-256. Run 01-Get-LabMedia.ps1 first."
    }
    $path
}

function Save-Console {
    param([string]$Name, [string]$Reason)
    try {
        $file = Join-Path $screenshotRoot ('{0}-{1}.png' -f $Name, (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))
        $null = Save-LabVMScreenshot -VMName $Name -Path $file
        Write-LabLog "$($Name): console screenshot ($Reason) saved to $file"
    }
    catch { Write-LabLog "$($Name): console screenshot failed: $($_.Exception.Message)" -Level DEBUG }
}

function New-LinuxLabVM {
    param([hashtable]$Definition, [string]$InstallIso, [Security.SecureString]$Password, [string]$PublicKey)

    $name = $Definition.Name
    $plainPassword = ConvertFrom-LabSecureString $Password
    $folder = Join-Path $Definition.StoragePath $name
    if (Test-Path -LiteralPath $folder) {
        Write-LabLog "$($name): removing leftovers of an earlier incomplete build in $folder" -Level WARN
        Remove-LabVirtualMachine -Definition $Definition -Confirm:$false
    }
    New-Item -ItemType Directory -Path $folder -Force | Out-Null

    $work = Join-Path $workRoot $name
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    # The rendered kickstart holds the guest password until first boot deletes it.
    Protect-LabDirectory -Path $workRoot
    $source = Join-Path $work 'oemdrv'
    New-Item -ItemType Directory -Path $source -Force | Out-Null
    $kickstart = Expand-LabTemplate -Path (Get-LabTemplatePath $Definition.Kickstart) -Values @{
        VMNAME    = $name
        IP        = $Definition.IPAddress
        NETMASK   = ConvertTo-LabNetmask -PrefixLength $config.Network.PrefixLength
        GATEWAY   = $config.Network.Gateway
        DNS       = (@($config.Network.DnsServers) -join ',')
        ROOTPW    = ConvertTo-LabKickstartQuoted $plainPassword
        ADMINUSER = $config.Linux.AdminUser
        ADMINPW   = ConvertTo-LabKickstartQuoted $plainPassword
        SSHKEY    = $PublicKey
    }
    [IO.File]::WriteAllText((Join-Path $source 'ks.cfg'), ($kickstart -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
    $oemIso = Join-Path $work 'oemdrv.iso'
    New-LabIsoImage -SourceDirectory $source -IsoPath $oemIso -VolumeName 'OEMDRV'
    Remove-Item -LiteralPath $source -Recurse -Force

    New-VM -Name $name -Generation 2 -MemoryStartupBytes ([int64]$Definition.MemoryGB * 1GB) -NewVHDPath (Join-Path $folder 'os.vhdx') `
        -NewVHDSizeBytes ([int64]$Definition.OsDiskGB * 1GB) -SwitchName $config.Network.SwitchName -Path $Definition.StoragePath | Out-Null
    Set-LabVMState -VMName $name -Values @{ Role = $Definition.Role; Stage = 'Created'; Provisioned = 'false'; IPAddress = $Definition.IPAddress }
    Set-LabVMBaseline -Definition $Definition
    # Design 6.2: the physical-server migration path does not support UEFI Secure Boot-enabled machines.
    Set-VMFirmware -VMName $name -EnableSecureBoot Off
    $installDrive = Add-VMDvdDrive -VMName $name -Path $InstallIso -Passthru
    $null = Add-VMDvdDrive -VMName $name -Path $oemIso -Passthru
    Set-VMFirmware -VMName $name -FirstBootDevice $installDrive
    Start-VM -Name $name
    Set-LabVMState -VMName $name -Values @{ Stage = 'Installing'; InstallStartedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    Write-LabLog ('{0}: VM created (Gen2, Secure Boot off, {1} vCPU, {2} GB static RAM, {3} GB disk) and kickstart installation started' -f $name, $Definition.ProcessorCount, $Definition.MemoryGB, $Definition.OsDiskGB) -Level PASS
}

function Wait-KickstartCompletion {
    param([string[]]$Names)

    $deadline = (Get-Date).AddMinutes([int]$config.Linux.InstallTimeoutMinutes)
    $pending = New-Object System.Collections.Generic.List[string]
    foreach ($name in $Names) { $pending.Add($name) }
    $lastShot = @{}
    $lastUptime = @{}
    while ($pending.Count -gt 0) {
        foreach ($name in $pending.ToArray()) {
            $vm = Get-VM -Name $name
            if ($vm.State -eq 'Off') {
                $started = [datetime]::Parse((Get-LabVMState -VMName $name)['InstallStartedUtc']).ToUniversalTime()
                Write-LabLog ('{0}: kickstart installation finished; VM powered off after {1:N0} min' -f $name, ((Get-Date).ToUniversalTime() - $started).TotalMinutes) -Level PASS
                Set-LabVMState -VMName $name -Values @{ Stage = 'Installed'; InstallFinishedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
                [void]$pending.Remove($name)
                continue
            }
            $uptime = $vm.Uptime.TotalSeconds
            if ($lastUptime.ContainsKey($name) -and ($uptime + 30) -lt $lastUptime[$name]) {
                # A reboot would start the installer again from the DVD; stop and let first-boot verification decide.
                Save-Console -Name $name -Reason 'unexpected restart'
                Write-LabLog "$($name): restarted during installation; turning it off to prevent an install loop" -Level WARN
                Stop-VM -Name $name -TurnOff -Force
                Set-LabVMState -VMName $name -Values @{ Stage = 'Installed' }
                [void]$pending.Remove($name)
                continue
            }
            $lastUptime[$name] = $uptime
            if (-not $lastShot.ContainsKey($name) -or ((Get-Date) - $lastShot[$name]).TotalMinutes -ge 5) {
                Save-Console -Name $name -Reason ('installing, uptime {0:N0} min' -f ($uptime / 60))
                $lastShot[$name] = Get-Date
            }
        }
        if ($pending.Count -eq 0) { break }
        if ((Get-Date) -gt $deadline) {
            foreach ($name in $pending) { Save-Console -Name $name -Reason 'timeout' }
            throw "Kickstart installation did not finish within $($config.Linux.InstallTimeoutMinutes) minutes for $($pending -join ', '). Console screenshots: $screenshotRoot"
        }
        Start-Sleep -Seconds 20
    }
}

function Start-FromDisk {
    param([hashtable]$Definition)

    $name = $Definition.Name
    Get-VMDvdDrive -VMName $name | Remove-VMDvdDrive
    $work = Join-Path $workRoot $name
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    # Anaconda registers its own UEFI entry; otherwise boot the disk (shim fallback recreates the entry).
    $first = @((Get-VMFirmware -VMName $name).BootOrder)[0]
    if (-not $first -or $first.BootType -ne 'File') { Set-VMFirmware -VMName $name -FirstBootDevice (Get-VMHardDiskDrive -VMName $name | Select-Object -First 1) }
    $order = @((Get-VMFirmware -VMName $name).BootOrder | ForEach-Object { '{0}:{1}' -f $_.BootType, $_.Description }) -join ' > '
    Write-LabLog "$($name): installation media detached and kickstart removed; boot order $order"
    Start-VM -Name $name
    Set-LabVMState -VMName $name -Values @{ Stage = 'FirstBoot' }
}

function Compare-KernelVersion {
    # Compares the numeric components of two kernel release strings (6.12.0-55.9.1.el10_0.x86_64 style).
    param([string]$Actual, [string]$Minimum)
    $left = @([regex]::Matches(($Actual -replace '\.el.*$', ''), '\d+') | ForEach-Object { [int]$_.Value })
    $right = @([regex]::Matches($Minimum, '\d+') | ForEach-Object { [int]$_.Value })
    for ($i = 0; $i -lt [math]::Max($left.Count, $right.Count); $i++) {
        $a = if ($i -lt $left.Count) { $left[$i] } else { 0 }
        $b = if ($i -lt $right.Count) { $right[$i] } else { 0 }
        if ($a -ne $b) { return [math]::Sign($a - $b) }
    }
    0
}

function Confirm-LinuxGuest {
    param([hashtable]$Definition)

    $name = $Definition.Name
    $address = $Definition.IPAddress
    if ((Get-VM -Name $name).State -ne 'Running') { Start-VM -Name $name }
    try {
        $null = Wait-LabCondition -Activity "$name SSH on $($address):22" -TimeoutSec 900 -IntervalSec 10 -Condition { Test-LabTcpPort -ComputerName $address -Port 22 }
        $probe = Wait-LabCondition -Activity "$name root SSH login" -TimeoutSec 300 -IntervalSec 10 -Condition {
            $result = Invoke-LabSsh -Config $config -IPAddress $address -IgnoreExitCode -Script @'
. /etc/os-release
echo "OS=$PRETTY_NAME"
echo "KERNEL=$(uname -r)"
echo "SSHD=$(systemctl is-active sshd)"
rm -f /root/original-ks.cfg
'@
            if ($result.ExitCode -eq 0 -and $result.StdOut -match 'KERNEL=') { $result } else { $null }
        }
    }
    catch {
        Save-Console -Name $name -Reason 'first boot failed'
        throw
    }
    $os = ([regex]::Match($probe.StdOut, '(?m)^OS=(.*)$')).Groups[1].Value.Trim()
    $kernel = ([regex]::Match($probe.StdOut, '(?m)^KERNEL=(.*)$')).Groups[1].Value.Trim()
    Write-LabLog "$($name): booted from disk, $os, kernel $kernel, root SSH key login OK" -Level PASS

    $medium = $config.Media[$Definition.Media]
    if ($medium.ContainsKey('SupportedKernelMinimum') -and $medium.SupportedKernelMinimum) {
        if ((Compare-KernelVersion -Actual $kernel -Minimum $medium.SupportedKernelMinimum) -ge 0) {
            Write-LabLog "$($name): kernel $kernel meets the Mobility service minimum $($medium.SupportedKernelMinimum)" -Level PASS
        }
        else { Write-LabLog "$($name): kernel $kernel is below the Mobility service minimum $($medium.SupportedKernelMinimum)" -Level WARN }
    }

    $identity = Get-LabLinuxIdentity -Config $config -Definition $Definition -Label 'post-install'
    Set-LabVMState -VMName $name -Values @{ Stage = 'Ready'; Provisioned = 'true'; Kernel = $kernel }
    $identity
}

$exitCode = 0
try {
    $definitions = @(Get-LabVMDefinition -Config $config -OsFamily Linux -Name $VMName)
    if ($definitions.Count -eq 0) { throw 'No Linux VMs selected.' }
    if (-not (Get-VMSwitch -Name $config.Network.SwitchName -ErrorAction SilentlyContinue)) { throw "Switch $($config.Network.SwitchName) not found." }
    $password = Resolve-LabSecret -Value $GuestPassword -EnvironmentVariable 'NESTEDLAB_GUEST_PASSWORD' -Prompt 'Guest root/labadmin password'
    $sshKey = Initialize-LabSshKey -Config $config

    foreach ($definition in $definitions) {
        $existing = Get-VM -Name $definition.Name -ErrorAction SilentlyContinue
        if ($Rebuild -and $existing) {
            Write-LabLog "$($definition.Name): -Rebuild requested, removing the existing VM" -Level WARN
            Remove-LabVirtualMachine -Definition $definition -Confirm:$false
            $existing = $null
        }
        if (-not $existing) {
            $installIso = Assert-VerifiedMedia -MediaKey $definition.Media
            New-LinuxLabVM -Definition $definition -InstallIso $installIso -Password $password -PublicKey $sshKey.PublicKey
        }
        else {
            $stage = (Get-LabVMState -VMName $definition.Name)['Stage']
            if ($stage -eq 'Created') {
                # Creation stopped before the installer started; booting it now would be unpredictable.
                throw "$($definition.Name) was only partially created (Stage=Created). Inspect it, then recreate it deliberately with -VMName $($definition.Name) -Rebuild."
            }
            Write-LabLog "$($definition.Name): VM exists (Stage=$stage), resuming"
        }
    }

    $installing = @($definitions | Where-Object { (Get-LabVMState -VMName $_.Name)['Stage'] -eq 'Installing' } | ForEach-Object { $_.Name })
    if ($installing.Count -gt 0) {
        Write-LabLog "Waiting for kickstart installations: $($installing -join ', ') (media check + install usually take 10-25 min)"
        Wait-KickstartCompletion -Names $installing
    }

    $identities = New-Object System.Collections.Generic.List[object]
    foreach ($definition in $definitions) {
        $state = Get-LabVMState -VMName $definition.Name
        if ($state['Stage'] -eq 'Installed') { Start-FromDisk -Definition $definition; $state = Get-LabVMState -VMName $definition.Name }
        if ($state['Provisioned'] -eq 'true') {
            if ((Get-VM -Name $definition.Name).State -ne 'Running') { Start-VM -Name $definition.Name }
            Write-LabLog "$($definition.Name): already provisioned (initial evidence was captured at first boot)"
            continue
        }
        $identities.Add((Confirm-LinuxGuest -Definition $definition))
    }
    if ($identities.Count -gt 0) {
        Write-LabTable -InputObject $identities.ToArray() -Property VMName, OsPrettyName, Kernel, StaticHostname, TransientHostname, KernelHostname, HostnameF, EtcHostname
    }
}
catch {
    Write-LabLog "Linux VM step failed: $(Format-LabError $_)" -Level ERROR
    $exitCode = 1
}
finally { Stop-LabLog }
exit $exitCode
