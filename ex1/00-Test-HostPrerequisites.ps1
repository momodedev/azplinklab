#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Step 00: read-only checks of the Hyper-V host (Azure VM m2) before the nested lab is deployed.
.DESCRIPTION
    Covers design section 2 (security type Standard, persistent data disk for D:), section 5 (the existing
    InternalNAT switch and WinNAT instance, address overlap) and section 4 (memory and disk capacity),
    plus the tools and outbound endpoints the later steps need. Exit code 1 means at least one FAIL.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'NestedLab.config.psd1')
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking
$config = Import-LabConfig -Path $ConfigPath
Start-LabLog -StepName '00-prerequisites' -Config $config
$checks = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param([string]$Area, [string]$Check, [ValidateSet('PASS', 'WARN', 'FAIL', 'INFO')][string]$Status, [string]$Detail)
    $checks.Add([pscustomobject]@{ Status = $Status; Area = $Area; Check = $Check; Detail = $Detail })
    $level = if ($Status -eq 'INFO') { 'DEBUG' } else { $Status }
    Write-LabLog ('{0} {1} / {2}: {3}' -f $Status, $Area, $Check, $Detail) -Level $level
}

function Test-InPrefix {
    param([string]$Address, [string]$Prefix)
    $prefixAddress, $length = $Prefix.Split('/')
    $mask = [uint32]0
    if ([int]$length -gt 0) { $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - [int]$length)) }
    $toInt = { param($ip) $bytes = ([Net.IPAddress]$ip).GetAddressBytes(); [Array]::Reverse($bytes); [BitConverter]::ToUInt32($bytes, 0) }
    ((& $toInt $Address) -band $mask) -eq ((& $toInt $prefixAddress) -band $mask)
}

$exitCode = 0
try {
    $network = $config.Network
    $definitions = @($config.VirtualMachines)

    # Host platform -----------------------------------------------------------------------------------
    $os = Get-CimInstance Win32_OperatingSystem
    $computer = Get-CimInstance Win32_ComputerSystem
    Add-Check 'Host' 'Operating system' 'INFO' ('{0} build {1}, {2} logical processors' -f $os.Caption, $os.BuildNumber, $computer.NumberOfLogicalProcessors)
    $feature = Get-WindowsFeature -Name Hyper-V -ErrorAction SilentlyContinue
    if ($feature -and $feature.InstallState -eq 'Installed') { Add-Check 'Host' 'Hyper-V role' 'PASS' 'Installed (not reinstalled, per design 5.2)' }
    else { Add-Check 'Host' 'Hyper-V role' 'FAIL' 'Hyper-V role is not installed' }
    $vmms = Get-Service -Name vmms -ErrorAction SilentlyContinue
    if ($vmms -and $vmms.Status -eq 'Running') { Add-Check 'Host' 'Hyper-V management service' 'PASS' 'vmms is running' }
    else { Add-Check 'Host' 'Hyper-V management service' 'FAIL' 'vmms is not running' }
    if ($computer.HypervisorPresent) { Add-Check 'Host' 'Hypervisor running' 'PASS' 'Hypervisor is present (nested virtualization available)' }
    else { Add-Check 'Host' 'Hypervisor running' 'FAIL' 'No hypervisor detected' }

    # Azure instance metadata (design section 2 "Important prerequisite") ------------------------------
    $imds = $null
    foreach ($apiVersion in '2023-07-01', '2021-12-13') {
        try {
            $imds = Invoke-RestMethod -Headers @{ Metadata = 'true' } -UseBasicParsing -TimeoutSec 10 -Uri "http://169.254.169.254/metadata/instance?api-version=$apiVersion"
            break
        }
        catch { $imds = $null }
    }
    if ($imds) {
        $compute = $imds.compute
        Add-Check 'Azure host' 'VM size and region' 'INFO' ('{0} {1} in {2}' -f $compute.name, $compute.vmSize, $compute.location)
        $security = $compute.securityProfile
        $securityType = $null
        if ($security -and $security.PSObject.Properties['securityType']) { $securityType = [string]$security.securityType }
        $secureBoot = if ($security) { [string]$security.secureBootEnabled } else { '' }
        $vtpm = if ($security) { [string]$security.virtualTpmEnabled } else { '' }
        if ($securityType) {
            $status = if ($securityType -match '^(Standard)?$') { 'PASS' } else { 'FAIL' }
            Add-Check 'Azure host' 'Security type' $status "securityType='$securityType' (Standard is required for nested virtualization)"
        }
        elseif ($secureBoot -eq 'false' -and $vtpm -eq 'false') {
            Add-Check 'Azure host' 'Security type' 'PASS' 'Secure Boot and vTPM disabled, which means security type Standard'
        }
        else { Add-Check 'Azure host' 'Security type' 'WARN' "Could not confirm Standard (secureBoot=$secureBoot vTPM=$vtpm); check the portal" }

        $dataDisks = @($compute.storageProfile.dataDisks)
        $dataVolume = Get-Volume -DriveLetter D -ErrorAction SilentlyContinue
        if ($dataVolume) {
            $dataDisk = Get-Partition -DriveLetter D | Get-Disk
            $sizeGB = [math]::Round($dataDisk.Size / 1GB)
            $matching = @($dataDisks | Where-Object { $_.diskSizeGB -and [math]::Abs([double]$_.diskSizeGB - $sizeGB) -le [math]::Max(2, $sizeGB * 0.01) })
            if ($matching.Count -gt 0) {
                $disk = $matching[0]
                $sku = if ($disk.managedDisk) { $disk.managedDisk.storageAccountType } else { 'unknown' }
                Add-Check 'Azure host' 'D: is a persistent managed data disk' 'PASS' ('D: ({0} GB) = data disk {1} at LUN {2}, {3}' -f $sizeGB, $disk.name, $disk.lun, $sku)
            }
            else {
                Add-Check 'Azure host' 'D: is a persistent managed data disk' 'FAIL' ("D: ({0} GB, {1}) matches no Azure data disk; it may be a temporary disk. Data disks: {2}" -f $sizeGB, $dataDisk.FriendlyName, (($dataDisks | ForEach-Object { "$($_.name)=$($_.diskSizeGB)GB" }) -join ', '))
            }
        }
        else { Add-Check 'Azure host' 'D: volume' 'FAIL' 'Volume D: was not found' }
    }
    else { Add-Check 'Azure host' 'Instance metadata' 'WARN' 'Azure IMDS is unreachable; security type and data disk not verified' }

    # Existing InternalNAT network (design section 5) -------------------------------------------------
    $switch = Get-VMSwitch -Name $network.SwitchName -ErrorAction SilentlyContinue
    if ($switch -and $switch.SwitchType -eq 'Internal') { Add-Check 'Network' "Switch $($network.SwitchName)" 'PASS' 'Exists, type Internal' }
    elseif ($switch) { Add-Check 'Network' "Switch $($network.SwitchName)" 'FAIL' "Exists but type is $($switch.SwitchType)" }
    else { Add-Check 'Network' "Switch $($network.SwitchName)" 'FAIL' 'Not found' }

    $hostAddress = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceAlias -eq "vEthernet ($($network.SwitchName))" }
    if ($hostAddress -and @($hostAddress | Where-Object { $_.IPAddress -eq $network.Gateway -and $_.PrefixLength -eq $network.PrefixLength }).Count -gt 0) {
        Add-Check 'Network' 'Gateway address on host vNIC' 'PASS' ('{0}/{1} on vEthernet ({2})' -f $network.Gateway, $network.PrefixLength, $network.SwitchName)
    }
    else {
        Add-Check 'Network' 'Gateway address on host vNIC' 'FAIL' ("Expected {0}/{1}; found {2}" -f $network.Gateway, $network.PrefixLength, (($hostAddress | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', '))
    }

    $nats = @(Get-NetNat -ErrorAction SilentlyContinue)
    $nat = $nats | Where-Object { $_.InternalIPInterfaceAddressPrefix -eq $network.AddressPrefix } | Select-Object -First 1
    if ($nat -and $nat.Active) { Add-Check 'Network' 'WinNAT instance' 'PASS' ("{0} covers {1} and is active" -f $nat.Name, $network.AddressPrefix) }
    else { Add-Check 'Network' 'WinNAT instance' 'FAIL' "No active NetNat for $($network.AddressPrefix)" }
    if ($nats.Count -gt 1) { Add-Check 'Network' 'WinNAT instance count' 'WARN' "$($nats.Count) NetNat objects exist; WinNAT supports one internal prefix reliably" }

    $foreign = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
            $_.InterfaceAlias -ne "vEthernet ($($network.SwitchName))" -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and
            (Test-InPrefix -Address $_.IPAddress -Prefix $network.AddressPrefix) })
    if ($foreign.Count -eq 0) { Add-Check 'Network' 'Address overlap' 'PASS' "$($network.AddressPrefix) does not overlap other host interfaces" }
    else { Add-Check 'Network' 'Address overlap' 'FAIL' ('Overlaps {0}' -f (($foreign | ForEach-Object { "$($_.InterfaceAlias)=$($_.IPAddress)" }) -join ', ')) }

    foreach ($definition in $definitions) {
        if (-not (Test-InPrefix -Address $definition.IPAddress -Prefix $network.AddressPrefix)) {
            Add-Check 'Network' "$($definition.Name) address" 'FAIL' "$($definition.IPAddress) is outside $($network.AddressPrefix)"
            continue
        }
        if (Get-VM -Name $definition.Name -ErrorAction SilentlyContinue) {
            Add-Check 'Network' "$($definition.Name) address" 'INFO' "$($definition.IPAddress) (VM already exists)"
        }
        elseif (Test-LabPing -Address $definition.IPAddress -Count 1 -TimeoutMs 1000) {
            Add-Check 'Network' "$($definition.Name) address" 'FAIL' "$($definition.IPAddress) already answers ping"
        }
        else { Add-Check 'Network' "$($definition.Name) address" 'PASS' "$($definition.IPAddress) is free" }
    }

    # Capacity (design section 4) -----------------------------------------------------------------------
    $pending = @($definitions | Where-Object { -not (Get-VM -Name $_.Name -ErrorAction SilentlyContinue) })
    $neededGB = [double](($pending | ForEach-Object { $_.MemoryGB } | Measure-Object -Sum).Sum) + $config.HostReserveMemoryGB
    $freeGB = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
    $status = if ($freeGB -ge $neededGB) { 'PASS' } else { 'FAIL' }
    Add-Check 'Capacity' 'Memory' $status ("{0} GB free; {1} GB needed for {2} new VM(s) plus {3} GB host reserve" -f $freeGB, ($neededGB - $config.HostReserveMemoryGB), $pending.Count, $config.HostReserveMemoryGB)

    $plannedByVolume = @{}
    foreach ($definition in $pending) {
        $drive = $definition.StoragePath.Substring(0, 1).ToUpperInvariant()
        $plannedByVolume[$drive] = [double]$plannedByVolume[$drive] + $definition.OsDiskGB
        foreach ($disk in @($definition.DataDisks)) {
            if (-not $disk) { continue }
            $dataDrive = $disk.StoragePath.Substring(0, 1).ToUpperInvariant()
            $plannedByVolume[$dataDrive] = [double]$plannedByVolume[$dataDrive] + $disk.SizeGB
        }
    }
    $isoDrive = $config.IsoRoot.Substring(0, 1).ToUpperInvariant()
    $plannedByVolume[$isoDrive] = [double]$plannedByVolume[$isoDrive] + 25
    foreach ($drive in ($plannedByVolume.Keys | Sort-Object)) {
        $volume = Get-Volume -DriveLetter $drive -ErrorAction SilentlyContinue
        if (-not $volume) { Add-Check 'Capacity' "Volume $($drive):" 'FAIL' 'Volume not found'; continue }
        $freeVolumeGB = [math]::Round($volume.SizeRemaining / 1GB)
        $planned = $plannedByVolume[$drive]
        if ($freeVolumeGB -ge $planned) { $status = 'PASS' } elseif ($freeVolumeGB -ge 100) { $status = 'WARN' } else { $status = 'FAIL' }
        Add-Check 'Capacity' "Volume $($drive):" $status ("{0} GB free; {1} GB provisioned by new dynamic VHDX files and media" -f $freeVolumeGB, $planned)
    }

    # Tools used by later steps --------------------------------------------------------------------------
    try { $null = New-Object -ComObject IMAPI2FS.MsftFileSystemImage; Add-Check 'Tools' 'IMAPI2 ISO authoring' 'PASS' 'Available (kickstart OEMDRV media)' }
    catch { Add-Check 'Tools' 'IMAPI2 ISO authoring' 'FAIL' "IMAPI2FS COM class unavailable: $($_.Exception.Message)" }
    foreach ($tool in 'ssh.exe', 'ssh-keygen.exe') {
        try { Add-Check 'Tools' $tool 'PASS' (Get-LabToolPath $tool) } catch { Add-Check 'Tools' $tool 'FAIL' $_.Exception.Message }
    }
    foreach ($command in 'Expand-WindowsImage', 'Mount-DiskImage', 'Mount-VHD', 'New-VM') {
        if (Get-Command $command -ErrorAction SilentlyContinue) { Add-Check 'Tools' $command 'PASS' 'Available' }
        else { Add-Check 'Tools' $command 'FAIL' 'Cmdlet not available' }
    }

    # Outbound access from the host (media downloads and NAT egress) ------------------------------------
    # Media hosts follow the configured media of the lab VMs; Red Hat API hosts only when RHEL media is used.
    $endpoints = New-Object System.Collections.Generic.List[string]
    foreach ($endpoint in 'management.azure.com', 'login.microsoftonline.com') { $endpoints.Add($endpoint) }
    foreach ($mediaKey in @($definitions | ForEach-Object { $_.Media } | Select-Object -Unique)) {
        $medium = $config.Media[$mediaKey]
        if ($medium.ContainsKey('RedHatVersion')) { foreach ($endpoint in 'sso.redhat.com', 'api.access.redhat.com', 'access.cdn.redhat.com') { $endpoints.Add($endpoint) } }
        foreach ($url in @($medium.DownloadUrl | Where-Object { $_ })) { $endpoints.Add(([Uri]$url).Host) }
    }
    if ($endpoints.Contains('go.microsoft.com')) { $endpoints.Add('software-static.download.prss.microsoft.com') }
    foreach ($endpoint in @($endpoints | Select-Object -Unique)) {
        try {
            $null = Resolve-DnsName -Name $endpoint -DnsOnly -ErrorAction Stop
            if (Test-LabTcpPort -ComputerName $endpoint -Port 443 -TimeoutMs 5000) { Add-Check 'Outbound' $endpoint 'PASS' 'DNS and TCP 443 OK' }
            else { Add-Check 'Outbound' $endpoint 'WARN' 'Resolves but TCP 443 failed' }
        }
        catch { Add-Check 'Outbound' $endpoint 'WARN' "DNS failed: $($_.Exception.Message)" }
    }

    # Existing lab VMs -----------------------------------------------------------------------------------
    foreach ($definition in $definitions) {
        $vm = Get-VM -Name $definition.Name -ErrorAction SilentlyContinue
        if ($vm) {
            $state = Get-LabVMState -VMName $definition.Name
            Add-Check 'Lab' $definition.Name 'INFO' ("State={0} Stage={1} Provisioned={2}" -f $vm.State, $state['Stage'], $state['Provisioned'])
        }
    }

    $failures = @($checks | Where-Object { $_.Status -eq 'FAIL' }).Count
    $warnings = @($checks | Where-Object { $_.Status -eq 'WARN' }).Count
    Write-LabTable -InputObject @($checks | Where-Object { $_.Status -ne 'INFO' }) -Property Status, Area, Check, Detail
    Write-LabLog ("Prerequisite summary: {0} PASS, {1} WARN, {2} FAIL" -f @($checks | Where-Object { $_.Status -eq 'PASS' }).Count, $warnings, $failures) -Level $(if ($failures) { 'FAIL' } else { 'PASS' })
    if ($failures -gt 0) { $exitCode = 1 }
}
catch {
    Write-LabLog "Prerequisite check aborted: $(Format-LabError $_)" -Level ERROR
    $exitCode = 1
}
finally { Stop-LabLog }
exit $exitCode
