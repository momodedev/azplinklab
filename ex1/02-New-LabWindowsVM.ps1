#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Step 02: builds the Windows Server 2022 appliance VMs LAB-DISCOVERY and LAB-REPLICATION
    (design sections 4, 9.1 and 10.1).
.DESCRIPTION
    For each VM the script:
      1. applies the Datacenter (Desktop Experience) image from the en-US evaluation ISO to a new Gen2 VHDX
         with DISM (no interactive Windows Setup) and injects an answer file (computer name, en-US, UTC,
         Administrator password);
      2. creates the VM with the designed vCPU/RAM/disks on the InternalNAT switch (static memory, no
         automatic checkpoints, one thread per core so the ASR core-count check sees 8 cores);
      3. waits for setup to finish and configures the guest over PowerShell Direct: static IPv4, DNS, RDP,
         ICMP echo, the 620 GB cache volume (replication appliance) and online activation.
    No Azure Migrate software is installed: the appliances are registered with your project keys later
    (design phases 5 and 6). Reruns keep existing VMs and re-apply the idempotent guest configuration;
    use -Rebuild to recreate a VM from scratch.
.EXAMPLE
    .\02-New-LabWindowsVM.ps1 -GuestPassword (Read-Host -AsSecureString 'Guest password')
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'NestedLab.config.psd1'),
    [string[]]$VMName,
    [Security.SecureString]$GuestPassword,
    # Delete and rebuild the selected VMs.
    [switch]$Rebuild
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'NestedLab.psm1') -DisableNameChecking
$config = Import-LabConfig -Path $ConfigPath
Start-LabLog -StepName '02-windows-vms' -Config $config

function Get-PartitionDriveLetter {
    param([int]$DiskNumber, [int]$PartitionNumber)
    $partition = Get-Partition -DiskNumber $DiskNumber -PartitionNumber $PartitionNumber
    if (-not [char]::IsLetter($partition.DriveLetter)) {
        $partition | Add-PartitionAccessPath -AssignDriveLetter
        $partition = Get-Partition -DiskNumber $DiskNumber -PartitionNumber $PartitionNumber
    }
    if (-not [char]::IsLetter($partition.DriveLetter)) { throw "Partition $PartitionNumber on disk $DiskNumber has no drive letter." }
    [string]$partition.DriveLetter
}

function New-WindowsOsDisk {
    # Offline deployment of a WIM image to a bootable UEFI/GPT VHDX.
    param([string]$IsoPath, [string]$ImageNamePattern, [string]$VhdPath, [int]$SizeGB, [string]$UnattendXml)

    $vhdMounted = $false
    try {
        $diskImage = Get-DiskImage -ImagePath $IsoPath
        if (-not $diskImage.Attached) { $diskImage = Mount-DiskImage -ImagePath $IsoPath -StorageType ISO -PassThru }
        $isoLetter = ($diskImage | Get-Volume).DriveLetter
        if (-not $isoLetter) { throw "The mounted ISO $IsoPath has no drive letter." }
        $wim = "$($isoLetter):\sources\install.wim"
        if (-not (Test-Path -LiteralPath $wim)) { $wim = "$($isoLetter):\sources\install.esd" }
        $image = Get-WindowsImage -ImagePath $wim | Where-Object { $_.ImageName -like $ImageNamePattern } | Select-Object -First 1
        if (-not $image) { throw "No image matching '$ImageNamePattern' in $wim." }

        New-VHD -Path $VhdPath -SizeBytes ([int64]$SizeGB * 1GB) -Dynamic | Out-Null
        $disk = Mount-VHD -Path $VhdPath -Passthru | Get-Disk
        $vhdMounted = $true
        Initialize-Disk -Number $disk.Number -PartitionStyle GPT
        # Same sequence as Microsoft's Convert-WindowsImage: format the ESP as a data partition, then retype it.
        $system = New-Partition -DiskNumber $disk.Number -Size 260MB -GptType '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'
        $null = Format-Volume -Partition $system -FileSystem FAT32 -NewFileSystemLabel 'System' -Force -Confirm:$false
        $system | Set-Partition -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
        $null = New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}'
        $windows = New-Partition -DiskNumber $disk.Number -UseMaximumSize -GptType '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'
        $null = Format-Volume -Partition $windows -FileSystem NTFS -NewFileSystemLabel 'Windows' -Force -Confirm:$false
        $systemDrive = Get-PartitionDriveLetter -DiskNumber $disk.Number -PartitionNumber $system.PartitionNumber
        $windowsDrive = Get-PartitionDriveLetter -DiskNumber $disk.Number -PartitionNumber $windows.PartitionNumber

        Write-LabLog "  applying '$($image.ImageName)' (index $($image.ImageIndex)) to $VhdPath"
        Expand-WindowsImage -ImagePath $wim -Index $image.ImageIndex -ApplyPath "$($windowsDrive):\" | Out-Null
        Invoke-LabNative -FilePath "$($windowsDrive):\Windows\System32\bcdboot.exe" -ArgumentList @("$($windowsDrive):\Windows", '/s', "$($systemDrive):", '/f', 'UEFI') | Out-Null
        # "locate" keeps the BCD valid regardless of disk identifiers.
        $store = "$($systemDrive):\EFI\Microsoft\Boot\BCD"
        foreach ($entry in '{bootmgr} device', '{default} device', '{default} osdevice') {
            $identifier, $element = $entry.Split(' ')
            Invoke-LabNative -FilePath 'bcdedit.exe' -ArgumentList @('/store', $store, '/set', $identifier, $element, 'locate') | Out-Null
        }
        $panther = "$($windowsDrive):\Windows\Panther"
        New-Item -ItemType Directory -Path $panther -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $panther 'unattend.xml'), $UnattendXml, (New-Object Text.UTF8Encoding($false)))
    }
    finally {
        if ($vhdMounted) { Dismount-VHD -Path $VhdPath -ErrorAction SilentlyContinue }
        Dismount-DiskImage -ImagePath $IsoPath -ErrorAction SilentlyContinue | Out-Null
    }
}

function New-WindowsLabVM {
    param([hashtable]$Definition, [Security.SecureString]$Password)

    $name = $Definition.Name
    $medium = $config.Media[$Definition.Media]
    $isoPath = Get-LabMediaPath -Config $config -MediaKey $Definition.Media
    if (-not (Test-Path -LiteralPath $isoPath)) { throw "Missing $isoPath. Run 01-Get-LabMedia.ps1 -Media $($Definition.Media) first." }

    $folder = Join-Path $Definition.StoragePath $name
    if (Test-Path -LiteralPath $folder) {
        Write-LabLog "$($name): removing leftovers of an earlier incomplete build in $folder" -Level WARN
        Dismount-VHD -Path (Join-Path $folder 'os.vhdx') -ErrorAction SilentlyContinue
        Remove-LabVirtualMachine -Definition $Definition -Confirm:$false
    }
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    $osVhd = Join-Path $folder 'os.vhdx'

    $unattend = Expand-LabTemplate -Path (Get-LabTemplatePath 'unattend-ws2022.xml') -Values @{
        COMPUTERNAME  = $Definition.ComputerName
        TIMEZONE      = $config.Windows.TimeZone
        LOCALE        = $config.Windows.Locale
        ADMINPASSWORD = [Security.SecurityElement]::Escape((ConvertFrom-LabSecureString $Password))
    }
    Write-LabLog "$($name): building the OS disk ($($Definition.OsDiskGB) GB) from $(Split-Path $isoPath -Leaf)"
    New-WindowsOsDisk -IsoPath $isoPath -ImageNamePattern $medium.ImageNamePattern -VhdPath $osVhd -SizeGB $Definition.OsDiskGB -UnattendXml $unattend

    New-VM -Name $name -Generation 2 -MemoryStartupBytes ([int64]$Definition.MemoryGB * 1GB) -VHDPath $osVhd `
        -SwitchName $config.Network.SwitchName -Path $Definition.StoragePath | Out-Null
    Set-LabVMState -VMName $name -Values @{ Role = $Definition.Role; Stage = 'Created'; Provisioned = 'false'; IPAddress = $Definition.IPAddress }
    Set-LabVMBaseline -Definition $Definition
    Set-VMFirmware -VMName $name -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows -FirstBootDevice (Get-VMHardDiskDrive -VMName $name | Select-Object -First 1)

    foreach ($dataDisk in @($Definition.DataDisks)) {
        if (-not $dataDisk) { continue }
        $dataFolder = Join-Path $dataDisk.StoragePath $name
        New-Item -ItemType Directory -Path $dataFolder -Force | Out-Null
        $dataPath = Join-Path $dataFolder "$($dataDisk.Name).vhdx"
        New-VHD -Path $dataPath -SizeBytes ([int64]$dataDisk.SizeGB * 1GB) -Dynamic | Out-Null
        Add-VMHardDiskDrive -VMName $name -Path $dataPath
        Write-LabLog "$($name): attached $($dataDisk.SizeGB) GB data disk $dataPath"
    }
    Write-LabLog ('{0}: VM created (Gen2, {1} vCPU, {2} GB static RAM, switch {3})' -f $name, $Definition.ProcessorCount, $Definition.MemoryGB, $config.Network.SwitchName) -Level PASS
}

# Runs inside the guest over PowerShell Direct.
$guestConfiguration = {
    param([hashtable]$Settings)
    $ErrorActionPreference = 'Stop'
    $notes = New-Object System.Collections.Generic.List[string]

    $adapter = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Sort-Object ifIndex | Select-Object -First 1
    if (-not $adapter) { $adapter = Get-NetAdapter | Sort-Object ifIndex | Select-Object -First 1 }
    if (-not $adapter) { throw 'No network adapter found in the guest.' }
    $index = $adapter.ifIndex
    Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp Disabled
    Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -ne $Settings.IPAddress } | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Get-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -ne $Settings.Gateway } | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    if (-not (Get-NetIPAddress -InterfaceIndex $index -IPAddress $Settings.IPAddress -ErrorAction SilentlyContinue)) {
        New-NetIPAddress -InterfaceIndex $index -IPAddress $Settings.IPAddress -PrefixLength $Settings.PrefixLength -DefaultGateway $Settings.Gateway | Out-Null
    }
    elseif (-not (Get-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {
        New-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -NextHop $Settings.Gateway | Out-Null
    }
    Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses $Settings.DnsServers
    try { Set-NetConnectionProfile -InterfaceIndex $index -NetworkCategory Private -ErrorAction Stop }
    catch { $notes.Add("network profile unchanged: $($_.Exception.Message)") }

    Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0
    Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752'
    if (-not (Get-NetFirewallRule -Name 'NestedLab-ICMPv4-In' -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name 'NestedLab-ICMPv4-In' -DisplayName 'NestedLab - ICMPv4 echo request' -Direction Inbound `
            -Protocol ICMPv4 -IcmpType 8 -Action Allow -Profile Any | Out-Null
    }
    Get-ScheduledTask -TaskName 'ServerManager' -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null

    foreach ($disk in @($Settings.DataDisks)) {
        if (-not $disk) { continue }
        if (Get-Volume -FileSystemLabel $disk.Label -ErrorAction SilentlyContinue) { continue }
        $raw = Get-Disk | Where-Object { $_.PartitionStyle -eq 'RAW' -and [math]::Abs($_.Size / 1GB - $disk.SizeGB) -lt 2 } | Select-Object -First 1
        if (-not $raw) { $notes.Add("no RAW $($disk.SizeGB) GB disk found for $($disk.Label)"); continue }
        Initialize-Disk -Number $raw.Number -PartitionStyle GPT
        $letterInUse = (Get-Volume -DriveLetter $disk.DriveLetter -ErrorAction SilentlyContinue) -or (Get-PSDrive -Name $disk.DriveLetter -ErrorAction SilentlyContinue)
        if ($letterInUse) { $partition = New-Partition -DiskNumber $raw.Number -UseMaximumSize -AssignDriveLetter }
        else { $partition = New-Partition -DiskNumber $raw.Number -UseMaximumSize -DriveLetter $disk.DriveLetter }
        Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel $disk.Label -Confirm:$false | Out-Null
    }

    # Evaluation editions must activate online within 10 days.
    $ErrorActionPreference = 'Continue'
    $activation = (& cscript.exe //Nologo "$env:SystemRoot\System32\slmgr.vbs" /ato 2>&1 | Out-String).Trim() -replace '\s+', ' '
    $ErrorActionPreference = 'Stop'
    Remove-Item -Path "$env:SystemRoot\Panther\unattend.xml", "$env:SystemRoot\Panther\Unattend\unattend.xml" -Force -ErrorAction SilentlyContinue

    $os = Get-CimInstance Win32_OperatingSystem
    $system = Get-CimInstance Win32_ComputerSystem
    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        OS           = '{0} ({1})' -f $os.Caption, $os.BuildNumber
        Locale       = '{0}/{1}' -f (Get-WinSystemLocale).Name, (Get-UICulture).Name
        Cores        = [int](Get-CimInstance Win32_Processor | Measure-Object -Property NumberOfCores -Sum).Sum
        MemoryGB     = [math]::Round($system.TotalPhysicalMemory / 1GB)
        IPv4         = (@(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4).IPAddress -join ',')
        Gateway      = (@(Get-NetRoute -InterfaceIndex $index -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).NextHop -join ',')
        Volumes      = (@(Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' } | Sort-Object DriveLetter |
                    ForEach-Object { '{0}:{1}({2:N0}GB)' -f $_.DriveLetter, $_.FileSystemLabel, ($_.Size / 1GB) }) -join ' ')
        Activation   = $activation
        Notes        = ($notes -join ' | ')
    }
}

$exitCode = 0
try {
    $definitions = @(Get-LabVMDefinition -Config $config -OsFamily Windows -Name $VMName)
    if ($definitions.Count -eq 0) { throw 'No Windows VMs selected.' }
    if (-not (Get-VMSwitch -Name $config.Network.SwitchName -ErrorAction SilentlyContinue)) { throw "Switch $($config.Network.SwitchName) not found." }
    $password = Resolve-LabSecret -Value $GuestPassword -EnvironmentVariable 'NESTEDLAB_GUEST_PASSWORD' -Prompt 'Guest administrator password'
    $credential = New-Object System.Management.Automation.PSCredential($config.Windows.AdminUser, $password)

    foreach ($definition in $definitions) {
        $existing = Get-VM -Name $definition.Name -ErrorAction SilentlyContinue
        if ($Rebuild -and $existing) {
            Write-LabLog "$($definition.Name): -Rebuild requested, removing the existing VM" -Level WARN
            Remove-LabVirtualMachine -Definition $definition -Confirm:$false
            $existing = $null
        }
        if (-not $existing) { New-WindowsLabVM -Definition $definition -Password $password }
        else { Write-LabLog "$($definition.Name): VM exists (Stage=$((Get-LabVMState -VMName $definition.Name)['Stage'])), not recreated" }
    }

    foreach ($definition in $definitions) {
        if ((Get-VM -Name $definition.Name).State -ne 'Running') {
            Start-VM -Name $definition.Name
            Write-LabLog "$($definition.Name): started"
        }
    }

    $facts = New-Object System.Collections.Generic.List[object]
    foreach ($definition in $definitions) {
        $name = $definition.Name
        $probe = Wait-LabWindowsGuest -VMName $name -Credential $credential -TimeoutSec ([int]$config.Windows.BootTimeoutMinutes * 60)
        Write-LabLog ('{0}: Windows is ready (computer name {1}, uptime {2}s)' -f $name, $probe.ComputerName, $probe.UptimeSeconds)
        $settings = @{
            IPAddress    = $definition.IPAddress
            PrefixLength = [int]$config.Network.PrefixLength
            Gateway      = $config.Network.Gateway
            DnsServers   = @($config.Network.DnsServers)
            DataDisks    = @($definition.DataDisks | Where-Object { $_ })
        }
        $result = Invoke-Command -VMName $name -Credential $credential -ScriptBlock $guestConfiguration -ArgumentList $settings
        $reachable = Wait-LabCondition -Activity "$name to answer ping on $($definition.IPAddress)" -TimeoutSec 120 -IntervalSec 5 -Condition { Test-LabPing -Address $definition.IPAddress }
        $rdp = Test-LabTcpPort -ComputerName $definition.IPAddress -Port 3389
        if ($result.Cores -lt $definition.ProcessorCount) { Write-LabLog "$($name): guest reports $($result.Cores) cores, expected $($definition.ProcessorCount)" -Level WARN }
        if ($result.Locale -notlike "$($config.Windows.Locale)/*") { Write-LabLog "$($name): locale is $($result.Locale), expected $($config.Windows.Locale)" -Level WARN }
        Set-LabVMState -VMName $name -Values @{ Stage = 'Configured'; Provisioned = 'true'; ComputerName = $result.ComputerName }
        Write-LabLog ('{0}: configured {1}, ping={2}, rdp3389={3}, activation: {4}' -f $name, $result.IPv4, [bool]$reachable, $rdp, $result.Activation) -Level PASS
        if ($result.Notes) { Write-LabLog "$($name): $($result.Notes)" -Level WARN }
        $facts.Add([pscustomobject]@{
                VM       = $name
                Computer = $result.ComputerName
                OS       = $result.OS
                Locale   = $result.Locale
                Cores    = $result.Cores
                RAMGB    = $result.MemoryGB
                IPv4     = $result.IPv4
                Volumes  = $result.Volumes
            })
    }
    Write-LabTable -InputObject $facts.ToArray()
}
catch {
    Write-LabLog "Windows VM step failed: $(Format-LabError $_)" -Level ERROR
    $exitCode = 1
}
finally { Stop-LabLog }
exit $exitCode
