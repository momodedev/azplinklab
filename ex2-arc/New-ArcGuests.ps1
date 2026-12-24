# Run through Invoke-ArcLab.ps1 on m2.
function Get-ArcMedia {
    param($Medium)
    $path = "D:\ISO\$($Medium.Name)"
    if (-not (Test-Path -LiteralPath $path)) { $path = "$root\$($Medium.Name)" }
    if (-not (Test-Path -LiteralPath $path)) {
        if ($Step -ne 'Media') { throw "Run Media first: $path missing." }
        $url = "https://go.microsoft.com/fwlink/p/?LinkID=$($Medium.LinkId)&clcid=0x409&culture=en-us&country=US"
        & curl.exe --fail --location --retry 3 --silent --show-error --proto '=https' --max-time 3600 --output "$path.partial" $url
        if ($LASTEXITCODE -ne 0) { throw "Media download failed for $($Medium.Name): curl $LASTEXITCODE." }
        if ((Get-FileHash -LiteralPath "$path.partial").Hash -ne $Medium.Sha256) { throw "ISO checksum mismatch: $path.partial" }
        Move-Item -LiteralPath "$path.partial" -Destination $path
    }
    elseif ((Get-FileHash -LiteralPath $path).Hash -ne $Medium.Sha256) { throw "ISO checksum mismatch: $path" }
    $path
}

function New-ArcSystemDisk {
    param($Guest,[string]$Iso,[string]$Path,[pscredential]$Credential)
    $image = Get-DiskImage -ImagePath $Iso
    $mountIso = -not $image.Attached
    $attached = $false
    try {
        if ($mountIso) { $image = Mount-DiskImage -ImagePath $Iso -PassThru }
        $wim = "$(($image | Get-Volume).DriveLetter):\sources\install.wim"
        $index = @(Get-WindowsImage -ImagePath $wim | Where-Object ImageName -like '*Datacenter*Desktop Experience*')
        if ($index.Count -ne 1) { throw "Expected one Datacenter Desktop Experience image in $wim." }
        $meta = Get-WindowsImage -ImagePath $wim -Index $index[0].ImageIndex
        if (([version]$meta.Version).Build -ne $config.Media[$Guest.OS].Build) { throw "Unexpected Windows image $($meta.Version)." }
        New-Item -ItemType Directory -Path (Split-Path $Path -Parent) | Out-Null
        New-VHD -Path $Path -SizeBytes 80GB -Dynamic | Out-Null
        $vhd = Mount-VHD -Path $Path -PassThru
        $attached = $true
        $disk = $vhd | Get-Disk
        if ($disk.PartitionStyle -ne 'RAW' -or $disk.IsSystem -or $disk.IsBoot -or $disk.Size -ne 80GB) { throw 'Not the new empty VHDX.' }
        Initialize-Disk -Number $disk.Number -PartitionStyle GPT
        $efi = New-Partition -DiskNumber $disk.Number -Size 260MB -AssignDriveLetter
        Format-Volume -Partition $efi -FileSystem FAT32 -Force -Confirm:$false | Out-Null
        New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{e3c9e316-0b5c-4db8-817d-f92df00215ae}' | Out-Null
        $windows = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
        Format-Volume -Partition $windows -FileSystem NTFS -Force -Confirm:$false | Out-Null
        $volume = "$($windows.DriveLetter):"
        Expand-WindowsImage -ImagePath $wim -Index $meta.ImageIndex -ApplyPath "$volume\" | Out-Null
        & "$volume\Windows\System32\bcdboot.exe" "$volume\Windows" /s "$($efi.DriveLetter):" /f UEFI | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "BCDBoot failed on $Path." }
        $efi | Set-Partition -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
        $answer = [IO.File]::ReadAllText("$PSScriptRoot\unattend.xml").Replace('{{NAME}}',$Guest.Name)
        $answer = $answer.Replace('{{PASSWORD}}',[Security.SecurityElement]::Escape($Credential.GetNetworkCredential().Password))
        New-Item -ItemType Directory -Path "$volume\Windows\Panther" -Force | Out-Null
        [IO.File]::WriteAllText("$volume\Windows\Panther\unattend.xml",$answer)
    }
    finally {
        if ($attached) { Dismount-VHD -Path $Path }
        if ($mountIso) { Dismount-DiskImage -ImagePath $Iso | Out-Null }
    }
}

$media = @{}
$needed = @($plan.Guests | Where-Object { $_.Name -notin $all.Name } | ForEach-Object OS)
foreach ($key in $config.Media.Keys) {
    if ($Step -eq 'Guests' -and $key -notin $needed) { continue }
    $media[$key] = Get-ArcMedia $config.Media[$key]
    Write-Host "Verified SHA-256: $($media[$key])"
}
if ($Step -eq 'Media') { return }
if ($plan.CreateNat) {
    New-VMSwitch -SwitchName $switchName -SwitchType Internal | Out-Null
    New-NetIPAddress -InterfaceAlias "vEthernet ($switchName)" -IPAddress $plan.Gateway -PrefixLength 24 | Out-Null
    New-NetNat -Name 'CSC-LAB-NAT' -InternalIPInterfaceAddressPrefix $plan.Prefix | Out-Null
}
foreach ($guest in $plan.Guests) {
    $name = $guest.Name
    $folder = "$root\$name"
    $vm = $all | Where-Object Name -eq $name
    if (-not $vm) {
        if (Test-Path -LiteralPath $folder) { throw "Inspect incomplete build in $folder; nothing will be overwritten." }
        $credential = Get-GuestCredential $name -Create
        New-ArcSystemDisk $guest $media[$guest.OS] "$folder\os.vhdx" $credential
        $vm = New-VM -Name $name -Generation 2 -Path $root -VHDPath "$folder\os.vhdx" -SwitchName $switchName -MemoryStartupBytes ($guest.MemoryGB*1GB)
        Set-VM -VM $vm -Notes "CSC-ArcLab/ex2 $($guest.IP)" -AutomaticCheckpointsEnabled $false -AutomaticStopAction ShutDown -AutomaticStartAction StartIfRunning
        Set-VMProcessor -VMName $name -Count $guest.CPU
        Set-VMFirmware -VMName $name -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows -FirstBootDevice (Get-VMHardDiskDrive -VMName $name)
        if ($name -eq $wsus) {
            New-VHD -Path "$folder\content.vhdx" -SizeBytes 120GB -Dynamic | Out-Null
            Add-VMHardDiskDrive -VMName $name -Path "$folder\content.vhdx"
        }
    }
    if ($vm.State -eq 'Off') { Start-VM -Name $name | Out-Null }
    elseif ($vm.State -ne 'Running') { throw "$name in unexpected state $($vm.State)." }
}
foreach ($guest in $plan.Guests) {
    $name = $guest.Name
    $local = $name -eq $dc -and -not (Test-Path -LiteralPath "$root\forest-created")
    Wait-Guest $name -LocalDC:$local
    Invoke-ArcCheck $evidence $name 'Guest' {
        Invoke-Guest $name {
            param($name,$ip,$gateway,$dns,$build)
            $ErrorActionPreference = 'Stop'
            if ($env:COMPUTERNAME -ne $name -or [Environment]::OSVersion.Version.Build -ne $build) { throw 'Guest identity/build mismatch.' }
            $file = 'C:\Windows\Panther\unattend.xml'
            if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
            $nic = @(Get-NetAdapter | Where-Object Status -eq Up)
            if ($nic.Count -ne 1) { throw 'Expected exactly one connected guest NIC.' }
            $idx = $nic[0].ifIndex
            $addresses = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -eq $idx -and $_.IPAddress -notlike '169.254.*' })
            if ($addresses.Count -eq 0 -or ($addresses.Count -eq 1 -and $addresses[0].PrefixOrigin -eq 'Dhcp')) {
                Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Disabled
                Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -eq $idx -and $_.PrefixOrigin -eq 'Dhcp' } |
                    Remove-NetIPAddress -Confirm:$false
                Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -eq $idx -and $_.DestinationPrefix -eq '0.0.0.0/0' -and $_.Protocol -eq 'Dhcp' } |
                    Remove-NetRoute -Confirm:$false
                New-NetIPAddress -InterfaceIndex $idx -IPAddress $ip -PrefixLength 24 -DefaultGateway $gateway | Out-Null
                Start-Sleep 4
            }
            elseif ($addresses.Count -ne 1 -or $addresses[0].IPAddress -ne $ip) { throw "Unexpected guest address: $($addresses.IPAddress); expected $ip" }
            $current = Get-NetIPAddress -InterfaceIndex $idx -IPAddress $ip -AddressFamily IPv4
            if ($current.AddressState -ne 'Preferred' -or $current.PrefixLength -ne 24 -or
                (Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0').NextHop -ne $gateway) { throw "Invalid guest address or gateway: $ip." }
            Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $dns
            @{ IP = $ip; Gateway = $gateway; DNS = $dns; Build = $build; Name = $name }
        } -Arguments @($name,$guest.IP,$plan.Gateway,$plan.DNS,$config.Media[$guest.OS].Build) -LocalDC:$local
    }
}
