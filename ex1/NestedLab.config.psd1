@{
    # Lab definition for "Experiment Design: Migrating RHEL 7 and RHEL 10 from Nested Hyper-V to Azure
    # Using Azure Migrate", adapted to the existing InternalNAT network on the Hyper-V host (Azure VM m2).
    # Secrets (guest password, Red Hat offline token) are never stored here; pass them at runtime.

    LabName             = 'NestedLab'

    # Working folder on m2: scripts, logs, evidence, SSH key pair and temporary kickstart media.
    LabRoot             = 'D:\NestedLab'

    # Installation media folder (design section 6.2 uses D:\ISO).
    IsoRoot             = 'D:\ISO'

    # Memory kept free for the Windows host and virtualization overhead (design section 4).
    HostReserveMemoryGB = 16

    Network             = @{
        # Pre-existing internal switch and WinNAT instance on m2. The scripts never create or modify them.
        SwitchName    = 'InternalNAT'
        NatName       = 'InternalNAT'
        AddressPrefix = '192.168.0.0/24'
        PrefixLength  = 24
        Gateway       = '192.168.0.1'
        # Azure-provided DNS, reachable from nested guests through the host NAT.
        DnsServers    = @('168.63.129.16')
    }

    Media               = @{
        WS2022  = @{
            # Windows Server 2022 180-day evaluation, en-US (English locale is required by both appliances).
            FileName         = 'SERVER_EVAL_x64FRE_en-us.iso'
            DownloadUrl      = 'https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US'
            # Build 20348.587 (March 2022 refresh), 5,044,094,976 bytes.
            Sha256           = '3e4fa6d8507b554856fc9ca6079cc402df11a8b79344871669f0251535255325'
            ImageNamePattern = '*Datacenter*(Desktop Experience)*'
        }
        RHEL79  = @{
            FileName         = 'rhel-server-7.9-x86_64-dvd.iso'
            RedHatVersion    = '7.9'
            RedHatArch       = 'x86_64'
            # RHEL 7 ISOs are only listed in this content set (the per-version API endpoint returns HTTP 400).
            RedHatContentSet = 'rhel-7-server-isos'
            # "Red Hat Enterprise Linux 7.9 Binary DVD" as published by the Red Hat API on 2024-06-20.
            Sha256           = 'e373d3efe1a6e3f6d6de105d32c2632ee661363d6fe0c24285379b85f99437cb'
        }
        RHEL100 = @{
            FileName               = 'rhel-10.0-x86_64-dvd.iso'
            RedHatVersion          = '10.0'
            RedHatArch             = 'x86_64'
            Sha256                 = 'edce2dd6f8e1d1b2ff0b204f89b0659bc9e320d175beb7caad60712957a19608'
            # Design section 7.1: Mobility service 9.66 supports RHEL 10.0 from kernel 6.12.0-55.9.1.
            SupportedKernelMinimum = '6.12.0-55.9.1'
        }
        # Binary-compatible stand-ins, used while no RHEL entitlement is available. Same Anaconda kickstart
        # and systemd hostname handling as RHEL 7.9 / 10.0, but /etc/os-release names CentOS / AlmaLinux.
        CENTOS79 = @{
            FileName    = 'CentOS-7-x86_64-DVD-2009.iso'
            DownloadUrl = @(
                'https://vault.centos.org/7.9.2009/isos/x86_64/CentOS-7-x86_64-DVD-2009.iso'
                'https://archive.kernel.org/centos-vault/7.9.2009/isos/x86_64/CentOS-7-x86_64-DVD-2009.iso'
            )
            # From https://vault.centos.org/7.9.2009/isos/x86_64/sha256sum.txt
            Sha256      = 'e33d7b1ea7a9e2f38c8f693215dd85254c3a4fe446f93f563279715b68d07987'
        }
        ALMA100  = @{
            FileName               = 'AlmaLinux-10.0-x86_64-dvd.iso'
            DownloadUrl            = @('https://vault.almalinux.org/10.0/isos/x86_64/AlmaLinux-10.0-x86_64-dvd.iso')
            # From https://vault.almalinux.org/10.0/isos/x86_64/CHECKSUM (7,322,140,672 bytes)
            Sha256                 = '6c443f462b3993d15192a7c43ba8dfa3f232514db47d38796dab007a7455ae1a'
            SupportedKernelMinimum = '6.12.0-55.9.1'
        }
    }

    # Design section 4 (VM allocation) and section 5.1 (addressing), re-based onto 192.168.0.0/24.
    # The Linux VMs keep the design's names. Set Media to RHEL79 / RHEL100 to install official RHEL
    # (needs an entitled Red Hat offline token) and rebuild them with 03-New-LabLinuxVM.ps1 -Rebuild.
    VirtualMachines     = @(
        @{
            Name           = 'LAB-RHEL7'
            Role           = 'LinuxSource'
            OsFamily       = 'Linux'
            Media          = 'CENTOS79'
            Kickstart      = 'ks-rhel7.cfg'
            ProcessorCount = 2
            MemoryGB       = 8
            OsDiskGB       = 64
            StoragePath    = 'D:\HyperV'
            IPAddress      = '192.168.0.11'
            DataDisks      = @()
        }
        @{
            Name           = 'LAB-RHEL10'
            Role           = 'LinuxSource'
            OsFamily       = 'Linux'
            Media          = 'ALMA100'
            Kickstart      = 'ks-rhel10.cfg'
            ProcessorCount = 2
            MemoryGB       = 8
            OsDiskGB       = 80
            StoragePath    = 'D:\HyperV'
            IPAddress      = '192.168.0.12'
            DataDisks      = @()
        }
        @{
            Name           = 'LAB-DISCOVERY'
            Role           = 'DiscoveryAppliance'
            OsFamily       = 'Windows'
            Media          = 'WS2022'
            ComputerName   = 'LAB-DISCOVERY'
            ProcessorCount = 8
            MemoryGB       = 32
            OsDiskGB       = 80
            StoragePath    = 'C:\HyperV'
            IPAddress      = '192.168.0.20'
            DataDisks      = @()
        }
        @{
            Name           = 'LAB-REPLICATION'
            Role           = 'ReplicationAppliance'
            OsFamily       = 'Windows'
            Media          = 'WS2022'
            ComputerName   = 'LAB-REPLICATION'
            ProcessorCount = 8
            MemoryGB       = 16
            OsDiskGB       = 80
            StoragePath    = 'C:\HyperV'
            IPAddress      = '192.168.0.30'
            DataDisks      = @(
                @{ Name = 'cache'; SizeGB = 620; StoragePath = 'D:\HyperV'; DriveLetter = 'F'; Label = 'ReplCache' }
            )
        }
    )

    Linux               = @{
        # Wheel member created next to root; root is still needed for Mobility service push installation.
        AdminUser             = 'labadmin'
        InstallTimeoutMinutes = 90
    }

    Windows             = @{
        AdminUser          = 'Administrator'
        Locale             = 'en-US'
        TimeZone           = 'UTC'
        BootTimeoutMinutes = 45
    }

    Validation          = @{
        DnsProbeNames       = @('management.azure.com', 'login.microsoftonline.com')
        HttpsProbeUrls      = @('https://management.azure.com/', 'https://login.microsoftonline.com/', 'https://download.microsoft.com/')
        MaxClockSkewSeconds = 5
        # Mobility service -> replication appliance ports (design section 10.2); closed until DRInstaller.ps1 runs.
        AppliancePorts      = @(443, 9443)
        # Guest-to-host fallback probe, because m2's firewall drops ICMP echo on the InternalNAT vNIC.
        # 0 = the host's current RDP listener port (m2 listens on 6666 since Set-AzVmRdpPort.ps1 moved it).
        GatewayTcpPort      = 0
    }
}
