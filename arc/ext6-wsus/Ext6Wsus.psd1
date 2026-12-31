@{
    Subscription = '95642268-5116-484d-9b88-7dfce8c20ce4'
    TenantId = '0e478cd4-3e52-496d-ac3a-419ca58ba7ac'
    ResourceGroup = 'rg-infra-winmig-apac-v-chengzhiz-poc'
    HostName = 'm2'
    Region = 'southeastasia'
    LabRoot = 'D:\CSC-ArcLab'
    StageRoot = 'D:\CSC-ArcLab\ext6-wsus'
    Ext5StateFile = 'D:\CSC-ArcLab\ext5-net\state\ext5-state.json'
    Domain = 'csc-lab.test'
    NetBIOS = 'CSCLAB'
    Switch = 'InternalNAT'
    DcName = 'LAB-DC01'
    WsusName = 'LAB-WSUS01'
    WsusIP = '192.168.0.172'
    WsusUrl = 'http://LAB-WSUS01.csc-lab.test:8530'
    MinAgentVersion = '1.62'

    # Azure Arc ESU servers that must take Windows updates from the internal WSUS only.
    Targets = @(
        @{ Name = 'LAB-W16-01'; IP = '192.168.0.181' }
        @{ Name = 'LAB-W16-02'; IP = '192.168.0.182' }
        @{ Name = 'LAB-W16-03'; IP = '192.168.0.183' }
    )

    # WSUS server-side targeting group for the ESU servers; test approvals are scoped to this group only.
    WsusGroup = 'CSC-ESU-WS2016'
    Product = 'Windows Server 2016'
    # Catalog entries of other Server 2016-tagged releases that must never match a test KB.
    ExcludeTitlePattern = '\((1709|1803)\)|Version 1709|Version 1803|Server Next'

    # Ordered install test (WSUS-only, with reboots):
    #  1. servicing stack (prerequisite of every current LCU);
    #  2. baseline LCU: since 2026-10 the Server 2016 LCUs require the 2025-07 checkpoint (detectoid "RS1_2025-07B+" = UBR >= 8246),
    #     so RTM-era builds (14393.693) must first take the last LCU without that prerequisite. It is superseded by step 3 and then
    #     leaves Get-HotFix / turns NotApplicable in WSUS, which Install and Verify accept through SupersededBy;
    #  3. latest cumulative update.
    TestUpdates = @(
        @{ KB = 'KB5134638'; Kind = 'SSU' }
        @{ KB = 'KB5123099'; Kind = 'baseline LCU'; SupersededBy = 'KB5143581' }
        @{ KB = 'KB5143581'; Kind = 'CU' }
    )

    # WSUS capacity for the RTM-era clients: the WsusPool worker caches their large applicable-update metadata and hit the default
    # 4 GB private memory limit (recycles) and the WCF memory gate (<5% free), which returned HTTP 500 (0x8024401F) to client scans.
    # Harden grows the static VM memory at runtime (Hyper-V runtime resize) and sets the documented WSUS pool values; Rollback restores both.
    WsusTuning = @{ MemoryGB = 16; HostReserveGB = 16; PrivateMemoryKB = 0; QueueLength = 2000 }

    # Existing WSUS client GPO (ex2-arc) and the WSUS-only hardening values added by this toolkit.
    Gpo = @{
        Name = 'CSC-ArcLab WSUS clients'
        Key = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
        Harden = @(
            @{ ValueName = 'DoNotConnectToWindowsUpdateInternetLocations'; Value = 1 }
            @{ ValueName = 'DisableDualScan'; Value = 1 }
        )
    }

    # Azure Update Manager extensions: blocked in the local Arc agent and removed from ARM.
    Blocklist = @(
        'Microsoft.CPlat.Core/WindowsPatchExtension'
        'Microsoft.SoftwareUpdateManagement/WindowsOsUpdateExtension'
    )

    Install = @{
        GuestDir = 'C:\ProgramData\CSC-Ext6Wsus'
        TaskPath = '\CSC\'
        TaskName = 'CSC-Ext6Wsus-Install'
        PollSeconds = 30
        DefaultMinutes = 55
        MaxAttemptsPerUpdate = 3
        MaxReboots = 4
        RebootTimeoutMinutes = 60
    }
    Approve = @{ ContentTimeoutMinutes = 50 }

    # Microsoft Update / Windows Update endpoints that the ESU servers must not use.
    BypassProbes = @(
        @{ Id = 'MU-fe2.update.microsoft.com'; Host = 'fe2.update.microsoft.com'; Port = 443 }
        @{ Id = 'WU-sls.update.microsoft.com'; Host = 'sls.update.microsoft.com'; Port = 443 }
        @{ Id = 'WU-download.windowsupdate.com'; Host = 'download.windowsupdate.com'; Port = 80 }
    )
    UpdatePolicyPattern = '(?i)periodic (checking|assessment)|update manager|system updates|patch|maintenance configuration'
}
