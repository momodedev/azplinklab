@{
    Subscription = '95642268-5116-484d-9b88-7dfce8c20ce4'
    TenantId = '0e478cd4-3e52-496d-ac3a-419ca58ba7ac'
    ResourceGroup = 'rg-infra-winmig-apac-v-chengzhiz-poc'
    HostName = 'm2'
    Region = 'southeastasia'
    Root = 'D:\CSC-ArcLab'
    Domain = 'csc-lab.test'
    NetBIOS = 'CSCLAB'
    Forwarder = '168.63.129.16'
    WsusUrl = 'http://LAB-WSUS01.csc-lab.test:8530'
    # Existing endpoint on m2's VNet. No changes to the scope, VNet or DNS zones.
    PrivateLinkScope = '/subscriptions/95642268-5116-484d-9b88-7dfce8c20ce4/resourceGroups/rg-infra-winmig-apac-v-chengzhiz-poc/providers/Microsoft.HybridCompute/privateLinkScopes/fortazurearc'
    PrivateDns = @{
        'gbl.his.arc.azure.com' = '172.16.0.4'
        'sea.his.arc.azure.com' = '172.16.0.5'
        'southeastasia-ats.his.arc.azure.com' = '172.16.0.6'
        'agentserviceapi.guestconfiguration.azure.com' = '172.16.0.7'
        'southeastasia-gas.guestconfiguration.azure.com' = '172.16.0.8'
    }
    # Microsoft's public KMS client setup key (GVLK) for Server 2016 Datacenter, not a secret:
    # https://learn.microsoft.com/windows-server/get-started/kms-client-activation-keys
    # Edition converts evaluation guests; activation still requires a KMS host.
    EditionKey = 'CB7KF-BWN84-R7R2Y-793K2-8XDDG'
    Media = @{
        WS2022 = @{
            Name = 'SERVER_EVAL_x64FRE_en-us.iso'
            LinkId = '2195280'
            Sha256 = '3e4fa6d8507b554856fc9ca6079cc402df11a8b79344871669f0251535255325'
            Build = 20348
        }
        WS2016 = @{
            Name = 'Windows_Server_2016_Datacenter_EVAL_en-us_14393_refresh.ISO'
            LinkId = '2195174'
            Sha256 = '1ce702a578a3cb1ac3d14873980838590f06d5b7101c5daaccbac9d73f1fb50f'
            Build = 14393
            # KB3213986 stages the 14393.594 Datacenter edition override without its en-US license text, so
            # DISM /Set-Edition fails with 1168 (ThreadSkuInstallEula 0x80070490) opening this WinSxS folder.
            EulaPayload = 'amd64_microsoft-windows-l..atacenter.resources_31bf3856ad364e35_10.0.14393.594_en-us_858e3a074a7128e2'
        }
    }
    # Avoid ex1's .11, .12, .20 and .30 and m2's DHCP pool (.50 through .100).
    Guests = @(
        @{ Name = 'LAB-DC01';   Role = 'DC';     Octet = 10; SharedOctet = 171; CPU = 2; MemoryGB = 4; OS = 'WS2022' }
        @{ Name = 'LAB-WSUS01'; Role = 'WSUS';   Octet = 20; SharedOctet = 172; CPU = 4; MemoryGB = 8; OS = 'WS2022' }
        @{ Name = 'LAB-W16-01'; Role = 'Manual'; Octet = 31; SharedOctet = 181; CPU = 2; MemoryGB = 4; OS = 'WS2016' }
        @{ Name = 'LAB-W16-02'; Role = 'GPO';    Octet = 32; SharedOctet = 182; CPU = 2; MemoryGB = 4; OS = 'WS2016' }
        @{ Name = 'LAB-W16-03'; Role = 'Wave';   Octet = 33; SharedOctet = 183; CPU = 2; MemoryGB = 4; OS = 'WS2016' }
    )
}
