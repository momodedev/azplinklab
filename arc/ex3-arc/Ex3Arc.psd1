@{
    Subscription = '95642268-5116-484d-9b88-7dfce8c20ce4'
    TenantId = '0e478cd4-3e52-496d-ac3a-419ca58ba7ac'
    ResourceGroup = 'rg-infra-winmig-apac-v-chengzhiz-poc'
    HostName = 'm2'
    Region = 'southeastasia'
    Cloud = 'AzureCloud'
    LabRoot = 'D:\CSC-ArcLab'
    StageRoot = 'D:\CSC-ArcLab\ex3-arc'
    Domain = 'csc-lab.test'
    NetBIOS = 'CSCLAB'
    DcName = 'LAB-DC01'
    WsusName = 'LAB-WSUS01'
    WsusUrl = 'http://LAB-WSUS01.csc-lab.test:8530'
    # Existing Private Link Scope on m2's VNet; do not modify VNet, DNS zones, or scope settings.
    PrivateLinkScope = '/subscriptions/95642268-5116-484d-9b88-7dfce8c20ce4/resourceGroups/rg-infra-winmig-apac-v-chengzhiz-poc/providers/Microsoft.HybridCompute/privateLinkScopes/fortazurearc'
    PrivateDns = @{
        'gbl.his.arc.azure.com' = '172.16.0.4'
        'sea.his.arc.azure.com' = '172.16.0.5'
        'southeastasia-ats.his.arc.azure.com' = '172.16.0.6'
        'agentserviceapi.guestconfiguration.azure.com' = '172.16.0.7'
        'southeastasia-gas.guestconfiguration.azure.com' = '172.16.0.8'
    }
    Tags = @{
        City = 'Taiwan'
        CountryOrRegion = 'China'
        Customer = 'CSC'
        Datacenter = 'CSC'
        StateOrDistrict = 'Taibei'
    }
    # Microsoft's public KMS client setup key (GVLK) for Windows Server 2016 Datacenter (not a secret):
    # https://learn.microsoft.com/en-us/windows-server/get-started/kms-client-activation-keys
    # Converts Evaluation to Datacenter for ESU eligibility; Windows activation still requires KMS, MAK, or retail licensing.
    EditionKey = 'CB7KF-BWN84-R7R2Y-793K2-8XDDG'
    # KB3213986 in the 14393.693 refresh evaluation image updates the Datacenter edition override to 14393.594
    # without staging its en-US license.rtf folder, causing DISM /Set-Edition error 1168 (0x80070490) unless staged during conversion.
    EulaPayload = 'amd64_microsoft-windows-l..atacenter.resources_31bf3856ad364e35_10.0.14393.594_en-us_858e3a074a7128e2'
    MinAgentVersion = '1.62'
    Guest = @{
        Name = 'LAB-W16-02'
        Octet = 32
        SharedOctet = 182
        DcOctet = 10
        DcSharedOctet = 171
        WsusOctet = 20
        WsusSharedOctet = 172
        CPU = 2
        MemoryGB = 4
        OS = 'WS2016'
        Build = 14393
    }
}
