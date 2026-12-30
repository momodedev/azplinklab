@{
    Subscription = '95642268-5116-484d-9b88-7dfce8c20ce4'
    TenantId = '0e478cd4-3e52-496d-ac3a-419ca58ba7ac'
    ResourceGroup = 'rg-infra-winmig-apac-v-chengzhiz-poc'
    HostName = 'm2'
    Region = 'southeastasia'
    LabRoot = 'D:\CSC-ArcLab'
    StageRoot = 'D:\CSC-ArcLab\ext5-net'
    Domain = 'csc-lab.test'
    NetBIOS = 'CSCLAB'
    Switch = 'InternalNAT'
    LanPrefix = '192.168.0.0/24'
    Gateway = '192.168.0.1'
    DcName = 'LAB-DC01'
    DcIP = '192.168.0.171'
    WsusName = 'LAB-WSUS01'
    WsusIP = '192.168.0.172'
    WsusUrl = 'http://LAB-WSUS01.csc-lab.test:8530'
    MinAgentVersion = '1.62'
    PrivateLinkScope = '/subscriptions/95642268-5116-484d-9b88-7dfce8c20ce4/resourceGroups/rg-infra-winmig-apac-v-chengzhiz-poc/providers/Microsoft.HybridCompute/privateLinkScopes/fortazurearc'

    # Azure Arc ESU servers behind the simulated customer perimeter firewall (Hyper-V switch port ACLs on m2).
    Targets = @(
        @{ Name = 'LAB-W16-01'; IP = '192.168.0.181' }
        @{ Name = 'LAB-W16-02'; IP = '192.168.0.182' }
        @{ Name = 'LAB-W16-03'; IP = '192.168.0.183' }
    )
    # Infrastructure servers that must stay unrestricted (DNS forwarding, WSUS sync, ex1 lab).
    Unrestricted = @('LAB-DC01', 'LAB-WSUS01', 'LAB-DISCOVERY')

    # FQDN objects are resolved through the same resolver chain as the guests (lab DC) plus Azure DNS.
    Resolvers = @('192.168.0.171', '168.63.129.16')
    Refresh = @{
        TaskPath = '\CSC\'
        TaskName = 'CSC-Ext5Net-FqdnRefresh'
        IntervalMinutes = 5
        RetentionHours = 24
        MaxIpsPerFqdn = 32
    }
    GroupC = @{ DefaultMinutes = 120; MaxMinutes = 480 }
    # Higher weight wins. Every allow must outrank every deny; managed rules stay inside these bands.
    Weights = @{
        Deny = @(1, 99)
        Allow = @(100, 9999)
    }
    MaxRulesPerVm = 400

    # Microsoft Entra ID IPv4 ranges published for login.microsoftonline.com, login.windows.net and login.microsoft.com
    # (Microsoft 365 endpoint set ID 56, 'Common', required/Allow; part of the AzureActiveDirectory service tag).
    EntraRanges = @('20.20.32.0/19', '20.190.128.0/18', '20.231.128.0/19', '40.126.0.0/18')

    # Group B: Azure Arc Private Link endpoints (private DNS must resolve to these addresses; static, never FQDN-derived).
    PrivateEndpoints = @{
        'gbl.his.arc.azure.com' = '172.16.0.4'
        'sea.his.arc.azure.com' = '172.16.0.5'
        'southeastasia-ats.his.arc.azure.com' = '172.16.0.6'
        'agentserviceapi.guestconfiguration.azure.com' = '172.16.0.7'
        'southeastasia-gas.guestconfiguration.azure.com' = '172.16.0.8'
    }

    # Infrastructure (I) allow rules required inside the customer LAN.
    Infrastructure = @(
        @{ Id = 'I-LAN'; Remote = '192.168.0.0/24'; Purpose = 'Internal DNS (UDP/TCP 53), AD DS, Kerberos, WSUS 8530' }
        @{ Id = 'I-Broadcast'; Remote = '255.255.255.255/32'; Purpose = 'Limited broadcast' }
        @{ Id = 'I-Multicast'; Remote = '224.0.0.0/4'; Purpose = 'IPv4 link-local multicast' }
        @{ Id = 'I-IPv6-LinkLocal'; Remote = 'fe80::/10'; Purpose = 'IPv6 link-local' }
        @{ Id = 'I-IPv6-Multicast'; Remote = 'ff00::/8'; Purpose = 'IPv6 neighbor discovery / multicast' }
    )

    # ESU-only public allowlist. Group A = always open; Group C = controlled open (Maintenance step).
    Allowlist = @(
        @{ Id = 'A1'; Group = 'A'; Entry = 'login.windows.net'; Fqdns = @('login.windows.net'); Ports = @(443); Ranges = 'Entra'; Purpose = 'Microsoft Entra ID' }
        @{ Id = 'A2'; Group = 'A'; Entry = 'login.microsoftonline.com'; Fqdns = @('login.microsoftonline.com'); Ports = @(443); Ranges = 'Entra'; Purpose = 'Microsoft Entra ID' }
        @{ Id = 'A3'; Group = 'A'; Entry = '*.login.microsoft.com'; Fqdns = @('southeastasia.login.microsoft.com', 'login.microsoft.com'); Ports = @(443); Ranges = 'Entra'; Purpose = 'Regional Microsoft Entra ID token endpoint' }
        @{ Id = 'A4'; Group = 'A'; Entry = 'www.microsoft.com/pkiops/certs'; Fqdns = @('www.microsoft.com'); Ports = @(80, 443); Ranges = ''; Purpose = 'ESU intermediate certificate updates' }
        @{ Id = 'C1'; Group = 'C'; Entry = 'management.azure.com'; Fqdns = @('management.azure.com'); Ports = @(443); Ranges = ''; Purpose = 'Azure Resource Manager (onboard/offboard)' }
        @{ Id = 'C2'; Group = 'C'; Entry = 'download.microsoft.com'; Fqdns = @('download.microsoft.com'); Ports = @(443); Ranges = ''; Purpose = 'Agent download / auto-upgrade' }
    )

    Probes = @{
        Allowed = @(
            @{ Id = 'A-login.windows.net'; Host = 'login.windows.net'; Port = 443 }
            @{ Id = 'A-login.microsoftonline.com'; Host = 'login.microsoftonline.com'; Port = 443 }
            @{ Id = 'A-southeastasia.login.microsoft.com'; Host = 'southeastasia.login.microsoft.com'; Port = 443 }
            @{ Id = 'A-pkiops-80'; Host = 'www.microsoft.com'; Port = 80 }
            @{ Id = 'A-pkiops-443'; Host = 'www.microsoft.com'; Port = 443 }
            @{ Id = 'LAN-DC-DNS'; Host = '192.168.0.171'; Port = 53 }
            @{ Id = 'LAN-DC-LDAP'; Host = '192.168.0.171'; Port = 389 }
            @{ Id = 'LAN-WSUS-8530'; Host = 'LAB-WSUS01.csc-lab.test'; Port = 8530 }
        )
        GroupC = @(
            @{ Id = 'C-management.azure.com'; Host = 'management.azure.com'; Port = 443 }
            @{ Id = 'C-download.microsoft.com'; Host = 'download.microsoft.com'; Port = 443 }
        )
        Blocked = @(
            @{ Id = 'D-guestnotificationservice'; Host = 'guestnotificationservice.azure.com'; Port = 443 }
            @{ Id = 'X-public-his-bypass-PE'; Host = 'gbl.his.hybridcompute.trafficmanager.net'; Port = 443 }
            @{ Id = 'D-dls.microsoft.com'; Host = 'dls.microsoft.com'; Port = 443 }
            @{ Id = 'D-packages.microsoft.com'; Host = 'packages.microsoft.com'; Port = 443 }
            @{ Id = 'X-microsoft-update-bypass-WSUS'; Host = 'fe2.update.microsoft.com'; Port = 443 }
            @{ Id = 'X-ctldl.windowsupdate.com'; Host = 'ctldl.windowsupdate.com'; Port = 80 }
            @{ Id = 'X-internet-bing'; Host = 'www.bing.com'; Port = 443 }
            @{ Id = 'X-external-dns'; Host = '8.8.8.8'; Port = 53 }
        )
        Http = @(
            @{ Id = 'A-pkiops-cert-http'; Group = 'A'; Url = 'http://www.microsoft.com/pkiops/certs/Microsoft%20Azure%20RSA%20TLS%20Issuing%20CA%2003%20-%20xsign.crt' }
            @{ Id = 'A-entra-openid-https'; Group = 'A'; Url = 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration' }
            @{ Id = 'C-arm-metadata-https'; Group = 'C'; Url = 'https://management.azure.com/metadata/endpoints?api-version=2022-09-01' }
        )
        Unrestricted = @(
            @{ Id = 'U-internet-bing'; Host = 'www.bing.com'; Port = 443 }
            @{ Id = 'U-microsoft-update'; Host = 'fe2.update.microsoft.com'; Port = 443 }
        )
    }
}
