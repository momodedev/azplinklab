# Azure Migrate Lab Runbooks

This folder contains the scripts collected from the lab setup and troubleshooting conversation. Run each script only in the environment listed below.

## Existing scripts

- `setupsimlab.ps1` - Create or reconcile the dual-VNet lab, DNS Private Resolver, and optional Windows Server appliance VM. Run in Azure PowerShell with the required Az modules and a logged-in Azure context. It creates billable resources.
- `setrdpip.ps1` - Cloud Shell preflight: inspect the subscription, appliance VM, and Bastion host; prints the Mac-local tunnel command. It does not create resources.

## Extracted scripts

- `install-az-powershell-modules.ps1` - Run in PowerShell 7.2+ to install/import PSScriptAnalyzer and the Az modules used by the setup script. Add `-TrustPSGallery` only if you want PSGallery marked Trusted in the current user profile.
- `inspect-vm-image-policy.ps1` - Run in an authenticated PowerShell session with Az.Resources. Reads the policy assignment and definition that blocked the original Windows Server 2022 image request. Read-only.
- `deploy-bastion.ps1` - Run in Azure Portal Cloud Shell PowerShell. Creates a `/26` `AzureBastionSubnet` if missing, a Standard static public IP if missing, and a Standard Bastion with native tunneling if missing. Existing resources are retained. Bastion and its public IP incur ongoing charges. Use `-WhatIf` to preview PowerShell actions.
- `inspect-private-dns.ps1` - Run in Cloud Shell. Lists the four Azure Migrate private DNS zones, their A records, and VNet links. Read-only.
- `link-private-dns-vnets.ps1` - Run in Cloud Shell. Adds missing links from the existing private DNS zones to both the simulated on-prem and Azure Migrate VNets. It does not create DNS zones or records. Use `-WhatIf` to preview links.
- `test-appliance-endpoints.ps1` - Run inside the Windows appliance VM. Checks that all FQDNs in the downloaded DNS settings resolve to the expected private IP and that TCP 443 connects. A nonzero exit code indicates at least one failure.
- `connect-bastion-tunnel.sh` - Run on the Mac or other local workstation that will run Windows App, not in Cloud Shell. Requires Azure CLI locally and an authenticated Azure CLI context. Keeps the Bastion tunnel attached to the foreground terminal; Windows App connects to `127.0.0.1:53389` while the tunnel is running.

## Suggested workflow

1. Run `inspect-private-dns.ps1` in Cloud Shell and verify that expected A records exist.
2. Run `link-private-dns-vnets.ps1` in Cloud Shell if the DNS zones are missing links to the simulated on-prem VNet.
3. Run `test-appliance-endpoints.ps1` inside the appliance VM. All `DNSMatches` and `Tcp443Succeeded` values should be `True`.
4. For browser access, use Azure Portal > VM > Connect > Bastion.
5. For Windows App on a Mac, install Azure CLI using a supported method, authenticate locally, and run `connect-bastion-tunnel.sh`; then connect to `127.0.0.1:53389`.

The Azure Portal Cloud Shell cannot host a native-client tunnel for a local Windows App session because the tunnel's localhost endpoint would exist inside Cloud Shell rather than on the Mac.

## Technical pre-flight against the lab

`pre/` contains the RBAC-enhanced `Technical-Preflight.ps1` (see `pre/README.md` and `pre/RBAC-Migration-Guide.md`) and `pre/preflight.lab.json`, a config for this lab's `mp66` Azure Migrate project. The config covers the 17 required resource providers, westus2 vCPU headroom for the appliance VM, Azure Migrate RBAC (Decide/Plan with private endpoint, Execute, subscription role), and all 16 private endpoint FQDNs. Each FQDN is checked through Azure DNS from `azmpe-lab-sim-onprem-vnet`; the six names from `DnsSettings_mp66_*.txt` are also checked through the DNS Private Resolver inbound endpoint `10.30.2.4`. Requires PowerShell 7.

The two lab networks are split across two stages that use the same config:

1. **Control plane** (any host signed in to Azure, for example your workstation):

   ```powershell
   Connect-AzAccount
   cd pre
   pwsh ./Technical-Preflight.ps1 -ConfigPath ./preflight.lab.json -OutputDirectory ./out -Stage ControlPlane -FailOnWarning
   ```

2. **Network path** (a host in `snet-appliance`, normally the appliance VM; no Az modules or Azure sign-in needed). Install PowerShell 7 (for example the portable ZIP from the PowerShell GitHub release, verified against the published SHA-256), copy `Technical-Preflight.ps1` and `preflight.lab.json`, then run:

   ```powershell
   pwsh ./Technical-Preflight.ps1 -ConfigPath ./preflight.lab.json -OutputDirectory ./out -Stage Network -FailOnWarning
   ```

   If the appliance VM cannot start because of regional vCPU quota, a temporary Spot VM in `snet-appliance` works: it has the same NSG, NAT gateway, and VNet DNS, and Spot uses the low-priority quota. Delete the VM after testing.

Notes:

- Azure Migrate and Site Recovery names must use the `*.privatelink.*` form from **Download DNS settings**. The NIC-reported names (for example `...myw.hub.prod.migration.windowsazure.com`) have no public CNAME and return NXDOMAIN even inside the VNets.
- Reports include your object ID, UPN, tenant, and role inventory. `pre/.gitignore` excludes `out/`; don't commit reports to this public repository.
- Exit code 1 with `-FailOnWarning` is expected while the lab has real findings, for example zero `Total Regional vCPUs` headroom or a private endpoint without an A record. Read the FAIL/WARN rows rather than only the exit code.
