# CSC Lab Exercise 3 (`arc\ex3-arc`) — Enable Azure Arc & ESU Eligibility on `LAB-W16-02`

This self-contained toolkit in `arc\ex3-arc` prepares, converts, onboards, and validates nested Hyper-V guest **`LAB-W16-02`** on Azure VM **`m2`** (`rg-infra-winmig-apac-v-chengzhiz-poc`, subscription `95642268-5116-484d-9b88-7dfce8c20ce4`, Southeast Asia):

1. **Pre-conversion & network preflight (`Preflight`)** — Verifies `m2` host identity, `InternalNAT` (`192.168.0.182`), AD domain trust (`csc-lab.test`), WSUS GPO (`http://LAB-WSUS01.csc-lab.test:8530`), Azure Arc Private Link Scope (`fortazurearc`, `172.16.0.4`–`172.16.0.8`) DNS/TCP 443 connectivity, and nested IMDS isolation.
2. **Evaluation-to-Datacenter conversion (`Edition`)** — Creates a Hyper-V rollback checkpoint (`CSC pre-edition <UTC>`), converts `LAB-W16-02` from `ServerDatacenterEval` (SKU `80`, which Azure Arc flags `OSNotEligible` / `InvalidProductType`) to **`Windows Server 2016 Datacenter`** (SKU `8`) using Microsoft's public [KMS client setup key](https://learn.microsoft.com/en-us/windows-server/get-started/kms-client-activation-keys) (`CB7KF-BWN84-R7R2Y-793K2-8XDDG`), handles the `14393.693` refresh-media EULA staging cleanly, reboots, and verifies `DISM /ScanHealth`, removal of `WLMS`, domain trust, and zero WSUS drift.
3. **Azure Arc agent & Private Link onboarding (`Agent` / `Connect`)** — Installs the Microsoft-signed Azure Connected Machine Agent (`>= 1.62`), runs `azcmagent check --location southeastasia --enable-pls-check`, and connects `LAB-W16-02` to Private Link Scope `fortazurearc` using a short-lived ARM access token delivered via encrypted Azure Managed Run Command `protectedParameters` and a restricted-ACL temporary config file (never placed on command lines, logs, or source control).
4. **End-to-end guest, WSUS, and ARM ESU verification (`Verify`, `Scan`, `Cloud`)** — Confirms `Connected` agent status, all four Arc services running, WSUS update scanning and reporting to `LAB-WSUS01`, local `azcmagent show` ESU status `Inactive`, and Azure Resource Manager `esuEligibility = Eligible`, `serverType = Datacenter`, `productType = 8`, `licenseAssignmentState = NotAssigned` (no paid ESU license is linked or consumed).

## Files

| File | Purpose |
|---|---|
| `Ex3Arc.psd1` | Pinning configuration for subscription, tenant, RG, `m2`, `LAB-W16-02`, Private Link DNS, tags, and public GVLK |
| `Ex3Arc.psm1` | Reusable validation, edition/onboarding decision logic, ESU checks, evidence helpers, and private activation block |
| `Invoke-Ex3ArcRemote.ps1` | Workstation runner using Azure CLI, Run Command, Managed Run Command `protectedParameters`, and ARM verification |
| `Invoke-Ex3ArcHost.ps1` | Host orchestrator on `m2` (`D:\CSC-ArcLab\ex3-arc`) |
| `Set-Ex3Edition.ps1` | Guarded checkpoint + `DISM /Set-Edition:ServerDatacenter` + health/trust/WSUS verification |
| `Connect-Ex3Arc.ps1` | Authenticode-verified `azcmagent` install, Private Link validation, and secure Arc onboarding |
| `Test-Ex3Arc.ps1` | `Preflight`, post-onboarding `Verify`, and WSUS `Scan` checks |
| `Ex3Arc.Tests.ps1` | Pester unit tests |

## Workstation Execution

From Windows PowerShell 5.1 with an authenticated Azure CLI session in tenant `MngEnvMCAP400868.onmicrosoft.com`:

```powershell
Set-Location C:\Users\v-chengzhiz\Documents\GitHub\azplinklab\arc\ex3-arc
Invoke-Pester .\Ex3Arc.Tests.ps1

.\Invoke-Ex3ArcRemote.ps1 -Step Inventory
.\Invoke-Ex3ArcRemote.ps1 -Step Preflight
.\Invoke-Ex3ArcRemote.ps1 -Step Edition
.\Invoke-Ex3ArcRemote.ps1 -Step Agent
.\Invoke-Ex3ArcRemote.ps1 -Step Connect
.\Invoke-Ex3ArcRemote.ps1 -Step Verify
.\Invoke-Ex3ArcRemote.ps1 -Step Scan
.\Invoke-Ex3ArcRemote.ps1 -Step Cloud
.\Invoke-Ex3ArcRemote.ps1 -Step Stage
.\Invoke-Ex3ArcRemote.ps1 -Step Report
```

Pass `-AzureCli <path-to-az.cmd>` if Azure CLI is not on `PATH`.

## Optional Interactive Operations on `m2`

After `-Step Stage`, interactive operations are available in elevated Windows PowerShell on `m2` (`D:\CSC-ArcLab\ex3-arc`):

```powershell
Set-Location D:\CSC-ArcLab\ex3-arc

# Open PowerShell Direct session into LAB-W16-02
.\Invoke-Ex3ArcHost.ps1 -Step Console

# Privately enter an authorized Windows Server 2016 Datacenter retail key (never saved to disk/logs)
.\Invoke-Ex3ArcHost.ps1 -Step Activate

# Alternative interactive Arc onboarding on m2 via device code or Service Principal
.\Invoke-Ex3ArcHost.ps1 -Step Connect -UseDeviceCode
```

## Rollback & Checkpoint Management

`Edition` creates a Hyper-V checkpoint named `CSC pre-edition <UTC>` on `LAB-W16-02` before running `DISM /Set-Edition`.
- **Important:** Do not restore a pre-Arc checkpoint after `LAB-W16-02` has connected to Azure Arc without first disconnecting or cleaning up the Arc machine resource, because rolling back disk state discards the local Arc managed identity certificate.
- Once validation is complete and rollback is no longer needed, merge the checkpoint on `m2`:
  ```powershell
  Get-VMSnapshot -VMName LAB-W16-02 | Where-Object Name -like 'CSC pre-edition*' | Remove-VMSnapshot
  ```

## Verified Run on `m2` (2026-12-29 UTC)

- **`Preflight` PASS** (`2026-12-29T03:43:51Z`): Verified `LAB-W16-02` (`192.168.0.182`) in `OU=Arc-Pilot,OU=CSC-LAB,DC=csc-lab,DC=test`, domain trust healthy, WSUS GPO applied (`http://LAB-WSUS01.csc-lab.test:8530`), all 5 Private Link DNS endpoints (`172.16.0.4`–`172.16.0.8`) and TCP 443 reachable, and nested IMDS isolated.
- **`Edition` PASS** (`2026-12-29T03:49:16Z`): Created rollback checkpoint `CSC pre-edition 2026-12-29 034439 UTC`, converted `ServerDatacenterEval` (`SKU 80`) to **`Windows Server 2016 Datacenter`** (`ServerDatacenter`, `SKU 8`, build `14393.693`, `Volume:GVLK`), verified temporary WinSxS EULA cleanup, `WLMS` service removed, and `DISM /Cleanup-Image /ScanHealth` reported `No component store corruption detected.` Windows remains in `Notification` mode (`LicenseStatus=5`) until KMS or private retail activation.
- **`Agent` PASS** (`2026-12-29T03:54:08Z`): Installed Microsoft-signed Azure Connected Machine Agent **`1.71.03627.3635`** and verified `azcmagent check --location southeastasia --enable-pls-check`.
- **`Connect` PASS** (`2026-12-29T03:59:35Z`): Onboarded `LAB-W16-02` to `/subscriptions/95642268-5116-484d-9b88-7dfce8c20ce4/resourceGroups/rg-infra-winmig-apac-v-chengzhiz-poc/providers/Microsoft.HybridCompute/machines/LAB-W16-02` through Private Link Scope `fortazurearc` with CSC tags using BOM-free UTF-8 config and encrypted Managed Run Command `protectedParameters`. Local `azcmagent show` immediately reported `Extended Security Updates -> Status: Inactive` (no `OSNotEligible`).
- **`Verify`, `Scan`, and `Cloud` PASS** (`2026-12-29T04:01:12Z` – `04:03:10Z`): Confirmed all four Arc services (`himds`, `arcproxy`, `extensionservice`, `gcarcservice`) running, zero WSUS policy drift, WSUS scan and reporting to `LAB-WSUS01` succeeding, and Azure Resource Manager reporting `status = Connected`, `osSku = Windows Server 2016 Datacenter`, `productType = 8`, `esuEligibility = Eligible`, `serverType = Datacenter`, and `licenseAssignmentState = NotAssigned`.

