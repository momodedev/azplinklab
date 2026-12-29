# CSC nested Arc, Windows Server 2016 ESU and WSUS lab

This is a test environment, not an ESU purchase or a production deployment. The
[CSC design](https://microsoftapc-my.sharepoint.com/:w:/g/personal/v-chengzhiz_microsoft_com/cQpOMLJW5m39SZNIHFdf6CpOEgUDxeHG69xdALHxDTz1u3n0Hw)
separates Arc registration, ESU licensing and WSUS update delivery. The scripts
do not activate ESUs, grant RBAC, create update schedules, open inbound management
ports, replace the host NAT, or rebuild existing VMs.

## Actual placement

[ArcLab.psd1](./ArcLab.psd1) pins Contoso (`MngEnvMCAP400868.onmicrosoft.com`),
subscription `95642268-5116-484d-9b88-7dfce8c20ce4`, resource group
`rg-infra-winmig-apac-v-chengzhiz-poc`, and `m2` in Southeast Asia. The existing
Standard-security D32s_v6 host runs Server **2019**, not the diagram's 2022.
The lab reuses `InternalNAT` (`192.168.0.1/24`) alongside [ex1](../ex1/README.md).
It avoids the host DHCP pool `.50`-`.100`. This is **not** a separate security
boundary. On a host without NAT the plan uses the diagram's `LAB-NAT` switch
and `CSC-LAB-NAT` (`10.77.0.1/24`). Unknown or multiple NATs stop deployment.

| Guest | Role / OS | vCPU / GiB | IP on m2 | Diagram IP |
|---|---|---|---|---|
| LAB-DC01 | AD DS, DNS, GPMC / 2022 | 2 / 4 | 192.168.0.171 | 10.77.0.10 |
| LAB-WSUS01 | WSUS + WID / 2022 | 4 / 8 | 192.168.0.172 | 10.77.0.20 |
| LAB-W16-01 | manual pilot / 2016 | 2 / 4 | 192.168.0.181 | 10.77.0.31 |
| LAB-W16-02 | GPO pilot / 2016 | 2 / 4 | 192.168.0.182 | 10.77.0.32 |
| LAB-W16-03 | excluded from Arc / 2016 | 2 / 4 | 192.168.0.183 | 10.77.0.33 |

Each Gen2 VM has a dynamic 80 GiB system VHDX. WSUS also gets a dynamic
120 GiB data VHDX (`D:\WSUS` inside the guest). Monitor physical free space
on m2 as disks grow. Use only approved nonproduction Microsoft evaluation
media; the evaluations expire after 180 days and require internet activation
within 10 days. The media step reuses matching ISOs from `D:\ISO` or downloads
from the [2022](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2022)
and [2016](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2016)
Evaluation Centers and checks SHA-256 before use.

## Workstation: Windows PowerShell 5.1 and signed-in Azure CLI

Run from this directory. Use `-AzureCli <path-to-az.cmd>` when not on PATH.
Access requires VM read/Run Command (start permission only for `-StartHost`).
`Inventory` reports VM and provider state. `Microsoft.HybridCompute`,
`Microsoft.GuestConfiguration` and `Microsoft.HybridConnectivity` must be
registered by an authorized subscription administrator before onboarding.

```powershell
az login --tenant MngEnvMCAP400868.onmicrosoft.com --output none
.\Invoke-ArcLabRemote.ps1 -Step Inventory
# Only if approved and deallocated (compute charges):
.\Invoke-ArcLabRemote.ps1 -Step Inventory -StartHost
.\Invoke-ArcLabRemote.ps1 -Step Preflight
.\Invoke-ArcLabRemote.ps1 -Step Media
.\Invoke-ArcLabRemote.ps1 -Step Guests
.\Invoke-ArcLabRemote.ps1 -Step Domain
.\Invoke-ArcLabRemote.ps1 -Step Wsus
.\Invoke-ArcLabRemote.ps1 -Step Sync
.\Invoke-ArcLabRemote.ps1 -Step Baseline
.\Invoke-ArcLabRemote.ps1 -Step Scan
.\Invoke-ArcLabRemote.ps1 -Step Negative
.\Invoke-ArcLabRemote.ps1 -Step Private
.\Invoke-ArcLabRemote.ps1 -Step PrivateFailure
.\Invoke-ArcLabRemote.ps1 -Step Agent
.\Invoke-ArcLabRemote.ps1 -Step Stage
.\Invoke-ArcLabRemote.ps1 -Step Report
```

Run one step at a time. Azure Action Run Command has a 90-minute limit and
returns the last 4 KiB. Stop on failures, inspect `Report` and the JSON files
on m2, and resolve the cause before retrying. `Guests` resumes owned VMs;
an orphaned build directory requires review, not automatic deletion. `Domain`
reboots only newly promoted/joined guests. `Stage` copies the host toolkit to
`D:\CSC-ArcLab\ex2-arc`. Locally on m2, use an elevated Windows PowerShell
5.1 console and `.\Invoke-ArcLab.ps1 -Step <step>` instead of the remote
wrapper. Do not run the component scripts by themselves.

The lab forest is `csc-lab.test` (`CSCLAB`), with DNS forwarded to Azure DNS.
Lab-only random credentials are generated on m2 and machine-DPAPI protected
under `D:\CSC-ArcLab\secrets`; protect the whole host, its administrators,
backups and Run Command rights. No secret travels in the Run Command scripts.
The two pilots join `OU=Arc-Pilot,OU=CSC-LAB`. The client GPO sets both
WSUS URLs to `http://LAB-WSUS01.csc-lab.test:8530`, `UseWUServer=1`,
notify before download/install and no restart with logged-on users. WSUS
on the server uses Microsoft Update, English, Server 2016 Security and
Critical updates, with binaries on demand. `Wsus` starts synchronization;
repeat `Sync` until it reports **PASS**. Metadata alone is not proof of
content delivery. `Baseline` must precede Arc: the first policy snapshot
is preserved for comparison. `Scan` runs a managed-server search on both
clients; use `Sync` again to see WSUS client reports.

## Add LAB-W16-03 without Azure Arc

On an existing lab with the DC and WSUS running, use `-ExcludedOnly` to
target just LAB-W16-03 without reconfiguring the other guests or forest.
Run each command separately from the workstation and stop on failure.

```powershell
.\Invoke-ArcLabRemote.ps1 -Step Preflight -ExcludedOnly
.\Invoke-ArcLabRemote.ps1 -Step Guests -ExcludedOnly
.\Invoke-ArcLabRemote.ps1 -Step Domain -ExcludedOnly
.\Invoke-ArcLabRemote.ps1 -Step Baseline -ExcludedOnly
.\Invoke-ArcLabRemote.ps1 -Step Scan -ExcludedOnly
.\Invoke-ArcLabRemote.ps1 -Step Sync
```

`Domain` checks the existing `Arc-Excluded` OU and its policies before
joining. Only the default domain and lab WSUS policies are expected.
`Baseline` refreshes computer policy and checks for the Arc agent, service,
onboarding policy and scheduled task. `Scan` detects updates without installing
them. Check `Sync` for a recent successful report from `lab-w16-03.csc-lab.test`.
Do not use `Wave` to provision the VM: that step starts Arc rollout.

## Convert evaluation guests to Datacenter (ESU eligibility)

Arc reports Server 2016 **Evaluation** as ESU `Ineligible`
(`azcmagent show`: `OSNotEligible`, `InvalidProductType`; ARM `productType` 80).
`Edition` targets only the two Arc member servers below. On an eligible
evaluation image it changes the edition to Windows Server 2016 Datacenter with
[DISM /Set-Edition](https://learn.microsoft.com/windows-server/get-started/upgrade-conversion-options)
and the public [KMS client setup key](https://learn.microsoft.com/windows-server/get-started/kms-client-activation-keys)
(`EditionKey` in `ArcLab.psd1`). This is **not Windows activation**. Confirm
license rights, Microsoft license terms (`/AcceptEula`) and a reboot window
before converting. Run it one guest at a time:

```powershell
.\Invoke-ArcLabRemote.ps1 -Step Edition -GuestName LAB-W16-01
.\Invoke-ArcLabRemote.ps1 -Step Edition -GuestName LAB-W16-03
```

The step refuses pending servicing and checks the DISM target before conversion.
On the 14393.693 refresh image, missing Datacenter license text caused DISM
error 1168 (`ThreadSkuInstallEula`, `0x80070490`) after package changes.
The script now stops before that operation. Service the image through supported
Windows servicing or use licensed installation media. Do not edit WinSxS.

Conversion creates a `CSC pre-edition <UTC time>` Hyper-V checkpoint, runs
DISM, restarts, then verifies SKU 8, the KMS client key, domain trust and Arc.
If DISM fails or the host stops during conversion, inspect the guest and the
specific rollback checkpoint before restarting. Restoring a checkpoint loses
subsequent changes. Retire it after validation according to lab policy.

On an already converted guest the step only verifies, with no restart or key
change. `PASS` confirms edition and health checks, **not activation**. Check
`slmgr.vbs /xpr` for activation. The public key needs an authorized volume
activation service. Never put private product keys in the toolkit. `PENDING`
means the agent did not report `Inactive` or `Active` for ESU. Check the
machine's eligibility separately in Azure. The step does not assign ESU licenses.

## Activate Windows privately on m2

After conversion, use **elevated Windows PowerShell on m2**, not Azure Run
Command or the workstation. Use only the Windows Server 2016 Datacenter retail
license assigned to each VM. Run one command at a time:

```powershell
Set-Location D:\CSC-ArcLab\ex2-arc
.\Invoke-ArcLab.ps1 -Step Activate -GuestName LAB-W16-01
.\Invoke-ArcLab.ps1 -Step Activate -GuestName LAB-W16-03
```

`Activate` checks Windows licensing before prompting and again before making
changes. It skips licensed guests. Enter one assigned key at the masked prompt
(blank cancels), never in the command line, chat or configuration. PowerShell
Direct passes the secure input to the named guest. The Windows licensing
provider installs the key **in place of the current key** and activates Windows
online. The toolkit does not save the private key or link an ESU license.

Look for `LicenseStatus=1 (Licensed)` on both guests. If activation fails, the
installed key may already have changed. Check the reported error and Windows
Software Protection events before retrying. Do not cycle through keys.

## Guest access on m2

In **elevated Windows PowerShell on m2**, not on the workstation, select one
guest at a time. `Console` opens PowerShell Direct without displaying the stored
password. Use `Exit-PSSession` to return to m2.

```powershell
Set-Location D:\CSC-ArcLab\ex2-arc
.\Invoke-ArcLab.ps1 -Step Console -GuestName LAB-W16-01
```

For graphical login open Hyper-V Manager > Connect. First choose a different
password for each guest locally on m2 with the commands below. Each prompts
twice (14+ characters, subject to Windows policy), updates only that account
and the protected host copy, then checks a fresh login. No passwords are
changed merely by staging the scripts. Do not change them independently in
the guest; that would leave the deployment credentials out of sync.

```powershell
.\Invoke-ArcLab.ps1 -Step ChangePassword -GuestName LAB-W16-01
.\Invoke-ArcLab.ps1 -Step ChangePassword -GuestName LAB-W16-02
.\Invoke-ArcLab.ps1 -Step ChangePassword -GuestName LAB-W16-03
.\Invoke-ArcLab.ps1 -Step ChangePassword -GuestName LAB-WSUS01
.\Invoke-ArcLab.ps1 -Step ChangePassword -GuestName LAB-DC01
```

Use `.\Administrator` on member servers, and `CSCLAB\Administrator` on
LAB-DC01. The last command changes the lab **domain** Administrator, not the
DSRM password. Respect the domain minimum password age. If a password update
is interrupted, stop and verify the account before retrying; encrypted
`.pending` or `.previous` files are retained in the protected secrets folder
for the operator to reconcile. Never send credentials or sign-in codes in chat.

## Verified run on m2 (2026-12-24 UTC)

- All four required guests were running. AD, DNS, member secure channels,
  scoped WSUS policy and connectivity passed. The original four ex1 machines
  were left in place.
- WSUS synchronized **162** updates. Both clients reported `Succeeded`.
  The initial `WsusSetup PENDING` records the asynchronous start; the later
  `Sync PASS` confirms completion. Neither client was offered an approved
  update in the first managed scan. A patch installation is still untested.
- The pilot resolved all five expected Arc DNS names and reached TCP 443.
  N01, N02 and N03 showed failure during the temporary guest restriction
  and recovery after removal.
- LAB-W16-01: `Pilot PASS` at 08:09 UTC, `Verify PASS` at 08:23 and
  `Cloud PASS` at 08:27. Agent `1.71.03627.3635` was Connected through
  `fortazurearc`, without WSUS policy drift or direct maintenance assignments.
  ARM reported `Ineligible` and `NotAssigned` for ESU on Datacenter Evaluation
  (N05). This is not an ESU activation.
- LAB-W16-02 was **not** Arc-registered. Its GPO onboarding requires the
  dedicated lab identity. The optional wave and N04 were not run.

## Verified addition on m2 (2026-12-25 UTC)

- LAB-W16-03 booted Server 2016 Datacenter Evaluation (14393) with Secure
  Boot and a healthy Hyper-V heartbeat. After restart, the static address,
  DNS registration, domain trust and placement in `Arc-Excluded` passed.
- WSUS received a successful report at 08:08 UTC. The managed scan returned
  zero applicable updates; no updates were installed.
- The repeat baseline at 08:13 UTC found no Arc agent, service, onboarding
  task or applied onboarding GPO. The Azure resource group had no registration
  for this guest. Windows evaluation activation was left to the operator;
  the initial activation grace period was approximately 10 days at deployment.

## Verified edition conversion on m2 (2026-12-29 UTC)

- `Edition PASS` for LAB-W16-03 at 02:35 UTC and LAB-W16-01 at 02:42 UTC;
  DISM exit 3010, "The operation completed successfully". Both now report
  Windows Server 2016 Datacenter, SKU 8, build 14393.693, with `WLMS` removed,
  `DISM /ScanHealth` clean, and the domain trust and WSUS policy intact.
- Windows is **not activated**: `Volume:GVLK`, license status 5
  (Notification). No KMS host was configured or discovered in lab DNS.
- ARM reports `productType` 8, `serverType` Datacenter and ESU `Eligible`;
  `azcmagent show` reports ESU `Inactive`. No ESU license was linked.
- Earlier attempts failed with 1168 and were rolled back. The successful lab
  runs temporarily staged Datacenter license text in WinSxS. This nonstandard
  workaround was removed from the toolkit; the preflight now blocks the
  incomplete evaluation image. Checkpoints `CSC pre-edition 2026-12-28 1318 UTC` (LAB-W16-01) and
  `CSC pre-edition 2026-12-29 0231 UTC` (LAB-W16-03) are kept for rollback.
  LAB-W16-02 remains Evaluation.

## Experiments

- `Negative` (N03) tests WSUS TCP 8530 before, during and after a temporary
  outbound block **only on LAB-W16-01**. `Private` checks real HIS and guest
  configuration names against the `fortazurearc` endpoint NIC addresses and
  TCP 443. The existing scope and private zones are not modified. `PrivateFailure`
  runs N01 (Entra TCP failure with private HIS still reachable) and N02 (pilot-only
  DNS failure). The temporary rule and NRPT entry are removed in `finally`.
  Do not interrupt these steps. If interrupted inspect only the `CSC temporary`
  rules and `CSC pilot DNS experiment` NRPT entry on the pilot. This does not
  simulate an entire production allowlist or verify a failed token issuance.
- `Agent` installs the signed Microsoft agent **only** on the manual pilot
  and checks version and connectivity. For a separately approved public-only
  environment, clear both private settings before onboarding, ensure ordinary
  public DNS resolution, and skip both private steps. Private Link does not
  replace public Entra/ARM egress or Microsoft Update. See
  [agent network requirements](https://learn.microsoft.com/azure/azure-arc/servers/network-requirements).
- Manual registration and GPO deployment require an interactive administrator
  on m2. First complete the Microsoft sign-in shown by `Pilot`; confirm the
  correct subscription, group and connected machine in Azure before `Gpo`.
  Use an approved, short-lived dedicated lab service principal with the
  **Azure Connected Machine Onboarding** role scoped to the target resource
  group and any required permission on the existing private scope. Never use a
  production credential or paste the secret into chat, a command line or a file.

```powershell
Set-Location D:\CSC-ArcLab\ex2-arc
.\Invoke-ArcLab.ps1 -Step Pilot
# On the workstation run Verify and Cloud with -PilotOnly before expanding scope.
$id = Read-Host 'Lab onboarding application (client) ID'
.\Invoke-ArcLab.ps1 -Step Gpo -ClientId $id -OnboardingSecret (Read-Host 'Short-lived secret' -AsSecureString)
```

The DC downloads the hash-pinned [Microsoft GPO package 1.0.11](https://github.com/Azure/ArcEnabledServersGroupPolicy/releases/tag/1.0.11)
and verifies the agent MSI signature. Its encrypted SMB deployment share
`\\LAB-DC01\ArcOnboarding` permits only administrators and the targeted
computer(s). The onboarding GPO is linked only to the pilot OU and filtered
to the second pilot. Allow policy replication and task execution; **PENDING**
is not proof of registration. Review partial deployments before retrying.

For the optional wave include `-IncludeWave` from `Guests` through `Baseline`.
After `Gpo`, run `Exclude -IncludeWave` (N04) before `Wave -IncludeWave`.
The third guest starts in `Arc-Excluded` and moves to `Arc-Wave1` only with
`Wave`. Add `-IncludeWave` to `Verify` and `Cloud` only after that rollout.

```powershell
# Workstation
.\Invoke-ArcLabRemote.ps1 -Step Verify
.\Invoke-ArcLabRemote.ps1 -Step Cloud
.\Invoke-ArcLabRemote.ps1 -Step DisableGpo
```

`Verify` compares effective WSUS settings, checks the applied GPO and
`azcmagent check/show`, including resource identity and agent >=1.62.
`Cloud` reads ARM machine state, ESU profile (N05), scope, patch mode and
direct maintenance assignments; separately review dynamic Update Manager
scopes in the portal. After success disable the GPO/share and have the identity
owner revoke or rotate the short-lived credential. No Azure Update Manager
schedule is created.

For the installation test (P13), a WSUS administrator must first review and
approve one applicable test KB in WSUS and confirm content download. Only then
run `.\Invoke-ArcLabRemote.ps1 -Step Install -ApprovedKB KBnnnnnnn` using
the actual KB. This only installs one assigned update on LAB-W16-01 using
Windows Update Agent's managed-server search. It records update ID, title,
download/install result and reboot requirement. It does not reboot the guest.
Resolve pending reboot and servicing-stack requirements before retesting.
For interactive review on m2, run `.\Invoke-ArcLab.ps1 -Step WsusConsole`,
then `Get-WsusUpdate -Approval Unapproved -Status Needed | Select-Object -First 15 -ExpandProperty Update | Select-Object Title,KnowledgebaseArticles`
inside the WSUS guest and `Exit-PSSession` when finished. Empty results before
the first client reports do not imply compliance.

`Report` displays recent outcomes. Full timestamped per-server results are
under `D:\CSC-ArcLab\evidence`; `Cloud` writes local `evidence` files.
Review failures and pending checks separately. Run local logic tests with
`Invoke-Pester .\ArcLab.Tests.ps1`. They do not substitute for the Azure runs.

**ESU boundary:** [Microsoft's requirements](https://learn.microsoft.com/azure/azure-arc/servers/prepare-extended-security-updates)
distinguish agent readiness, Arc connectivity, eligibility and an active paid
license. Server 2016 support ends January 12, 2027. Billing starts January 13,
2027. Evaluation media and a normal update do not prove ESU entitlement.
Verify licensing, core counts, applicable coverage and cost approval separately.
