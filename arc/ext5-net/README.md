# CSC Lab Exercise 5 (`arc\ext5-net`) — ESU-only Firewall Allowlist for Azure Arc via Private Link

This toolkit deploys the **ESU-only outbound allowlist** defined in *CSC_Azure_Arc_Private_Link_ESU_連線需求.docx* to the existing lab on Azure VM **`m2`** (`rg-infra-winmig-apac-v-chengzhiz-poc`, subscription `95642268-5116-484d-9b88-7dfce8c20ce4`, Southeast Asia). The Hyper-V host `m2` plays the **customer perimeter firewall** for the three Arc-enabled Windows Server 2016 Datacenter ESU servers `LAB-W16-01/02/03`. The endpoint set follows Microsoft Learn: [Connected Machine agent network requirements — ESU only](https://learn.microsoft.com/en-us/azure/azure-arc/servers/network-requirements?tabs=azure-cloud#subset-of-endpoints-for-esu-only).

```
 LAB-W16-01/02/03 (192.168.0.181-183)          m2 = simulated customer firewall                Azure
 ┌───────────────────────────┐   vNIC   ┌──────────────────────────────────────┐   ┌──────────────────────────────┐
 │ Arc agent 1.71 (ESU only) │──port──▶│ Hyper-V switch "InternalNAT"          │   │ Private Endpoints (fortazurearc)│
 │ WSUS client → LAB-WSUS01  │   ACL    │  extended port ACLs (per VM, stateless│──▶│ 172.16.0.4-8 : TCP 443  (B)   │
 └───────────────────────────┘          │  outbound, weight-ordered)            │   ├──────────────────────────────┤
 LAB-DC01 / LAB-WSUS01 / LAB-DISCOVERY  │ WinNAT 192.168.0.0/24 → 172.16.1.4    │──▶│ Entra ID ranges : TCP 443 (A) │
   (no ACLs = unrestricted)             │ Scheduled task: FQDN-object refresh   │──▶│ www.microsoft.com 80/443 (A)  │
                                        └──────────────────────────────────────┘ ┄▶│ management / download (C, opt)│
                                                                                    └──────────────────────────────┘
```

## Why Hyper-V extended port ACLs (not Windows Defender Firewall on `m2`)

Both mechanisms were probed on `m2` before building this toolkit (all probes self-reverted):

| Mechanism on `m2` | Filters guest traffic forwarded by WinNAT? | Port granularity |
|---|---|---|
| Windows Defender Firewall outbound/inbound rules on `m2` | **No** — a block rule on `m2` had no effect on guest traffic leaving through WinNAT (guest still reached the target) | — |
| `Add-VMNetworkAdapterExtendedAcl` (Hyper-V virtual switch extended port ACL) | **Yes** — enforced on the guest's switch port before WinNAT | IP/prefix + port + protocol, `Allow`/`Deny`, weight priority |

The extended ACL behaves like a perimeter rule base: highest **weight** wins, unset fields read back as `ANY`, rules persist in the VM configuration, and PowerShell Direct (VMBus) management traffic is not affected. Stateless **outbound** rules only are used; return traffic is permitted by default and WinNAT has no inbound static mappings.

## Allowlist (ESU-only mode) → rule mapping

| Group | Requirement | Destination | Port | Implemented as |
|---|---|---|---|---|
| **A** (always) | `login.windows.net`, `login.microsoftonline.com`, `*.login.microsoft.com` | Microsoft Entra ID | TCP 443 | Published Entra ranges `20.20.32.0/19`, `20.190.128.0/18`, `20.231.128.0/19`, `40.126.0.0/18` (M365 endpoint set 56 / service tag `AzureActiveDirectory`) + `/32` for any resolved address outside them |
| **A** (always) | `www.microsoft.com/pkiops/certs` | ESU intermediate certificates | TCP 80 + 443 | FQDN object `www.microsoft.com` (all addresses seen via lab DNS **and** Azure DNS) |
| **B** (always, private) | `gbl.his` / `sea.his` / `southeastasia-ats.his` `.arc.azure.com`, `agentserviceapi` / `southeastasia-gas` `.guestconfiguration.azure.com` | Private Endpoints of Private Link Scope `fortazurearc` | TCP 443 | Static `/32` rules `172.16.0.4`–`172.16.0.8` (never derived from public DNS, so the agent **cannot** bypass Private Link) |
| **C** (controlled) | `management.azure.com`, `download.microsoft.com` | ARM (onboard/offboard), agent download/upgrade | TCP 443 | FQDN objects, **closed by default**; opened only by `-Step Maintenance -GroupC Open` for 15–480 min and auto-closed on expiry |
| I (LAN) | DNS, AD DS, Kerberos, WSUS 8530 | `192.168.0.0/24`, broadcast, multicast, IPv6 link-local/ND | any | Infrastructure allows |
| Z | everything else | `0.0.0.0/0`, `::/0` | any | Deny (weights 1–99, below all allows 100–9999) |

Scope: rules are applied only to `LAB-W16-01/02/03`. `LAB-DC01` (DNS forwarding), `LAB-WSUS01` (upstream sync) and `LAB-DISCOVERY` stay unrestricted and are verified to have zero ACLs.

**FQDN objects**: like a next-generation firewall, `m2` resolves every FQDN through both resolvers (lab DC `192.168.0.171` → same answer the guests get, and Azure DNS `168.63.129.16`), keeps every observed address for 24 h (max 32 per FQDN) and reconciles the ACLs every 5 minutes through scheduled task `\CSC\CSC-Ext5Net-FqdnRefresh` (SYSTEM, at startup + every 5 min). The reconciler adds allows before removals, removes deny rules first on rollback, never touches rules it does not own, and asserts actual == desired after every change.

## Files

| File | Purpose |
|---|---|
| `Ext5Net.psd1` | Allowlist, Private Endpoint IPs, Entra ranges, targets, weights, refresh settings and probe matrix |
| `Ext5Net.psm1` | Pure logic: CIDR/containment, FQDN cache, rule plan, ACL diff/weight allocation, probe expectations, `azcmagent check` parser, guest probe block, evidence |
| `Invoke-Ext5NetRemote.ps1` | Workstation runner (Azure CLI Run Command to `m2`) and ARM `Cloud` verification |
| `Invoke-Ext5NetHost.ps1` | Host orchestrator on `m2` (`D:\CSC-ArcLab\ext5-net`): Plan/Deploy/Maintenance/Refresh/Rollback/Report/Stage, state, lock, scheduled task |
| `Test-Ext5Net.ps1` | `Preflight` (baseline) and `Verify` (enforced) end-to-end checks |
| `Ext5Net.Tests.ps1` | Pester 3.4 unit tests (19) |

## Workstation Execution

From Windows PowerShell 5.1 with Azure CLI signed in to tenant Contoso (`MngEnvMCAP400868.onmicrosoft.com`):

```powershell
Set-Location C:\Users\v-chengzhiz\Documents\GitHub\azplinklab\arc\ext5-net
Invoke-Pester .\Ext5Net.Tests.ps1

.\Invoke-Ext5NetRemote.ps1 -Step Preflight     # baseline: all 26 probes reachable, agent Connected, ESU Active, PE DNS/TCP ok
.\Invoke-Ext5NetRemote.ps1 -Step Plan          # dry run: rule table + per-VM diff
.\Invoke-Ext5NetRemote.ps1 -Step Deploy        # apply ACLs, stage toolkit, register refresh task, smoke test (idempotent)
.\Invoke-Ext5NetRemote.ps1 -Step Verify        # full matrix + azcmagent check + heartbeat + WSUS scan + unrestricted VMs
.\Invoke-Ext5NetRemote.ps1 -Step Cloud         # ARM: Connected via fortazurearc, ESU Eligible/Assigned, license Activated
.\Invoke-Ext5NetRemote.ps1 -Step Report        # ACL counts per group, task status, FQDN cache, latest evidence

# Maintenance window for Group C (agent upgrade, onboarding/offboarding)
.\Invoke-Ext5NetRemote.ps1 -Step Maintenance -GroupC Open -DurationMinutes 60
.\Invoke-Ext5NetRemote.ps1 -Step Maintenance -GroupC Close

.\Invoke-Ext5NetRemote.ps1 -Step Refresh       # manual FQDN-object refresh (normally the scheduled task)
.\Invoke-Ext5NetRemote.ps1 -Step Rollback      # remove task + all managed ACLs, archive state, prove internet restored
```

Pass `-AzureCli <path-to-az.cmd>` if Azure CLI is not on `PATH`. `-HeartbeatWaitMinutes` (default 7) bounds how long `Verify` waits for an Azure Arc heartbeat newer than the start of the run. Re-run `Deploy` (or `Stage`) after editing the toolkit so the scheduled task picks up the new copy in `D:\CSC-ArcLab\ext5-net`.

On `m2` directly (elevated): `D:\CSC-ArcLab\ext5-net\Invoke-Ext5NetHost.ps1 -Step Report`. State is in `D:\CSC-ArcLab\ext5-net\state\ext5-state.json`, the refresh log in `state\refresh.log`, JSON evidence in `D:\CSC-ArcLab\ext5-net\evidence` (and `arc\ext5-net\evidence` for `Cloud`). All operations share the lab lock `D:\CSC-ArcLab\operation.lock`.

## Verification matrix (per ESU server)

| Probe | Closed (default) | Group C open |
|---|---|---|
| TCP 443 `login.windows.net`, `login.microsoftonline.com`, `southeastasia.login.microsoft.com` | Allow | Allow |
| TCP 80/443 `www.microsoft.com`; HTTP GET pkiops cross-signed CA cert = 200 | Allow | Allow |
| HTTPS Entra OpenID configuration = 200 | Allow | Allow |
| TCP 443 to the 5 Arc PE names, resolved by the guest **to `172.16.0.4`–`.8`** | Allow | Allow |
| LAN: DC DNS 53 / LDAP 389, `LAB-WSUS01:8530` | Allow | Allow |
| TCP 443 `management.azure.com`, `download.microsoft.com`; HTTPS ARM metadata | **Block** | Allow |
| `guestnotificationservice.azure.com`, `dls.microsoft.com`, `packages.microsoft.com` | Block | Block |
| Public HIS `gbl.his.hybridcompute.trafficmanager.net` (Private Link bypass attempt) | Block | Block |
| `fe2.update.microsoft.com`, `ctldl.windowsupdate.com` (Microsoft Update bypass of WSUS) | Block | Block |
| `www.bing.com`, TCP 53 `8.8.8.8` (generic internet / external DNS) | Block | Block |

Plus: `azcmagent check --enable-pls-check` (all Arc endpoints private + reachable; `management.azure.com` unreachable only while closed), `azcmagent show` (Connected, 4 services running, ESU `Active`, heartbeat **after** the run started), WSUS COM search against the managed server (`ResultCode 2`) and `LAB-WSUS01` target registration, zero ACLs + internet on DC/WSUS/DISCOVERY, `m2` egress, refresh task health, and ACL drift.

## Known limitations of an L3/L4 simulation

* A port ACL cannot match the URL path `/pkiops/certs`; it opens `www.microsoft.com` on 80/443. A real proxy/NGFW should enforce the path.
* FQDN objects race CDN DNS rotation (`www.microsoft.com`, `download.microsoft.com`); mitigated by dual resolvers, 24 h retention, 5-minute refresh and a one-time refresh-and-retry in probes.
* The Entra ranges implicitly also allow other Entra endpoints such as `pas.windows.net` and `graph.microsoft.com` (same address space).
* While Group C is closed: agent auto-upgrade, `azcmagent connect/disconnect`, and `azcmagent check` for `management.azure.com` fail by design; use `-Step Maintenance -GroupC Open` and direct `download.microsoft.com` URLs (`aka.ms` is blocked).
* Not available in ESU-only mode (blocked by design): Azure Arc extensions, Run Command, guest notification service, Defender for Cloud, Windows activation endpoints, NCSI (“No Internet” icon) and Microsoft Update — patching is WSUS-only.
* No drop logging on the virtual switch; enforcement is proven by active probes.

## Customer firewall mapping

Translate Group A/C to FQDN objects (or the `AzureActiveDirectory` service tag for Entra) on the perimeter firewall, Group B to the customer's own Private Endpoint IPs (TCP 443, routed via ExpressRoute/VPN), keep Group C disabled except during approved change windows, and keep internal DNS (`privatelink.his.arc.azure.com`, `privatelink.guestconfiguration.azure.com`) conditional forwarding so the agent resolves the private addresses.

## Verified Run on `m2` (2026-12-30 UTC)

Unit tests: Pester **19/19 passed**; all scripts parse with 0 errors.

| Step | Result |
|---|---|
| `Preflight` (no ACLs) | PASS — 26/26 probes reachable on each ESU server, agent Connected, ESU `Active`, PE TCP 443 5/5 from `m2`, lab DNS → `172.16.0.4`–`.8` |
| `Plan` | 20 rules/VM (A=8 B=5 I=5 Z=2), diff +20 per VM; `www.microsoft.com` resolved to different edges via lab DNS and Azure DNS (both kept) |
| `Deploy` / re-run | PASS — +20 per VM (18 allow, 2 deny), task `Ready`, smoke test OK; second run **+0 −0** (idempotent) |
| `Verify` (Group C closed) | PASS — drift 0; per VM 26 probes: 15 allowed, 11 blocked as expected; `azcmagent check` 4 private endpoints reachable, `management.azure.com` unreachable; heartbeat after run start; ESU `Active`; WSUS scan `ResultCode=2`; DC/WSUS/DISCOVERY 0 ACLs with internet |
| `Maintenance -GroupC Open -DurationMinutes 15` | PASS — 3/3 Group C probes reachable on each VM; 23 rules/VM (C=3) |
| `Verify` (Group C open) | PASS — 18 allowed / 8 blocked per VM; `azcmagent check` management reachable |
| Auto-close on expiry | Window expired 07:46:17Z; refresh task at 07:47:35Z logged *"Group C maintenance window expired"* and removed 4 rules per VM (`total=20`) |
| `Maintenance Open` → `Maintenance Close` | PASS — Close verified 0/3 Group C probes reachable on each VM |
| `Rollback` | PASS — removed 20, remaining 0, foreign 0 per VM; refresh task removed; unrestricted egress proven on all three |
| `Deploy` + `Verify` (final state) | PASS — 18 rules/VM (A=6: `www.microsoft.com` currently resolves to a single edge on both resolvers), 15 allowed / 11 blocked, heartbeats 07:58Z after run start 07:54:37Z, WSUS scan OK, 257 s |
| `Report` | 18 ACLs per ESU VM, 0 on DC/WSUS/DISCOVERY, task `Ready` every `PT5M` `LastResult=0`, refresh log `dnsErrors=0` |
| `Cloud` (ARM) | PASS ×3 — Connected via `fortazurearc`, agent `1.71.03627.3635`, ESU `Eligible`/`Assigned`, license `cscesu2016test` (`Activated`, Datacenter, 16 pCore) |

The rule count per VM varies with DNS (Group A = 4 Entra ranges + 2 ports × each cached `www.microsoft.com` address); the refresh task adds new edges as they appear and ages them out after 24 h.

Final lab state: allowlist **deployed**, Group C **closed**, refresh task running every 5 minutes.
