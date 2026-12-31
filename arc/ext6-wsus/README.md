# CSC Lab Exercise 6 (`arc\ext6-wsus`) — WSUS-only Windows Update Test for the Azure Arc ESU Servers

This toolkit proves, end to end and with evidence, that the three Azure Arc–enabled Windows Server 2016 Datacenter ESU servers `LAB-W16-01/02/03` (nested Hyper-V guests on Azure VM **`m2`**, `rg-infra-winmig-apac-v-chengzhiz-poc`, subscription `95642268-5116-484d-9b88-7dfce8c20ce4`) receive Windows updates **only from the internal WSUS `LAB-WSUS01`**, and that neither Microsoft Update / Windows Update nor **Azure Update Manager** can update them. It builds on `ex2-arc` (DC, WSUS, GPO), `arc\ex3-arc` (LAB-W16-02 Arc + ESU) and `arc\ext5-net` (ESU-only perimeter allowlist).

```
 Workstation ── az vm run-command ──▶ m2 (Hyper-V host, D:\CSC-ArcLab\ext6-wsus)
     │                                   │ PowerShell Direct (VMBus)
     │ ARM: AzureHarden / Cloud          ├──▶ LAB-DC01   GPO "CSC-ArcLab WSUS clients" (+ WSUS-only values)
     ▼                                   ├──▶ LAB-WSUS01 group CSC-ESU-WS2016, scoped approvals, IIS W3C log
 Azure Arc machines (ARM)                └──▶ LAB-W16-01/02/03  SYSTEM task: WUA search/download/install (WSUS only)
  - no Update Manager extension                     azcmagent extensions.blocklist (Update Manager blocked)
  - patchSettings ImageDefault/Manual               ext5 port ACLs: Microsoft Update endpoints blocked
  - no maintenance configuration / AUM runs
```

## What is enforced and what is proven

| Layer | Control (Harden / AzureHarden) | Proof (Verify / Cloud) |
|---|---|---|
| Client policy (GPO) | Existing `WUServer`/`WUStatusServer` = `http://LAB-WSUS01.csc-lab.test:8530`, `UseWUServer=1`, `AUOptions=2` **plus** `DoNotConnectToWindowsUpdateInternetLocations=1` and `DisableDualScan=1` | Registry values on every client after `gpupdate`, GPO present in RSoP, default AU service = *Windows Server Update Service* (`3da21691-…`, managed), Microsoft Update service (`7971f918-…`) **not** registered |
| WSUS scope | Computer group `CSC-ESU-WS2016` (server-side targeting), test KBs approved **only** for that group | Group membership, approvals = `CSC-ESU-WS2016=Install` only, WSUS per-computer state `Installed` for each KB (the superseded baseline LCU may report `NotApplicable` once the CU is `Installed`) |
| Managed install | SSU `KB5134638` → baseline LCU `KB5123099` → reboot → CU `KB5143581` → reboot, installed by a SYSTEM task with `ServerSelection=ssManagedServer` after a WSUS cookie refresh; any `DownloadUrl` WUA exposes must be `http://LAB-WSUS01…:8530/Content/…` or the task refuses to download/install | `Get-HotFix` (the baseline LCU is replaced by the CU), WUA history (`ServerSelection=1`, WSUS service) for every KB, task result JSON, build number after reboot |
| WSUS capacity | `LAB-WSUS01` static memory grown 8 → 16 GB at runtime; `WsusPool` private memory limit 4 GB → unlimited (`0`), queue length 1000 → 2000 | Harden output/evidence (guest-visible memory, pool values); client scans without HTTP 500 |
| WSUS content delivery | IIS HTTP logging on the *WSUS Administration* site (installed if missing, self-tested) | W3C log: `GET /Content/<xx>/<SHA1>.cab` with status 200/206 from each client IP for each KB, file names derived from the WSUS file SHA1 |
| Bypass (Microsoft/Windows Update) | GPO above + ext5 ESU-only allowlist | A direct `ServerSelection=ssWindowsUpdate` search is refused/fails; TCP to `fe2.update.microsoft.com:443`, `sls.update.microsoft.com:443`, `download.windowsupdate.com:80` is blocked; no successful non-WSUS install in WUA history since hardening |
| Azure Update Manager | `azcmagent config set extensions.blocklist Microsoft.CPlat.Core/WindowsPatchExtension,Microsoft.SoftwareUpdateManagement/WindowsOsUpdateExtension`; then ARM DELETE of those extensions (the blocklist does not remove already-installed extensions); `patchSettings` reset to `ImageDefault`/`Manual` if `AutomaticByPlatform`; maintenance configuration assignments removed | ARM: blocklist reported in `agentConfiguration`, no Update Manager extension, no maintenance assignment, no `patchinstallationresults` (Azure Resource Graph), no update-related policy assignment in the RG; local plugin folder gone; optional `-ProveBlocklist`: an Azure re-install of `WindowsPatchExtension` is **rejected by the agent** |
| Arc / ESU unaffected | — | Agent `Connected`, ESU `Active` (guest), ESU `Eligible`/`Assigned` (ARM) |

## Files

| File | Purpose |
|---|---|
| `Ext6Wsus.psd1` | Targets, WSUS group/product, test KBs, GPO hardening values, extension blocklist, install/poll limits, bypass probes |
| `Ext6Wsus.psm1` | Pure logic: azcmagent list parse/merge, client policy check, WSUS download-URL check, WSUS content path, W3C log parser + IIS summary, WUA history audit, install state machine, ARM evaluation, evidence |
| `Ext6Wsus-GuestInstall.ps1` | Runs **inside** each guest as SYSTEM (scheduled task `\CSC\CSC-Ext6Wsus-Install`): WSUS search → URL check → download → install, writes `C:\ProgramData\CSC-Ext6Wsus\result-<KB>.json` |
| `Invoke-Ext6WsusHost.ps1` | Orchestrator on `m2`: Preflight / Harden / Approve / Install / Verify / Report / Rollback / Stage, state + lock in `D:\CSC-ArcLab\ext6-wsus\state` |
| `Invoke-Ext6WsusRemote.ps1` | Workstation runner (Run Command to `m2`) plus the ARM steps `AzureHarden` and `Cloud` |
| `Ext6Wsus.Tests.ps1` | Pester 3.4 unit tests |

## Workstation execution

From Windows PowerShell 5.1 with Azure CLI signed in to tenant Contoso (`MngEnvMCAP400868.onmicrosoft.com`); add `-AzureCli <path-to-az.cmd>` if `az` is not on `PATH`:

```powershell
Set-Location C:\Users\v-chengzhiz\Documents\GitHub\azplinklab\arc\ext6-wsus
Invoke-Pester .\Ext6Wsus.Tests.ps1

.\Invoke-Ext6WsusRemote.ps1 -Step Preflight                  # read-only baseline (WSUS sync, catalog, clients, Arc, ext5)
.\Invoke-Ext6WsusRemote.ps1 -Step Harden                     # WSUS group + IIS log + capacity, GPO WSUS-only values, azcmagent blocklist
.\Invoke-Ext6WsusRemote.ps1 -Step AzureHarden -ProveBlocklist # ARM: remove Update Manager extension(s), prove re-install is blocked
.\Invoke-Ext6WsusRemote.ps1 -Step Approve                    # approve SSU + baseline LCU + CU for CSC-ESU-WS2016 only; repeat until content Ready
.\Invoke-Ext6WsusRemote.ps1 -Step Install -MaxMinutes 80     # SSU -> baseline LCU -> reboot -> CU -> reboot on all three; repeat until PASS (PENDING = re-run)
.\Invoke-Ext6WsusRemote.ps1 -Step Verify                     # full WSUS-only proof per server + WSUS server view
.\Invoke-Ext6WsusRemote.ps1 -Step Cloud                      # ARM: no Azure Update Manager path, Arc Connected, ESU assigned
.\Invoke-Ext6WsusRemote.ps1 -Step Report                     # state + latest evidence per check

.\Invoke-Ext6WsusRemote.ps1 -Step Rollback                   # restore GPO values, blocklist, WsusPool limits and WSUS VM memory; delete the WSUS group it created
```

* `AzureHarden` refuses to run until ARM reports the local blocklist (`agentConfiguration.extensionsBlockList`), which can take a few minutes after `Harden`; it then deletes only extensions whose publisher/type is on the blocklist (deletion takes ~5 min per machine).
* `Install` is resumable: progress is persisted after every poll; one run is limited to `-MaxMinutes` (5–80, Run Command allows ~90 min). Each guest installs the next missing KB, reboots when Windows reports a pending reboot or a result with `RebootRequired`, and fails after 3 attempts per KB (counted across runs), 4 reboots, 10 min unreachable or 60 min without returning from a reboot. A KB marked `SupersededBy` in the psd1 (the baseline LCU) is skipped when its successor is already installed.
* **Server 2016 LCU checkpoint:** since the 2026-10 LCU, every WS2016 LCU (including the 2026-12 CU `KB5143581`) has the WSUS prerequisite *RS1_2025-07B+* (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` `UBR >= 8246`, i.e. the 2025-07 LCU) besides the SSU detectoids (servicing stack `>= 10.0.14393.7692`). On RTM-era builds (lab: `14393.693`) the CU is therefore `NotApplicable` even after the SSU, and WUA finds 0 updates. The test installs the newest LCU without that prerequisite, `KB5123099` (2026-09), first.
* **WSUS capacity:** with 8 GB RAM the `WsusPool` worker (metadata cache for the RTM-era clients) reached the default 4 GB private-memory limit (WAS event 5117, recycles) and the WCF memory gate (*free memory less than 5% of total*) failed client calls with HTTP 500 → `0x8024401F`. `Harden` grows the static VM memory with a Hyper-V runtime resize (it keeps `HostReserveGB` free on `m2`) and sets the pool limits; `Rollback` restores both (a runtime memory decrease that Windows refuses is reported with the manual command).
* WSUS server-side targeting: the WSUS authorization cookie carries the computer's target groups. A client moved into `CSC-ESU-WS2016` keeps scanning as *Unassigned Computers* (WUA finds 0 updates, WSUS `LastSyncTime` does not move) until the cookie is refreshed. `Harden`/`Rollback` and the guest installer therefore run `wuauclt /resetauthorization` after a membership change — do the same (or wait for the cookie to expire) on production servers after moving them between WSUS groups.
* WUA does not always expose the WSUS file URLs before download; the installer checks them before and after download, refuses any non-WSUS URL, and `Verify` proves the source from the WSUS IIS log. IIS log files are selected by the UTC date in their name because HTTP.sys keeps the active log open and NTFS does not update its last-write time.
* Evidence: `D:\CSC-ArcLab\ext6-wsus\evidence\*.json` on `m2` (one file per server/check) and `arc\ext6-wsus\evidence` for the ARM steps (git-ignored).
* On `m2` directly (elevated): `D:\CSC-ArcLab\ext6-wsus\Invoke-Ext6WsusHost.ps1 -Step Report`.

## Customer (166 servers) mapping

| Lab step | Production equivalent |
|---|---|
| GPO values | Add `Do not connect to any Windows Update Internet locations` = Enabled and `Do not allow update deferral policies to cause scans against Windows Update` (`DisableDualScan`) = Enabled to the existing WSUS GPO linked to the ESU servers' OU |
| WSUS group | Dedicated computer group (server- or client-side targeting) and approvals scoped to it |
| azcmagent blocklist | `azcmagent config set extensions.blocklist "Microsoft.CPlat.Core/WindowsPatchExtension,Microsoft.SoftwareUpdateManagement/WindowsOsUpdateExtension"` via GPO startup script / ConfigMgr / Ansible on all 166 servers |
| AzureHarden | Bulk ARM DELETE of the Update Manager extensions (see `arc\ex3-arc`), unassign/exclude the *periodic assessment* and *patch* policies, remove maintenance configuration assignments |
| Verify / Cloud | WSUS reports + Azure Resource Graph (`patchinstallationresources` empty, no `WindowsPatchExtension`) as the compliance check |
| LCU checkpoint | Inventory the UBR of the 166 servers (`(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR`). Servers below `8246` need, besides the current SSU, an approved LCU without the 2025-07 checkpoint prerequisite (e.g. `KB5123099`, or any LCU from 2025-07 on) in the same WSUS group as the current CU: they install it, reboot, and pick up the current CU on the next scan (two reboots) |
| WSUS capacity | Follow the WSUS IIS recommendations (`WsusPool` private memory limit `0`, queue length `2000`) and size the WSUS server's RAM for 166 clients; watch for WAS event 5117 and HTTP 500 on `/ClientWebService/client.asmx` |

## Limitations

* **Microsoft Defender Antivirus security intelligence** (`KB2267602`) is updated by the Defender engine directly from Microsoft Update / MMPC, outside the WSUS policy. Verify reports these as **warnings**, not failures. To make Defender WSUS-only as well, approve the *Definition Updates* classification for *Microsoft Defender Antivirus* in WSUS and set the Defender *signature update fallback order* GPO to `InternalDefinitionUpdateServer` only.
* ESU-only updates (published after the WS2016 end of support, January 2027) cannot be tested yet; the test uses the current SSU/CU, which travel over exactly the same WSUS path. The ESU license/eligibility is verified by `Cloud`.
* `Harden` installs the IIS *HTTP Logging* role service on `LAB-WSUS01` (it was not installed) so content downloads can be audited; `Rollback` leaves it installed.
* `Rollback` does not uninstall updates and does not reinstall the Azure Update Manager extension (re-enable it from the portal if needed). It also leaves the trigger-less guest task `\CSC\CSC-Ext6Wsus-Install` and the per-KB results in `C:\ProgramData\CSC-Ext6Wsus` as evidence.
* The blocklist proof (`-ProveBlocklist`) needs the agent to be reachable through Private Link; it creates and then deletes a failed extension resource on `LAB-W16-01`.

## Verified run on `m2`

Run on 2026-12-30 (UTC) against `LAB-W16-01/02/03` (WS2016 Datacenter, RTM build `14393.693`, Arc Connected through Private Link, ESU assigned, ext5 ESU-only allowlist active) and `LAB-WSUS01`.

| Step | Time (UTC) | Result |
|---|---|---|
| Preflight | 09:07:30 | PASS — WSUS sync Succeeded, SSU/CU found once each, clients point to `http://LAB-WSUS01.csc-lab.test:8530` |
| Harden | 09:14:21 | PASS — group `CSC-ESU-WS2016` (3 members), IIS HTTP logging installed + self-test, GPO `DoNotConnectToWindowsUpdateInternetLocations=1`/`DisableDualScan=1`, azcmagent blocklist on all three |
| Approve | 09:22:20 | PASS — SSU `KB5134638` + CU `KB5143581` approved for `CSC-ESU-WS2016` only |
| AzureHarden `-ProveBlocklist` | 09:24–09:43 | PASS — `Microsoft.CPlat.Core/WindowsPatchExtension` deleted from all three; re-install on `LAB-W16-01` failed with *"…not allowed based on allowed/blocked list set on this machine"* (test extension cleaned up) |
| Install (run 1) | from 09:44 | SSU `KB5134638` installed via WSUS on all three; CU then **failed**: `LAB-W16-01` WUA found 0 updates, `LAB-W16-02/03` `0x8024401F` (HTTP 500) |
| Harden (re-run) | 10:33:17 | PASS — WSUS capacity: VM memory 8 → 16 GB (runtime resize), `WsusPool` privateMemory 4294967 → 0 KB, queueLength 1000 → 2000 |
| Preflight | 10:47:27 | PASS — client scans `ResultCode=2`, no HTTP 500 |
| Approve | 10:52:50 | PASS — baseline LCU `KB5123099` added (1834 MB downloaded from Microsoft Update by WSUS) |
| Install (run 2) | 10:53–11:58 | PASS — on each server `KB5123099` → reboot → `KB5143581` → reboot (≈17 + 18 min install per LCU); build `14393.693` → `14393.9784`; every file URL was a WSUS `/Content/` URL |
| Verify | 12:01:13 | PASS on all three + WSUS — MU search `0x8024500C`, MU TCP 0/3 open, IIS log 1 content GET per KB per server, WSUS state `KB5134638`/`KB5143581` Installed and `KB5123099` NotApplicable (superseded), agent Connected / ESU Active, blocklist intact, 0 warnings |
| Cloud | 12:02 | PASS — 0 update extensions, 0 maintenance assignments, 0 Azure Update Manager installs, 0 update policies, ESU Eligible/Assigned, last AUM assessment 02:12 (before hardening) |
| ext5 Verify / Cloud | 12:09 / 12:10 | PASS — allowlist unchanged (22 rules/VM), Arc heartbeat and ESU Active through Private Link |

Findings from the run (now handled by the scripts and documented above):

1. **WSUS authorization cookie** — clients moved into the WSUS group kept scanning as *Unassigned Computers* until `wuauclt /resetauthorization`.
2. **WS2016 LCU checkpoint** — the 2026-12 CU needs `UBR >= 8246`; RTM-era servers need an intermediate LCU (`KB5123099`).
3. **WSUS memory** — 8 GB / default 4 GB `WsusPool` limit was not enough for the RTM-era client metadata (HTTP 500 to clients).
4. **IIS log timestamps** — the active IIS log file's last-write time is not updated while HTTP.sys holds it open.
