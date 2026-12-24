# ex1 – Nested Hyper-V lab for the RHEL 7 / RHEL 10 Azure Migrate experiment

Scripts that build the nested lab from
[Experiment Design Migrating RHEL 7 and RHEL 10 from Nested H.pdf](./Experiment%20Design%20Migrating%20RHEL%207%20and%20RHEL%2010%20from%20Nested%20H.pdf)
on the existing Azure VM **m2** (Windows Server 2019, Standard_D32s_v6, Southeast Asia, resource group
`rg-infra-winmig-apac-v-chengzhiz-poc`). They cover design phases 1–4 and the OS-level preparation of
phases 5–6: four nested VMs, unattended OS installation, addressing, validation, evidence capture and a
rollback baseline. Installing and registering the Azure Migrate appliance software still requires your
project keys and an interactive Azure sign-in (see [Next steps](#next-steps-design-phases-5-11)).

> **Lab lifecycle – keep it deployed.** The nested Hyper-V lab on m2 (the four `LAB-*` VMs, their VHDX
> disks and checkpoints, `D:\ISO` media, `D:\NestedLab` logs/evidence/SSH key and the `InternalNAT`
> configuration) stays in place after the experiment has finished. Nothing in this toolkit removes it
> automatically. Do not tear it down, "tidy it up", run `Remove-NestedLab.ps1` / `-Step Remove`, or use
> `-Rebuild` unless the lab owner explicitly asks for it.

## What gets deployed

| VM | OS | vCPU | RAM | Disks (dynamic VHDX) | IPv4 | Purpose |
| --- | --- | --- | --- | --- | --- | --- |
| LAB-RHEL7 | CentOS 7.9 (2009) as RHEL 7.9 stand-in (see [Media](#decisions-and-adaptations-to-the-design)) | 2 | 8 GB static | 64 GB `D:\HyperV\LAB-RHEL7\os.vhdx` | 192.168.0.11 | Source server, hostname not configured |
| LAB-RHEL10 | AlmaLinux 10.0 as RHEL 10.0 stand-in | 2 | 8 GB static | 80 GB `D:\HyperV\LAB-RHEL10\os.vhdx` | 192.168.0.12 | Source server, hostname not configured |
| LAB-DISCOVERY | Windows Server 2022 Datacenter (Desktop Experience), en-US | 8 | 32 GB static | 80 GB `C:\HyperV\LAB-DISCOVERY\os.vhdx` | 192.168.0.20 | Physical-server discovery appliance host |
| LAB-REPLICATION | Windows Server 2022 Datacenter (Desktop Experience), en-US | 8 | 16 GB static | 80 GB `C:\HyperV\...\os.vhdx` + 620 GB `D:\HyperV\LAB-REPLICATION\cache.vhdx` (F: `ReplCache`) | 192.168.0.30 | Modernized replication appliance host |

All VMs are Generation 2 and are attached to the **existing** `InternalNAT` switch:
prefix `192.168.0.0/24`, gateway `192.168.0.1` (host vNIC), DNS `168.63.129.16` (Azure DNS through the host NAT).

## Decisions and adaptations to the design

- **Network**: the design proposes a new `LabNAT` switch on `192.168.100.0/24`. m2 already has `InternalNAT`
  (WinNAT `192.168.0.0/24`), so the scripts reuse it and keep the design's host numbers (.11, .12, .20, .30).
  The scripts never create, change or delete the switch or the NAT.
- **No hostname on the Linux sources** (design 6.3/7.3): the kickstart files in [templates](./templates)
  contain no `network --hostname` and no `hostnamectl` call. Whatever the installer leaves behind is measured
  instead: `%post` writes `/root/nestedlab-ks-post.log`, and step 03 captures full identity evidence at first boot.
- **Unattended installs**: RHEL uses a kickstart on a generated ISO labelled `OEMDRV`, which Anaconda loads
  automatically, so the boot menu never has to be edited. Windows is applied offline with DISM to a GPT
  VHDX (same partitioning approach as Microsoft's Convert-WindowsImage) plus an answer file.
- **Media**: Windows Server 2022 180-day evaluation (en-US) from the Microsoft Evaluation Center. Every ISO
  is verified against its published SHA-256 (values in [NestedLab.config.psd1](./NestedLab.config.psd1)).
- **RHEL stand-ins (current deployment)**: the Red Hat account that was available has no subscription
  (`/management/v1/subscriptions` is empty), so the Red Hat API refuses every ISO download with HTTP 403.
  The Linux slots therefore run the binary-compatible rebuilds **CentOS 7.9 (2009)** and **AlmaLinux 10.0**
  from their official vaults. They use the same Anaconda kickstart and the same systemd hostname handling,
  so   the hostname experiment conditions are reproduced, but `/etc/os-release` names CentOS/AlmaLinux. Neither
  distribution is explicitly listed in the [current physical-server Mobility support table](https://learn.microsoft.com/azure/site-recovery/vmware-physical-azure-support-matrix#for-linux).
  This is a lab attempt, not a support claim. Validate final conclusions on real
  RHEL. To switch, set `Media = 'RHEL79'` / `'RHEL100'` for LAB-RHEL7 / LAB-RHEL10 in the configuration, run
  `01-Get-LabMedia.ps1 -RedHatOfflineToken ...` with an **entitled** account (or copy the official DVDs to
  `D:\ISO`), then `03-New-LabLinuxVM.ps1 -Rebuild`. The toolkit already handles the Red Hat API, including
  the RHEL 7 ISO content set `rhel-7-server-isos`.
- **Firmware**: Secure Boot **off** for the RHEL VMs (design 6.2: UEFI Secure Boot machines are not supported by
  physical-server migration); on (Microsoft Windows template) for the appliances.
- **Appliance sizing**: one thread per core, so the guests report 8 *cores* (the ASR appliance check counts
  cores); English locale; no IIS or Hyper-V roles on the replication appliance.
- **Hyper-V settings**: static memory, automatic checkpoints off, automatic stop action *Shut down*,
  checkpoint type *Production*, Guest Service Interface enabled.
- **Linux access**: `root` (password, plus the host's SSH key) and `labadmin` (wheel). Root password logins
  over SSH are allowed on RHEL 10 (`rootpw --allow-ssh`), because Mobility service push installation uses
  root credentials (design 11.1). `/root/original-ks.cfg` is deleted after first boot because it holds
  the plain-text password.
- **Evaluation activation**: each appliance activates online during configuration (otherwise the
  evaluation shuts down after 10 days).

## Files

| File | Runs on | Purpose |
| --- | --- | --- |
| [NestedLab.config.psd1](./NestedLab.config.psd1) | – | Lab definition: network, media + SHA-256, VM sizes, paths, IPs. No secrets. |
| [NestedLab.psm1](./NestedLab.psm1) | m2 | Shared helpers: logging, SSH, PowerShell Direct, downloads, Red Hat API, ISO authoring, evidence capture. |
| [00-Test-HostPrerequisites.ps1](./00-Test-HostPrerequisites.ps1) | m2 | Read-only checks: Hyper-V, security type *Standard*, D: is a persistent data disk, InternalNAT, IP conflicts, capacity, tools, outbound access. |
| [01-Get-LabMedia.ps1](./01-Get-LabMedia.ps1) | m2 | Downloads and SHA-256-verifies the ISOs into `D:\ISO`. |
| [02-New-LabWindowsVM.ps1](./02-New-LabWindowsVM.ps1) | m2 | Builds and configures LAB-DISCOVERY and LAB-REPLICATION. |
| [03-New-LabLinuxVM.ps1](./03-New-LabLinuxVM.ps1) | m2 | Kickstart installs LAB-RHEL7 and LAB-RHEL10, first-boot verification and evidence. |
| [04-Test-LabConnectivity.ps1](./04-Test-LabConnectivity.ps1) | m2 | Connectivity matrix (design 5.3, 8.2, 10.2) from the host, the appliances and the Linux guests. |
| [05-Get-LinuxIdentityEvidence.ps1](./05-Get-LinuxIdentityEvidence.ps1) | m2 | Captures hostname/identity evidence at any experiment checkpoint (`-Label`). |
| [06-New-LabCheckpoint.ps1](./06-New-LabCheckpoint.ps1) | m2 | Named Hyper-V checkpoint (default `baseline-pre-discovery`) for rollback. |
| [Deploy-NestedLab.ps1](./Deploy-NestedLab.ps1) | m2 | Runs 00 → 01 → 02 → 03 → 04 → 06. |
| [Remove-NestedLab.ps1](./Remove-NestedLab.ps1) | m2 | Manual decommissioning only (never called by the other scripts). Confirmation-gated, supports `-WhatIf`. See [Lab lifecycle](#ex1--nested-hyper-v-lab-for-the-rhel-7--rhel-10-azure-migrate-experiment). |
| [Invoke-NestedLabRemote.ps1](./Invoke-NestedLabRemote.ps1) | workstation | Runs any step on m2 through Azure Run Command (no inbound ports needed). |
| [Invoke-LabMigration.ps1](./Invoke-LabMigration.ps1) | workstation | Read live status, enable or retry replication, test or request cutover for a specific source. |
| [Repair-LabReplicationPrerequisites.ps1](./Repair-LabReplicationPrerequisites.ps1) | workstation | Targeted fixes for ASR errors 28176 (cache access) and 661 (OpenSSL). |
| [Test-LabMigration.ps1](./Test-LabMigration.ps1) | workstation | Verify target VM configuration, original root filesystem UUID, OS, default route and SSH listener. |
| [Set-AzVmRdpPort.ps1](./Set-AzVmRdpPort.ps1) | workstation | Moves m2's RDP listener to a new port (default 6666): NSG rules, guest firewall, listener, end-to-end check, automatic rollback. See [m2 Remote Desktop port](#m2-remote-desktop-port-6666). |
| [Test-RdpEndpoint.ps1](./Test-RdpEndpoint.ps1) | anywhere | Checks an RDP endpoint: TCP connect, RDP negotiation and TLS handshake (no credentials sent). |
| [templates](./templates) | – | `ks-rhel7.cfg`, `ks-rhel10.cfg`, `unattend-ws2022.xml`. |

## Usage

Every step is idempotent and resumes from the state recorded in the VM notes (`NestedLab.*` lines), so a
failed run can simply be repeated; existing VMs are kept. `-Rebuild` on step 02 or 03 deletes and recreates
a VM; it is destructive, so use it only on explicit request (see Lab lifecycle above).

### Option A – on m2 (RDP, elevated Windows PowerShell)

Copy the `ex1` folder to m2 (for example `D:\NestedLab\ex1`) and run:

```powershell
Set-Location D:\NestedLab\ex1
$guest = Read-Host -AsSecureString 'Password for root/labadmin/Administrator in the nested VMs'
.\Deploy-NestedLab.ps1 -GuestPassword $guest
```

`-SkipLinux` builds only the appliances. A Red Hat offline token (`-RedHatOfflineToken`) is only needed
when the configuration points the Linux VMs at official RHEL media that is not yet in `D:\ISO`. If you copy
the RHEL ISOs to `D:\ISO` yourself, they are still verified against the configured SHA-256 values.

### Option B – from a workstation through Azure Run Command

Requires Azure CLI signed in to the subscription that contains m2. Run Command allows one command at a time
per VM, stops after 90 minutes and returns only the last 4 KB of output, so run the steps one by one. Add
`-Detach` to a long step to run it as an independent process on m2, then follow it with `-Step Status`:

```powershell
$guest = Read-Host -AsSecureString 'Guest password'
.\Invoke-NestedLabRemote.ps1 -Step Prereq
.\Invoke-NestedLabRemote.ps1 -Step Media                 # every medium the VM definitions use
.\Invoke-NestedLabRemote.ps1 -Step Windows -GuestPassword $guest
.\Invoke-NestedLabRemote.ps1 -Step Linux -GuestPassword $guest -Detach
.\Invoke-NestedLabRemote.ps1 -Step Status -LogFilter '03-*' -Tail 40     # VM list + tail of the newest log
.\Invoke-NestedLabRemote.ps1 -Step Validate -GuestPassword $guest
.\Invoke-NestedLabRemote.ps1 -Step Checkpoint
.\Invoke-NestedLabRemote.ps1 -Step Evidence -Label after-discovery      # at later experiment checkpoints
.\Invoke-NestedLabRemote.ps1 -Step Status -Console -TargetVM LAB-RHEL10  # VM console as text (OCR)
```

Add `-RedHatOfflineToken (Read-Host -AsSecureString)` to the Media step when official RHEL media is configured.

Secrets are passed as Run Command parameters through temporary files that are deleted immediately; they are
never part of the script payload or this repository. With `-Detach`, they reach the detached process only
through its environment block. Note that Run Command keeps copies of the scripts it ran under
`C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\*\Downloads` on m2, so don't embed secrets in
ad-hoc Run Command scripts.

## Where to find results on m2

| Path | Content |
| --- | --- |
| `D:\NestedLab\logs\<step>-<UTC time>.log` | Full log of every step run |
| `D:\NestedLab\logs\screens\*.png` | Console screenshots taken every 5 minutes during kickstart installs and on failures |
| `D:\NestedLab\evidence\<VM>\<UTC time>-<label>.txt/.json` | Raw and parsed Linux identity evidence |
| `D:\NestedLab\evidence\connectivity-<UTC time>.json` | Connectivity matrix results |
| `D:\ISO\nestedlab-media.json` | Media inventory with SHA-256 and verification source |
| `D:\NestedLab\ssh\id_ed25519` | Host key pair for root SSH to the Linux guests (SYSTEM and Administrators only) |

Access from m2 (elevated prompt): `ssh -i D:\NestedLab\ssh\id_ed25519 root@192.168.0.11`, or
`mstsc /v:192.168.0.20` / `mstsc /v:192.168.0.30` as `Administrator`, or the Hyper-V Manager console.

## Validation results

Deployed and verified on m2 on 2026-12-17 (UTC). Unattended build time: about 10 minutes for both
appliances and about 6 minutes for both Linux VMs (kickstart ~5 minutes plus first boot). The lab was left running.

| Check | Result |
| --- | --- |
| Host prerequisites (step 00) | 30/30 PASS: security type Standard, D: = persistent PremiumV2 data disk `d1pv2`, InternalNAT `192.168.0.0/24` active, 121 GB RAM free |
| Media (step 01) | WS2022 eval `3e4fa6d8…5325`, CentOS 7.9 DVD `e33d7b1e…7987`, AlmaLinux 10.0 DVD `6c443f46…ae1a`, all matching the published SHA-256 |
| LAB-DISCOVERY | Windows Server 2022 Datacenter Evaluation 20348, en-US, 8 cores, 32 GB, 192.168.0.20, activated |
| LAB-REPLICATION | Windows Server 2022 Datacenter Evaluation 20348, en-US, 8 cores, 16 GB, 192.168.0.30, F: `ReplCache` 620 GB, activated |
| LAB-RHEL7 | CentOS Linux 7 (Core), kernel `3.10.0-1160.el7.x86_64`, 192.168.0.11, sshd + firewalld (ssh) active |
| LAB-RHEL10 | AlmaLinux 10.0 (Purple Lion), kernel `6.12.0-55.9.1.el10_0.x86_64` (meets the Mobility 9.66 minimum `6.12.0-55.9.1`), 192.168.0.12 |
| Connectivity (step 04) | **66 PASS, 0 WARN, 0 FAIL, 4 INFO**: guest↔host, guest↔guest (all pairs), DNS, outbound HTTPS, TCP 22 from both appliances to both Linux VMs, NTP/clock skew < 0.3 s. INFO = replication appliance ports 443/9443, closed until `DRInstaller.ps1` runs |
| Checkpoints (step 06) | `baseline-pre-discovery` on all four VMs (production checkpoints, no memory state) |
| Idempotency | `Deploy-NestedLab.ps1` rerun over the finished lab: every step OK, nothing recreated |

Guest-to-host reachability is proven over m2's RDP listener port because m2's firewall drops ICMP echo on
the InternalNAT vNIC. Step 04 reads the current port from m2's registry (`GatewayTcpPort = 0`), which is TCP 6666
since the RDP port change below. The scripts do not change m2's firewall for this check.

**Initial hostname state (design 6.4 / 7.3, evidence label `post-install` and `pre-discovery`):**

| Value | LAB-RHEL7 (CentOS 7.9) | LAB-RHEL10 (AlmaLinux 10.0) |
| --- | --- | --- |
| Static hostname (`hostnamectl --static`) | `localhost.localdomain` | *(unset)* |
| Transient hostname (`hostnamectl --transient`) | `localhost.localdomain` | `localhost` |
| Kernel hostname (`/proc/sys/kernel/hostname`) | `localhost.localdomain` | `localhost.localdomain` |
| `hostname -f` | `localhost` | `localhost` |
| `/etc/hostname` | `localhost.localdomain` (written by the installer) | present but empty |
| Hyper-V KVP FQDN | `localhost` | `localhost` |
| Design 14.1 classification | **installer default** | **static hostname unset** |

The two values the discovery appliance reads (`/proc/sys/kernel/hostname`, `hostname -f`, design section 16)
are `localhost.localdomain` / `localhost` on both machines. This is the starting condition for test case A.

## m2 Remote Desktop port (6666)

Since 2026-12-17, RDP to m2 listens on **TCP/UDP 6666** instead of 3389. Connect with
`mstsc /v:104.215.144.212:6666`.

[Set-AzVmRdpPort.ps1](./Set-AzVmRdpPort.ps1) runs on a workstation with Azure CLI signed in. It does the
following, in this order, and stops before the risky step if anything is not ready:

1. Discovers the VM, its primary NIC, its public IP, and both NSGs on the path: the NIC NSG `m2nsg874` and the
   subnet NSG `vnet-southeastasia-2-snet-southeastasia-2-nsg-southeastasia`. Checks that the guest agent is
   *Ready*, because Run Command is the out-of-band channel for the change and for a rollback.
2. Adds inbound rule `AllowAnyCustom6666Inbound` to each NSG that does not already allow the port: priority 110,
   Allow, protocol Any (RDP uses TCP and UDP), source `*` like the existing `3389` rules. The priority is chosen
   so that no Deny rule matching the port is evaluated first.
3. Evaluates the NIC's **effective** security rules (both NSGs plus Virtual Network Manager security admin
   rules). The listener is only moved when TCP 6666 is allowed.
4. In the guest (Run Command, as SYSTEM) it creates the Windows Firewall rules `RemoteDesktop-CustomPort-TCP-In`
   and `RemoteDesktop-CustomPort-UDP-In`, all profiles. It sets `HKLM\...\WinStations\RDP-Tcp\PortNumber` and
   restarts Remote Desktop Services. If the listener does not come up, the guest reverts to the previous port by
   itself.
5. Checks end to end from the workstation with [Test-RdpEndpoint.ps1](./Test-RdpEndpoint.ps1): TCP connect,
   X.224/RDP negotiation and TLS handshake on `<public IP>:6666`. If that keeps failing, the listener is
   moved back to the previous port (`-NoRollback` disables this).

```powershell
.\Set-AzVmRdpPort.ps1 -WhatIf                                   # plan only
.\Set-AzVmRdpPort.ps1                                           # m2 -> 6666 (safe to rerun)
.\Set-AzVmRdpPort.ps1 -SourceAddressPrefix '<your public IP>/32' # narrower NSG rule for a new port
.\Set-AzVmRdpPort.ps1 -Port 3389                                # move the listener back
.\Test-RdpEndpoint.ps1 -ComputerName 104.215.144.212 -Port 6666  # quick health check
```

Verified on 2026-12-17:

- Both NSGs and the effective rules allow TCP 6666. The only security admin rule is `DefaultIPv6OutboundDeny`,
  which is outbound and IPv6-only, so it does not apply.
- In the guest, `PortNumber=6666` and Remote Desktop Services listens on TCP 6666 and UDP 6666.
- From the workstation, RDP negotiated CredSSP (NLA) over TLS 1.2 with certificate `CN=m2`, and 3389 no longer
  answers.
- The existing session survived the service restart (`rootadmin` *Disc*, reconnectable).
- A second run changed nothing and did not restart the service.
- Lab step 04 still reports 66 PASS / 0 FAIL, with guest-to-host reachability now proven over TCP 6666.

Notes:

- Restarting Remote Desktop Services drops active RDP connections. The sessions stay logged on.
- The original `3389` NSG rules and the built-in *Remote Desktop* firewall rules were left untouched. Nothing
  listens on 3389 any more, so they are unused. Remove or narrow them only if you decide to.
- Source `*` exposes 6666 to the Internet (Defender for Cloud flags such rules). Prefer a narrower
  `-SourceAddressPrefix`, Azure Bastion, or JIT access when the lab allows it.

## Next steps (design phases 5-11)

1. The identity baseline before discovery is already recorded (label `pre-discovery`). Capture it again with
   `.\05-Get-LinuxIdentityEvidence.ps1 -Label <name>` at every later checkpoint.
2. **Discovery appliance (phase 5)**: in the Azure Migrate project choose *Discover > Physical or other*,
   generate the project key. On LAB-DISCOVERY download `AzureMigrateInstaller.zip`
   (`https://go.microsoft.com/fwlink/?linkid=2140334`), verify its hash, run `AzureMigrateInstaller.ps1`
   (physical servers, public cloud), register at `https://localhost:44368` and add `192.168.0.11` and
   `192.168.0.12` with Linux credentials. Record the discovered names before changing any hostname.
3. **Replication appliance (phase 6)**: [registration and initialization](#replication-appliance-registration)
   completed on LAB-REPLICATION. Replication has not been enabled.
4. **Mobility service, replication, test migration (phases 7–9)**: follow the [migration runbook](#physical-server-migration). Capture evidence with
   step 05 at each checkpoint (`-Label after-discovery`, `-Label replication-healthy`, ...).
5. **Hostname tests B and C (phase 10)**: the design uses clean clones, so keep the deployed baseline VMs
   and create the clones next to them (for example via `Export-VM` of the `baseline-pre-discovery` state).
   Restoring `baseline-pre-discovery` on a baseline VM (`Restore-VMSnapshot`) or `-Rebuild` replaces its
   current state, so do that only when you decide to. Clean up any earlier replication registration first
   (design section 15).

## Replication appliance registration

Verified 2026-12-18: Azure reported `rhllinuxexapl1` connected to `azurecatalystp1-MigrateVault-959450133`.
The `InMageRcm` fabric and all seven appliance components reported `Normal`. Both Linux guests reached
`192.168.0.30` on TCP 443 and 9443. The replication appliance's physical site listed two separate
machines (`192.168.0.11` and `192.168.0.12`), **both displayed as `localhost.localdomain`**.
Use IP addresses to distinguish them. This is not a result from the separate discovery appliance or
proof of Mobility service compatibility, replication or migration.

The [physical-server runbook](https://learn.microsoft.com/azure/migrate/tutorial-migrate-physical-virtual-machines?view=migrate)
uses a separate [modernized replication appliance](https://go.microsoft.com/fwlink/?linkid=2258487).
The installed manager is not proof of registration. Do not reinstall, restore or clone this appliance.

1. Inside m2, connect to `192.168.0.30` by RDP. Open Edge **inside LAB-REPLICATION** as the local
   administrator at `https://localhost:44368`. Resume prerequisites, component checks and any updates.
2. Select the private address `192.168.0.30` for source connectivity. The registered friendly name is
   `rhllinuxexapl1`. Paste the physical-server project key only into the manager and complete **Login**
   via Microsoft device sign-in. Verify project `azurecatalystp1`, Southeast Asia and vault
   `azurecatalystp1-MigrateVault-959450133` before continuing. Do not create another vault.
3. Skip vCenter. Under **Provide Physical Server Details**, add authorized Linux root credentials and
   `192.168.0.11` and `192.168.0.12`. Keep the browser open through the final **Continue** (up to
   30 minutes). Retain any hostname errors as evidence. Do not enable replication at this stage.
4. Confirm the physical appliance is healthy in Azure (the existing HyperVSite does not count).
   Rerun step 04 and require all four Linux-to-appliance TCP 443/9443 checks to be open;
   the general lab test classifies closed ports as INFO, not failures.

For a fresh installation only, stage the [Microsoft ZIP](https://aka.ms/V2ARcmApplianceCreationPowershellZip)
at `C:\AzureCatalyst\DRAppliance.zip` inside the guest. Run `Install-ReplicationAppliance.ps1 -PackageSha256 <hash>`
elevated there, using the SHA-256 from the original download before transfer. The script validates
the transfer and Microsoft installer signature, checks the F: cache and runs `DRInstaller.ps1`.
`Invoke-ReplicationGuest.ps1` is a workstation helper for PowerShell Direct via Azure managed Run Command.
Use only nonsecret script blocks; Azure stores command text. Supply the guest Administrator credential
with `-Credential (Get-Credential)`; it is transmitted as a protected parameter. Never include the project
key in command text.

## Physical-server migration

Use Windows PowerShell 5.1 and a signed-in Azure CLI on the workstation. The first replication was
submitted through Azure Catalyst **Server replication > From replication appliance (Physical or others)**,
as required by the [Microsoft REST runbook](https://learn.microsoft.com/azure/migrate/how-to-automate-vmware-to-azure-migration-rest-api?view=migrate).
This creates the initial resources. Do not repeat the wizard or recreate existing items.

| Source | IP | Root disk | Azure VM |
| --- | --- | --- | --- |
| LAB-RHEL7 | 192.168.0.11 | 64 GiB | ex1-centos7 |
| LAB-RHEL10 | 192.168.0.12 | 80 GiB | ex1-alma10 |

The scripts pin the two physical discovery resource IDs, not the duplicate `localhost.localdomain`
display name. Targets are private `Standard_D2s_v5` VMs with Standard SSD in Southeast Asia,
`rg-infra-winmig-apac-v-chengzhiz-ex1`, using `vnet-southeastasia-2` / `snet-southeastasia-1`
in the original group. Cache and replica storage can incur charges even before migration.

```powershell
.\Invoke-LabMigration.ps1 | Format-List
```

Read `JobState`, `Task`, `Errors`, `State`, `Health` and `RecoveryPointUtc` together. HTTP 202
only acknowledges submission. A healthy appliance or `Normal` during enablement does not mean
initial sync has finished. Keep m2 running through replication; its existing scheduled shutdown
is 19:00 China Standard Time.

For the first failed attempts, CentOS reported **28176** (no vault identity for the keyless
cache), and AlmaLinux reported **661** (missing OpenSSL CLI). The repairs were applied and
both jobs restarted. The following previews are for diagnosis, not routine deployment:

```powershell
.\Repair-LabReplicationPrerequisites.ps1 -Repair CacheIdentity -WhatIf
.\Repair-LabReplicationPrerequisites.ps1 -Repair AlmaOpenSSL -WhatIf
.\Invoke-LabMigration.ps1 -Action Retry -VMName LAB-RHEL7 -WhatIf
.\Invoke-LabMigration.ps1 -Action Replicate -VMName LAB-RHEL10 -WhatIf
```

`CacheIdentity` enables the vault system identity and grants Contributor and Storage Blob Data
Contributor **only** on `migrate95642lsa48355`; shared keys remain disabled. `AlmaOpenSSL` verifies
the source root UUID and matching library version, installs the signed AlmaLinux 10.0 CLI RPM if
missing and checks TLS 1.2. `Retry` requires a failed, restartable enablement job. `Replicate` is
only for a missing item after portal bootstrap and rejects duplicates.

After healthy delta sync and a recovery point, use the isolated `vnet-ex1-isolated` in the original
project group for approved test migrations. Its single empty subnet has no peering, NAT gateway,
default outbound access or route table. Test one machine at a time, replacing the example name as needed:

```powershell
.\Invoke-LabMigration.ps1 -Action Test -VMName LAB-RHEL7 -WhatIf
# After the test migration job succeeds:
.\Test-LabMigration.ps1 -VMName LAB-RHEL7 -TestMigration
```

Remove `-WhatIf` only for an approved action. The verifier expects the default `-test` suffix
and a working Azure Linux Agent. If unavailable, check boot diagnostics and validate the OS,
root UUID and network over a private connection; don't count a running VM as a successful test.
Record the result and confirm test cleanup in Azure Catalyst before proceeding.

**Final cutover requires separate approval** for downtime and the latest sync. `Cutover` requests
source shutdown; it does not delete the nested VM or checkpoints. Run the verifier after Azure
reports successful migration. Do not stop replication, reset the appliance or delete lab resources
automatically.

```powershell
.\Invoke-LabMigration.ps1 -Action Cutover -VMName LAB-RHEL7 -WhatIf
.\Test-LabMigration.ps1 -VMName LAB-RHEL7
```

## Decommissioning (manual only)

Not part of the experiment, and never run automatically (see Lab lifecycle). Only if the lab owner decides
to retire the lab:

```powershell
.\Remove-NestedLab.ps1 -WhatIf                          # preview only, deletes nothing
.\Remove-NestedLab.ps1 -VMName LAB-RHEL10               # one VM, asks for confirmation
```

## Troubleshooting

- **A kickstart install does not finish**: look at the newest PNGs in `D:\NestedLab\logs\screens`, or read
  the console as text with `-Step Status -Console`. An Anaconda prompt usually means a kickstart error. After
  fixing the cause, rebuild only that VM with `03-New-LabLinuxVM.ps1 -VMName <VM> -Rebuild`. This deletes
  that VM, so do it only when you decide to.
- **Red Hat API returns 403**: the account behind the offline token has no subscription that entitles the
  image (`/management/v1/subscriptions` is empty). The no-cost Red Hat Developer Subscription for
  Individuals entitles RHEL; RHEL 7 is only listed in the `rhel-7-server-isos` content set.
- **RHEL 10 does not boot**: RHEL 10 needs an x86-64-v3 CPU. Hyper-V processor compatibility mode must stay off.
- **Windows guest not ready**: step 02 waits up to 45 minutes for setup and OOBE through PowerShell Direct.
  Check the VM console in Hyper-V Manager.
- **Windows PowerShell 5.1 quirks avoided here**: `@($list)` on a `List[object]` and `$x = if {} else { ... | Format-Table }`
  can throw "Argument types do not match", so the scripts use `.ToArray()` and splatting instead.
