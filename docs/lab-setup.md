# Lab setup — isolated Active Directory home lab

A small, fully isolated lab for learning how AD attacks *appear in
telemetry* and how to detect and harden against them. Everything here is
defensive: build the domain, turn on the right logging, generate normal
and suspicious-looking activity **inside the lab only**, and study the
events.

> **Honest scope:** this is a home-lab design and a synthetic-data
> detection exercise. It is not a production deployment guide, and no
> real organisation's logs or network were used.

## Safety rules (read first)

1. **Isolated host-only network.** All lab VMs attach to a VirtualBox
   *Host-Only* adapter or a VMware *Host-Only / custom* VMnet with **no**
   NAT, no bridged adapter, and no route to your home LAN or the
   internet. The only machine that can reach the lab is your host, and
   even that should be deliberate.
2. **Never run anything in this repo against a real network** — not an
   employer's, not a university's, not your home LAN. The scenarios in
   `attack-scenarios.md` are described at the telemetry level for
   detection purposes; they are not instructions for attacking systems
   you do not own.
3. **Snapshots before experiments.** Snapshot every VM after the clean
   build ("baseline") and before each scenario, so you can revert to a
   known-good state and re-run cleanly.
4. **Lab-only credentials.** Invent passwords for the lab; never reuse a
   real personal, work, or school password inside it.
5. **No shared folders / clipboard** between host and lab VMs while
   experimenting, and keep evaluation ISOs from official Microsoft
   evaluation sources only.
6. If a VM ever needs updates, do it before joining it to the lab
   network, then disconnect it again.

## Topology

```
                 Host computer (VirtualBox / VMware)
   ┌────────────────────────────────────────────────────────┐
   │   Host-only network  10.10.10.0/24   (no NAT/bridge)   │
   │                                                        │
   │   DC01  10.10.10.10   Windows Server, AD DS + DNS      │
   │   DC02  10.10.10.11   (optional) second DC             │
   │   WS01  10.10.10.20   Windows workstation, domain-joined│
   │   LOG01 10.10.10.30   (optional) WEF collector / SIEM  │
   └────────────────────────────────────────────────────────┘
        Domain: lab.local        (invented; not a real domain)
```

Suggested sizing for a modest host: DC 2 vCPU / 4 GB RAM, workstation
2 vCPU / 4 GB, collector 2 vCPU / 4 GB. Evaluation editions of Windows
Server and Windows Enterprise are sufficient for learning.

## Build order

1. **Create the host-only network** (`10.10.10.0/24`, DHCP off — use
   static IPs so log source addresses stay meaningful).
2. **DC01:** install Windows Server, set a static IP and hostname,
   promote to a new forest `lab.local`, let it run DNS for the lab.
   Create OUs (e.g. `Workstations`, `Servers`, `Service Accounts`,
   `Admins`), a few ordinary users, one lab-admin account, and one or
   two service accounts with SPNs — these are the accounts the detection
   scenarios revolve around.
3. **WS01:** install Windows, point DNS at DC01, join `lab.local`.
   Confirm normal Kerberos logons work before touching any auditing.
4. **(Optional) DC02 / LOG01:** a second DC makes legitimate replication
   traffic visible (important for telling DCSync apart from normal
   replication); a collector VM receives forwarded events.
5. **Snapshot everything** as `baseline-clean`.

## Turn on the telemetry the analyzer needs

The analyzer reads Windows Security events **4624, 4625, 4662, 4768,
4769**. Several are not audited usefully by default, so configure
Advanced Audit Policy (Group Policy → Computer Configuration → Policies
→ Windows Settings → Security Settings → Advanced Audit Policy):

| Subcategory | Setting | Events |
|---|---|---|
| Logon | Success + Failure | 4624, 4625 |
| Kerberos Authentication Service | Success + Failure | 4768 (and 4771) |
| Kerberos Service Ticket Operations | Success + Failure | 4769 |
| Directory Service Access | Success (+ Failure) | 4662 |
| Credential Validation | Success + Failure | 4776 (NTLM context) |

Additional pieces:

- **4662 needs a SACL.** Directory Service Access auditing only logs
  object access when a system access control list on the object asks for
  it. Add a SACL on the domain object auditing the replication extended
  rights (`DS-Replication-Get-Changes`, `-All`, `-In-Filtered-Set`) —
  without this, DCSync-style access is invisible.
- **Log size:** raise the Security log maximum size on DCs (e.g. to
  1 GB in the lab) so events survive an investigation window.
- **Sysmon:** install Sysmon (Microsoft Sysinternals) with a maintained
  community config (e.g. SwiftOnSecurity's or Olaf Hartong's
  sysmon-modular) on DCs and workstations. Sysmon adds process, network,
  and LSASS-access telemetry (Event IDs 1, 3, 10, …) that complements —
  not replaces — the native Security events above. Keep the config in
  version control so changes are reviewable.
- **Collection:** either
  - **Windows Event Forwarding (WEF):** configure source-initiated
    subscriptions so DCs/workstations forward Security + Sysmon channels
    to LOG01, all inside the host-only network; or
  - **Local collection:** export from each VM with `wevtutil`
    (see `scripts/collect-logs.sh`) and convert to the analyzer's JSONL
    schema for offline study. Manual export is fine at lab scale and
    makes the data flow easy to understand.

## Verifying the lab works

1. Log on to WS01 as an ordinary user → expect 4768 + 4769 on DC01 and
   4624 on WS01.
2. Type a wrong password twice → expect 4625.
3. If DC02 exists, force replication (`repadmin /syncall`) → expect
   4662 replication access *from a DC*, which the analyzer deliberately
   does **not** flag.
4. Export the events, convert (or use `sample-data/events.jsonl`), and
   run:

   ```bash
   python3 scripts/analyze_logs.py sample-data/events.jsonl
   ```

## Teardown

Power off the VMs when not in use, keep snapshots labelled, and delete
the whole lab folder if you stop using it — it contains credential
material for the lab domain (even if invented) and should be treated
accordingly.
