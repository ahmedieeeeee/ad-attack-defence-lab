# Hardening checklist — mapped to NIST CSF 2.0 and CIS Controls

A practical AD hardening checklist for the lab domain, with each item
mapped to a **NIST Cybersecurity Framework 2.0** function/category and
the most relevant **CIS Critical Security Controls v8** control. The
mapping is a learning aid — it shows *why* each control exists in a
recognised framework, not a compliance claim. No organisation was
assessed; nothing here certifies compliance with either framework.

NIST CSF 2.0 functions: **GV** Govern, **ID** Identify, **PR** Protect,
**DE** Detect, **RS** Respond, **RC** Recover.

## GV — Govern

| # | Check | NIST CSF | CIS v8 |
|---|---|---|---|
| G1 | Document who owns the AD environment, who may change GPOs, and how changes are reviewed | GV.RR, GV.PO | 3 (Data Protection), 5 (Account Mgmt) |
| G2 | Keep an approved list of privileged groups and review membership on a schedule | GV.RR, GV.SC | 5, 6 (Access Control Mgmt) |
| G3 | Define lab/production separation rules (this lab: host-only, snapshots, no real credentials) | GV.PO, GV.RM | 3, 13 (Network Monitoring & Defense) |

## ID — Identify

| # | Check | NIST CSF | CIS v8 |
|---|---|---|---|
| I1 | Inventory DCs, member servers, workstations, and service accounts (with SPNs) | ID.AM-01/02 | 1 (Asset Inventory), 2 (Software Inventory) |
| I2 | List accounts with Kerberos pre-authentication disabled | ID.RA | 5 |
| I3 | List every holder of directory-replication rights (DCSync exposure) | ID.RA, ID.AM | 5, 6 |
| I4 | Identify where NTLM and RC4 are still genuinely required (legacy dependencies) | ID.RA | 2, 4 (Secure Configuration) |
| I5 | Record which accounts are privileged and where they are allowed to log on (tiering model) | ID.AM, ID.RA | 5, 6 |

## PR — Protect

| # | Check | NIST CSF | CIS v8 |
|---|---|---|---|
| P1 | Require Kerberos pre-authentication on **all** accounts (kills AS-REP roasting) | PR.AA | 5, 6 |
| P2 | Service accounts: gMSA where possible, else 25+ character random passwords, rotated | PR.AA | 5 |
| P3 | Kerberos encryption policy: AES128/AES256 only; disable RC4 where dependencies allow | PR.AA, PR.DS | 4, 6 |
| P4 | Restrict and audit NTLM (inbound/outbound); prefer Kerberos; SMB signing required | PR.AA, PR.IR | 4, 13 |
| P5 | Password policy: length ≥14, banned-password list, history; MFA for remote/admin access | PR.AA | 5, 6 |
| P6 | Account lockout threshold/duration + smart lockout where available (spraying friction) | PR.AA | 5 |
| P7 | Tiered administration: Domain Admins never log on to workstations; PAWs for admin tasks | PR.AA, PR.IR | 5, 6 |
| P8 | LSA protection (RunAsPPL) + Credential Guard on workstations/servers; LAPS for local admins | PR.AA, PR.DS | 4, 5 |
| P9 | Least privilege on replication rights: DCs + named sync services only | PR.AA | 6 |
| P10 | Patch DCs/workstations; harden GPOs from a recognised baseline (e.g. CIS Benchmarks) | PR.IR, PR.PS | 4, 7 (Vuln Mgmt) |
| P11 | Segment DCs; only required ports/protocols reach them; no internet browsing from DCs | PR.IR | 13 |

## DE — Detect

| # | Check | NIST CSF | CIS v8 |
|---|---|---|---|
| D1 | Advanced audit policy on: Logon, Kerberos Authentication Service, Kerberos Service Ticket Operations, Directory Service Access, Credential Validation | DE.CM | 8 (Audit Log Mgmt) |
| D2 | SACL on the domain object for replication extended rights so 4662 actually fires | DE.CM | 8 |
| D3 | Sysmon on DCs + workstations with a maintained, version-controlled config | DE.CM | 8, 10 (Malware Defenses) |
| D4 | Forward Security + Sysmon channels (WEF) to a collector; protect and size logs for the investigation window | DE.CM | 8 |
| D5 | Alert rules for the five patterns in `attack-scenarios.md` (4769 RC4 bursts, 4768 no-pre-auth, 4624 type-3 NTLM anomalies, 4625 spraying shape, 4662 replication from non-DC) | DE.CM, DE.AE | 8, 13 |
| D6 | Baseline normal RC4/NTLM use so alerts have a false-positive reference | DE.AE | 8 |
| D7 | Review privileged-group changes (4728/4732/4756) and new SPNs regularly | DE.CM | 5, 8 |

## RS — Respond

| # | Check | NIST CSF | CIS v8 |
|---|---|---|---|
| R1 | Written playbook per technique: what to check, what to disable/reset, in what order (e.g. DCSync ⇒ assume hash theft ⇒ reset krbtgt twice, per Microsoft guidance) | RS.MA, RS.AN | 17 (Incident Response Mgmt) |
| R2 | Ability to disable accounts, force password resets, and isolate a workstation quickly | RS.MI | 17 |
| R3 | Preserve evidence before rebuilding: export Security/Sysmon logs, snapshot the VM in the lab | RS.AN | 8, 17 |
| R4 | After an incident, feed what was learned back into the DE rules and this checklist | RS.IM | 17 |

## RC — Recover (brief)

| # | Check | NIST CSF | CIS v8 |
|---|---|---|---|
| C1 | Tested backups of DCs / system state; documented forest-recovery order | RC.RP | 11 (Data Recovery) |
| C2 | In the lab: known-good snapshots (`baseline-clean`) to revert to | RC.RP | 11 |

---

## Using this in the lab

`scripts/hardening-audit.sh` prints the manual PowerShell/GPO checks
behind items I2, I3, P1–P6 and D1–D2, then runs the analyzer against
the bundled sample data. Work through the checklist against the lab
domain, break one item at a time (e.g. disable pre-auth on a throwaway
account), and confirm the corresponding detection fires — that
break/fix/verify loop is the point of the lab.
