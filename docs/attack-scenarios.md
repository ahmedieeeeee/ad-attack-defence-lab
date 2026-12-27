# Attack scenarios — what they look like in telemetry

Detection-focused notes for five classic Active Directory techniques.
Each entry covers: what the technique is at a conceptual level, why it
works, **which events it produces**, how this project's analyzer rules
on it, likely false positives, and the defensive fix.

> **Scope:** defensive and lab-scoped. This document deliberately does
> **not** contain step-by-step exploitation instructions, tool commands,
> or guidance for use against real targets. Learn the telemetry in the
> isolated lab described in `lab-setup.md`; apply the defences anywhere
> you are authorised to defend.

## Summary

| Technique | MITRE ATT&CK | Key events | Analyzer signal |
|---|---|---|---|
| Kerberoasting | T1558.003 | 4769 | Many RC4 (0x17) tickets, many services, one account |
| AS-REP roasting | T1558.004 | 4768 | TGT issued where pre-auth not required |
| Pass-the-hash | T1550.002 | 4624 (type 3, NTLM), 4776 | Type-3 NTLM anomalies / many accounts, one source |
| Password spraying | T1110.003 | 4625 | Many failures, many accounts, one source |
| DCSync | T1003.006 | 4662 | Replication GUIDs requested by a non-DC |

---

## 1. Kerberoasting — T1558.003

**Concept.** Any authenticated domain user can request a Kerberos
service ticket (TGS) for an account that has a Service Principal Name
(SPN). Part of that ticket is encrypted with a key derived from the
service account's password. If the ticket uses the legacy RC4
encryption type and the password is weak, the ticket material can be
cracked offline — the DC never sees the cracking.

**Telemetry.**
- Event **4769** (service ticket requested) on the DC, with
  Ticket Encryption Type `0x17` (RC4-HMAC) instead of AES `0x11/0x12`.
- Volume and breadth: one account requesting tickets for *many distinct
  services* in a short window, especially services it never normally
  uses.
- Service names that are high-value (database, admin tooling) raise
  priority.

**Analyzer rule.** ≥5 RC4 4769s from one account covering ≥5 distinct
services (`detect_kerberoasting`, threshold configurable in code).

**False positives.** Legacy applications that genuinely only support
RC4; vulnerability scanners; a busy admin tool. Baseline which accounts
normally request RC4 before alerting on it.

**Defence.** Long, random passwords (25+ chars) or group Managed
Service Accounts (gMSA) for service accounts; disable RC4 domain-wide
where possible (AES-only Kerberos policy); remove unused SPNs; monitor
4769 RC4 volume per account.

## 2. AS-REP roasting — T1558.004

**Concept.** Kerberos pre-authentication normally proves the requester
knows the password before the DC issues a ticket-granting ticket (TGT).
If an account has *"Do not require Kerberos preauthentication"* set,
anyone can request AS-REP material for it and crack it offline — no
valid credentials needed to start.

**Telemetry.**
- Event **4768** (TGT requested) for an account whose
  `DoesNotRequirePreAuth` flag is set; in raw events, pre-auth type
  fields show none was performed.
- Requests from unusual sources, or for accounts that rarely log on.

**Analyzer rule.** Any 4768 where `pre_auth_required` is false,
reported once per affected account — this is as much a *configuration*
finding as an attack finding.

**False positives.** Very few legitimate reasons exist for the flag
(some legacy interop). Treat every hit as a fix-it item.

**Defence.** Clear the flag everywhere; audit for it regularly
(`Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}`); strong
passwords on any account that truly needs it.

## 3. Pass-the-hash — T1550.002

**Concept.** NTLM authentication accepts a hash of the password as
proof of identity, so a stolen NTLM hash can be replayed to log on to
other machines as that user without knowing the plaintext password.
This is a lateral-movement technique: the theft happens elsewhere
(e.g. from LSASS memory, which Sysmon Event 10 can help detect).

**Telemetry.**
- Event **4624** with Logon Type **3** (network) and Authentication
  Package **NTLM**, where Kerberos would be expected in a healthy
  domain.
- One source authenticating as *many different accounts*, or a
  privileged account arriving via NTLM from a workstation.
- Event **4776** (NTLM credential validation) on the DC corroborates.
- Honest limit: 4624 alone **cannot prove** pass-the-hash — legitimate
  NTLM still exists. These are indicators to investigate.

**Analyzer rule.** ≥3 distinct accounts with type-3 NTLM logons from one
source, **or** any privileged account doing a type-3 NTLM logon.

**False positives.** Legacy apps, non-domain devices, some management
tooling, IP-address-based access (which forces NTLM).

**Defence.** Restrict/audit NTLM, prefer Kerberos; LSA protection and
Credential Guard; tiered administration so privileged hashes never land
on workstations; unique local admin passwords (LAPS); SMB signing.

## 4. Password spraying — T1110.003

**Concept.** Instead of many passwords against one account (brute
force, which trips lockouts), spraying tries one or a few common
passwords against *many* accounts, staying under per-account lockout
thresholds while still finding weak passwords at scale.

**Telemetry.**
- Event **4625** (failed logon) — many failures, **many distinct
  accounts**, one source address, low failures-per-account.
- Often logon type 3 (network) and NTLM, at a steady, throttled pace.
- A success (4624) from the same source after a run of failures is the
  escalation that matters most.

**Analyzer rule.** ≥5 failures across ≥4 distinct accounts from one
source. Many failures against a *single* account deliberately do not
match — that is a different shape (brute force) and a different rule.

**False positives.** A misconfigured service retrying with stale
credentials (usually one account), a NAT gateway aggregating many real
users, a broken SSO integration.

**Defence.** MFA everywhere (especially remote access); long passwords
+ banned-password lists; account lockout + smart lockout; alert on
4625 breadth per source, not just volume per account.

## 5. DCSync — T1003.006

**Concept.** Domain controllers replicate directory data to each other
using the Directory Replication Service protocol. An account that holds
replication rights (`DS-Replication-Get-Changes` and especially
`-All`) can *ask a DC to replicate password hashes to it*, impersonating
a DC. It requires already-privileged access — it is a credential-theft
and persistence step, not an initial-access one.

**Telemetry.**
- Event **4662** (object access) on a DC where the Properties field
  contains the replication extended-right GUIDs:
  - `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` — DS-Replication-Get-Changes
  - `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` — DS-Replication-Get-Changes-All
  - `89e95b76-444d-4c62-991a-0facbeda640c` — DS-Replication-Get-Changes-In-Filtered-Set
- The requester is **not a domain controller** (workstation, member
  server, or ordinary user account).
- Requires the Directory Service Access audit policy **and** a SACL on
  the domain object, or nothing is logged (see `lab-setup.md`).

**Analyzer rule.** 4662 containing any replication GUID where
`is_domain_controller` is not true. DC-to-DC replication is explicitly
ignored.

**False positives.** Directory-sync products (e.g. identity sync
services) legitimately hold replication rights — allow-list those
specific accounts/hosts, never the behaviour in general.

**Defence.** Audit who holds replication rights and remove everyone
except DCs and named sync services; protect Domain Admins membership;
tiered administration; alert on 4662 replication GUIDs from non-DCs as
critical.

---

## How the sample data exercises these

`scripts/generate_sample_data.py` (seeded, reproducible) produces 63
synthetic events: ordinary AES Kerberos logons, a couple of password
typos, legitimate DC-to-DC replication, one legacy RC4 ticket — plus one
clear instance of each pattern above from `10.10.10.99`. The analyzer
flags 6 findings (pass-the-hash matches two sub-rules) and, just as
importantly, does **not** flag the benign look-alikes. See the README
for the demo output.
