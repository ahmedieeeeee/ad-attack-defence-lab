#!/usr/bin/env bash
# hardening-audit.sh — print a read-only AD hardening audit checklist.
#
# This is a Linux/macOS-side helper: it prints the checks from
# docs/hardening-checklist.md as commands to run *manually* on the lab DC
# (PowerShell / Group Policy), plus local checks on this repo's sample
# data. It changes nothing, on any machine, ever.
#
# Usage: bash scripts/hardening-audit.sh
set -euo pipefail

cat <<'EOF'
AD hardening audit — run each check manually on the LAB domain controller
==========================================================================

Accounts & Kerberos
  [ ] Accounts with pre-authentication disabled (AS-REP roasting risk):
        Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true}
  [ ] Service accounts with SPNs and old passwords (Kerberoasting risk):
        Get-ADUser -Filter {ServicePrincipalName -ne "$null"} `
          -Properties ServicePrincipalName, PasswordLastSet
  [ ] Members of Domain Admins / Enterprise Admins (keep near-empty):
        Get-ADGroupMember "Domain Admins" -Recursive
  [ ] Replication rights holders (DCSync risk) — expect DCs + sync only:
        (Get-Acl "AD:\DC=lab,DC=local").Access |
          Where-Object { $_.ObjectType -eq `
            "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2" }

Policy (Group Policy / Default Domain Policy)
  [ ] Password policy: length >= 14, history, complexity or blocklist
  [ ] Account lockout threshold + duration set (spraying friction)
  [ ] Kerberos encryption: AES256/AES128 only, RC4 disabled where possible
  [ ] NTLM: restrict/audit outbound + inbound NTLM (pass-the-hash friction)
  [ ] LSA protection (RunAsPPL) and Credential Guard on workstations
  [ ] Tiered administration: no Domain Admin logons on workstations

Logging (so the analyzer has something to see)
  [ ] Advanced audit policy: Logon, Kerberos Authentication Service,
      Kerberos Service Ticket Operations, Directory Service Access
  [ ] SACL on the domain object for replication extended rights (4662)
  [ ] Sysmon installed with a maintained config; WEF to a collector VM
  [ ] Security log size large enough to retain the investigation window

Full mapping to NIST CSF 2.0 and CIS Controls: docs/hardening-checklist.md
EOF

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sample="${script_dir}/../sample-data/events.jsonl"
if [[ -f "$sample" ]]; then
    echo
    echo "Local check: analyzer against the bundled synthetic sample data"
    echo "------------------------------------------------------------------"
    python3 "${script_dir}/analyze_logs.py" "$sample" --format text || true
fi
