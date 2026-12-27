#!/usr/bin/env python3
"""Defensive Active Directory log analyzer (stdlib only).

Reads synthetic / exported Windows Security events as JSON Lines and flags
five well-known AD attack *patterns* from their telemetry:

  1. Kerberoasting        - many 4769 RC4 service-ticket requests
  2. AS-REP roasting      - 4768 where Kerberos pre-authentication was
                             not required for the account
  3. Pass-the-hash (ind.) - 4624 type-3 NTLM logons with anomalies
  4. Password spraying    - many 4625 failures across accounts, one source
  5. DCSync (indicators)  - 4662 directory-replication GUIDs from a non-DC

This is a detection / learning tool for an isolated home lab and for
synthetic data. A finding is an *indicator to investigate*, not proof of
compromise: every rule below can fire on legitimate administration.

Event schema (one JSON object per line; unknown fields are ignored):

    {
      "timestamp": "2026-01-01T09:00:00Z",
      "event_id": 4769,
      "account": "alice",
      "source_ip": "10.10.10.20",
      "workstation": "WS01",
      "computer": "DC01",
      "is_domain_controller": true,
      "logon_type": 3,
      "auth_package": "NTLM",
      "ticket_encryption": "0x17",          // or "RC4-HMAC"
      "service_name": "MSSQLSvc/db01",
      "pre_auth_required": true,
      "object_type": "domainDNS",
      "properties": ["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"],
      "privileged": false
    }

Usage:
    python3 scripts/analyze_logs.py sample-data/events.jsonl
    python3 scripts/analyze_logs.py sample-data/events.jsonl --format json
    python3 scripts/analyze_logs.py sample-data/events.jsonl --format both
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

Event = dict[str, Any]
Finding = dict[str, Any]

# Directory-replication extended-right GUIDs seen in Event 4662
# (DS-Replication-Get-Changes / -All / -In-Filtered-Set).
REPLICATION_GUIDS = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
    "89e95b76-444d-4c62-991a-0facbeda640c",
}

RC4_VALUES = {"0x17", "23", "rc4", "rc4-hmac", "rc4_hmac"}

MITRE = {
    "kerberoasting": "T1558.003",
    "asrep_roasting": "T1558.004",
    "pass_the_hash": "T1550.002",
    "password_spraying": "T1110.003",
    "dcsync": "T1003.006",
}


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------

def parse_events(lines: Iterable[str]) -> list[Event]:
    """Parse JSONL text lines into events, skipping blank lines.

    Raises ValueError with the 1-based line number on malformed JSON so a
    bad export fails loudly instead of silently dropping evidence.
    """
    events: list[Event] = []
    for lineno, line in enumerate(lines, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {lineno}: invalid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"line {lineno}: expected a JSON object")
        events.append(obj)
    return events


def load_events(path: str | Path) -> list[Event]:
    with open(path, encoding="utf-8") as fh:
        return parse_events(fh)


def _event_id(event: Event) -> int | None:
    try:
        return int(event.get("event_id"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _finding(technique: str, title: str, severity: str,
             summary: str, evidence: dict[str, Any]) -> Finding:
    return {
        "technique": technique,
        "title": title,
        "mitre_attack": MITRE[technique],
        "severity": severity,
        "summary": summary,
        "evidence": evidence,
    }


# --------------------------------------------------------------------------
# Detectors (pure functions: events in, findings out)
# --------------------------------------------------------------------------

def detect_kerberoasting(events: list[Event], threshold: int = 5) -> list[Finding]:
    """Many 4769 service-ticket requests using RC4 from one account.

    RC4 (etype 0x17) tickets are the crackable ones attackers request in
    bulk; modern domains should mostly issue AES (0x11/0x12). A burst of
    RC4 requests for *distinct* services from a single account is the
    classic signal. Legitimate legacy apps can also request RC4, hence
    "indicator", and hence the distinct-service requirement.
    """
    by_account: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if _event_id(e) != 4769:
            continue
        enc = str(e.get("ticket_encryption", "")).strip().lower()
        if enc in RC4_VALUES:
            by_account[str(e.get("account", "unknown"))].append(e)

    findings = []
    for account, hits in sorted(by_account.items()):
        services = sorted({str(h.get("service_name", "")) for h in hits} - {""})
        if len(hits) >= threshold and len(services) >= threshold:
            findings.append(_finding(
                "kerberoasting", "Possible Kerberoasting", "high",
                f"{account} requested {len(hits)} RC4 service tickets "
                f"for {len(services)} distinct services (Event 4769).",
                {"account": account, "rc4_ticket_requests": len(hits),
                 "distinct_services": services,
                 "source_ips": sorted({str(h.get('source_ip', '')) for h in hits} - {""})},
            ))
    return findings


def detect_asrep_roasting(events: list[Event]) -> list[Finding]:
    """4768 TGT requests for accounts with pre-authentication disabled.

    Such accounts can be AS-REP roasted: anyone can request material that
    can be cracked offline. The fix is configuration (require pre-auth),
    so each affected account is reported once.
    """
    accounts: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if _event_id(e) == 4768 and e.get("pre_auth_required") is False:
            accounts[str(e.get("account", "unknown"))].append(e)

    return [
        _finding(
            "asrep_roasting", "AS-REP roasting exposure", "high",
            f"{account} has Kerberos pre-authentication disabled and "
            f"received {len(hits)} TGT response(s) (Event 4768).",
            {"account": account, "tgt_requests": len(hits),
             "source_ips": sorted({str(h.get('source_ip', '')) for h in hits} - {""})},
        )
        for account, hits in sorted(accounts.items())
    ]


def detect_pass_the_hash(events: list[Event], distinct_threshold: int = 3) -> list[Finding]:
    """4624 type-3 (network) NTLM logons with pass-the-hash anomalies.

    PtH cannot be proven from 4624 alone. Two weak signals are combined:
    (a) one source performing type-3 NTLM logons as >= N distinct
    accounts (hash reuse / lateral movement shape), and (b) a privileged
    account logging on type-3 via NTLM at all, where Kerberos is expected.
    """
    type3_ntlm = [
        e for e in events
        if _event_id(e) == 4624
        and e.get("logon_type") == 3
        and str(e.get("auth_package", "")).upper() == "NTLM"
    ]

    findings = []
    by_source: dict[str, list[Event]] = defaultdict(list)
    for e in type3_ntlm:
        by_source[str(e.get("source_ip", "unknown"))].append(e)

    for source, hits in sorted(by_source.items()):
        accounts = sorted({str(h.get("account", "")) for h in hits} - {""})
        if len(accounts) >= distinct_threshold:
            findings.append(_finding(
                "pass_the_hash", "Possible pass-the-hash / lateral movement",
                "medium",
                f"{source} made type-3 NTLM logons as {len(accounts)} "
                f"distinct accounts (Event 4624).",
                {"source_ip": source, "distinct_accounts": accounts,
                 "logons": len(hits)},
            ))

    privileged = [e for e in type3_ntlm if e.get("privileged") is True]
    for account in sorted({str(e.get("account", "")) for e in privileged} - {""}):
        hits = [e for e in privileged if str(e.get("account")) == account]
        findings.append(_finding(
            "pass_the_hash", "Privileged account used NTLM network logon",
            "medium",
            f"Privileged account {account} logged on type-3 via NTLM "
            f"{len(hits)} time(s); Kerberos is expected (Event 4624).",
            {"account": account, "logons": len(hits),
             "source_ips": sorted({str(h.get('source_ip', '')) for h in hits} - {""})},
        ))
    return findings


def detect_password_spraying(events: list[Event], failure_threshold: int = 5,
                             account_threshold: int = 4) -> list[Finding]:
    """Many 4625 failures spread across accounts from one source.

    Spraying tries few passwords against many accounts to stay under
    per-account lockout thresholds, so the shape is: high failure count,
    high distinct-account count, single source. Contrast brute force
    (many failures, one account), which this rule deliberately ignores.
    """
    by_source: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if _event_id(e) == 4625:
            by_source[str(e.get("source_ip", "unknown"))].append(e)

    findings = []
    for source, hits in sorted(by_source.items()):
        accounts = sorted({str(h.get("account", "")) for h in hits} - {""})
        if len(hits) >= failure_threshold and len(accounts) >= account_threshold:
            findings.append(_finding(
                "password_spraying", "Possible password spraying", "high",
                f"{source} caused {len(hits)} failed logons across "
                f"{len(accounts)} accounts (Event 4625).",
                {"source_ip": source, "failures": len(hits),
                 "distinct_accounts": accounts,
                 "failures_per_account": dict(Counter(
                     str(h.get("account", "")) for h in hits))},
            ))
    return findings


def detect_dcsync(events: list[Event]) -> list[Finding]:
    """4662 with replication GUIDs requested by a non-domain-controller.

    Only DCs (and a small set of sync services) should ever hold
    DS-Replication-Get-Changes* rights. The same access from a workstation
    or a regular user account is a high-severity DCSync indicator.
    """
    findings = []
    for e in events:
        if _event_id(e) != 4662:
            continue
        props = {str(p).strip().lower().strip("{}")
                 for p in e.get("properties", []) or []}
        matched = sorted(props & REPLICATION_GUIDS)
        if not matched:
            continue
        if e.get("is_domain_controller") is True:
            continue  # expected replication between DCs
        account = str(e.get("account", "unknown"))
        findings.append(_finding(
            "dcsync", "Possible DCSync (replication from non-DC)", "critical",
            f"{account} on {e.get('computer', 'unknown')} requested "
            f"directory replication rights (Event 4662) from a "
            f"non-domain-controller.",
            {"account": account, "computer": e.get("computer"),
             "source_ip": e.get("source_ip"),
             "replication_guids": matched,
             "timestamp": e.get("timestamp")},
        ))
    return findings


# --------------------------------------------------------------------------
# Orchestration / reporting
# --------------------------------------------------------------------------

DETECTORS = (
    detect_kerberoasting,
    detect_asrep_roasting,
    detect_pass_the_hash,
    detect_password_spraying,
    detect_dcsync,
)


def analyze(events: list[Event]) -> dict[str, Any]:
    findings: list[Finding] = []
    for detector in DETECTORS:
        findings.extend(detector(events))
    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (severity_rank.get(f["severity"], 9),
                                 f["technique"]))
    return {
        "events_analyzed": len(events),
        "event_id_counts": dict(sorted(
            Counter(str(_event_id(e)) for e in events).items())),
        "finding_count": len(findings),
        "findings": findings,
        "note": "Findings are indicators to investigate, not proof of "
                "compromise. Data may be synthetic (see README).",
    }


def render_text(report: dict[str, Any]) -> str:
    lines = [
        "AD attack-pattern analysis",
        "=" * 28,
        f"Events analyzed: {report['events_analyzed']}",
        f"Findings:        {report['finding_count']}",
        "",
    ]
    if not report["findings"]:
        lines.append("No attack patterns matched the detection rules.")
    for i, f in enumerate(report["findings"], start=1):
        lines += [
            f"[{i}] {f['severity'].upper()}  {f['title']}  "
            f"(MITRE {f['mitre_attack']})",
            f"    {f['summary']}",
            f"    Evidence: {json.dumps(f['evidence'], sort_keys=True)}",
            "",
        ]
    lines.append(report["note"])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("input", help="JSONL event log to analyze")
    parser.add_argument("--format", choices=("text", "json", "both"),
                        default="both",
                        help="output format (default: both)")
    parser.add_argument("--output", help="also write the JSON report here")
    args = parser.parse_args(argv)

    try:
        events = load_events(args.input)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = analyze(events)
    if args.format in ("text", "both"):
        print(render_text(report))
    if args.format in ("json", "both"):
        if args.format == "both":
            print("\n--- JSON report ---")
        print(json.dumps(report, indent=2, sort_keys=True))
    if args.output:
        Path(args.output).write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
    # Exit 1 when findings exist so the script composes in shell pipelines.
    return 1 if report["finding_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
