#!/usr/bin/env python3
"""Generate the synthetic sample event log (seeded, reproducible).

The output mixes ordinary lab activity with one clear instance of each
attack pattern the analyzer detects, so the demo in the README is stable:

    python3 scripts/generate_sample_data.py            # writes sample-data/events.jsonl
    python3 scripts/generate_sample_data.py --stdout   # prints instead

All names, hosts and addresses are invented lab values (10.10.10.0/24
host-only network). No real logs are used anywhere in this project.
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 42
BASE = datetime(2026, 1, 12, 9, 0, 0, tzinfo=timezone.utc)

USERS = ["alice", "bob", "carol", "dave", "erin", "frank"]
SERVICES = [
    "MSSQLSvc/db01.lab.local:1433",
    "HTTP/web01.lab.local",
    "CIFS/file01.lab.local",
    "HOST/app01.lab.local",
    "LDAP/dc01.lab.local",
    "TERMSRV/rds01.lab.local",
    "WSMAN/mgmt01.lab.local",
    "HTTP/intranet.lab.local",
]


def ts(offset_minutes: int) -> str:
    return (BASE + timedelta(minutes=offset_minutes)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def generate(seed: int = SEED) -> list[dict]:
    rng = random.Random(seed)
    events: list[dict] = []

    # --- Benign activity -------------------------------------------------
    # Normal AES Kerberos: TGT (4768, pre-auth required) + a couple of
    # AES service tickets (4769, 0x12) per user.
    for i, user in enumerate(USERS):
        events.append({
            "timestamp": ts(i * 7), "event_id": 4768, "account": user,
            "source_ip": f"10.10.10.{20 + i}", "computer": "DC01",
            "is_domain_controller": True, "pre_auth_required": True,
            "ticket_encryption": "0x12",
        })
        for j in range(2):
            events.append({
                "timestamp": ts(i * 7 + j + 1), "event_id": 4769,
                "account": user, "source_ip": f"10.10.10.{20 + i}",
                "computer": "DC01", "is_domain_controller": True,
                "service_name": SERVICES[(i + j) % 3],
                "ticket_encryption": "0x12",
            })
        # Interactive Kerberos logon on their own workstation.
        events.append({
            "timestamp": ts(i * 7 + 3), "event_id": 4624, "account": user,
            "source_ip": f"10.10.10.{20 + i}", "computer": f"WS0{i + 1}",
            "logon_type": 2, "auth_package": "Kerberos",
            "privileged": False,
        })

    # A couple of ordinary typos: 4625, one account, own workstation.
    for k in range(2):
        events.append({
            "timestamp": ts(50 + k), "event_id": 4625, "account": "alice",
            "source_ip": "10.10.10.20", "computer": "WS01",
            "logon_type": 2, "auth_package": "Kerberos",
            "failure_reason": "bad password",
        })

    # Expected DC-to-DC replication (4662 from a domain controller):
    # must NOT be flagged as DCSync.
    events.append({
        "timestamp": ts(55), "event_id": 4662, "account": "DC02$",
        "source_ip": "10.10.10.11", "computer": "DC01",
        "is_domain_controller": True, "object_type": "domainDNS",
        "properties": ["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                       "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"],
    })

    # One legacy RC4 ticket (below the Kerberoasting threshold).
    events.append({
        "timestamp": ts(58), "event_id": 4769, "account": "erin",
        "source_ip": "10.10.10.24", "computer": "DC01",
        "is_domain_controller": True,
        "service_name": "HTTP/legacy.lab.local",
        "ticket_encryption": "0x17",
    })

    # --- Attack-pattern activity (synthetic, lab-scoped) -----------------
    attacker_ip = "10.10.10.99"

    # Kerberoasting shape: one account, many RC4 tickets, many services.
    for j, service in enumerate(SERVICES):
        events.append({
            "timestamp": ts(60 + j), "event_id": 4769, "account": "mallory",
            "source_ip": attacker_ip, "computer": "DC01",
            "is_domain_controller": True, "service_name": service,
            "ticket_encryption": "0x17",
        })

    # AS-REP roasting exposure: pre-auth disabled service account.
    for j in range(2):
        events.append({
            "timestamp": ts(75 + j), "event_id": 4768,
            "account": "svc-legacy", "source_ip": attacker_ip,
            "computer": "DC01", "is_domain_controller": True,
            "pre_auth_required": False, "ticket_encryption": "0x17",
        })

    # Pass-the-hash shape: type-3 NTLM as several accounts, one source,
    # including a privileged account.
    for j, user in enumerate(["alice", "carol", "dave", "lab-admin"]):
        events.append({
            "timestamp": ts(80 + j), "event_id": 4624, "account": user,
            "source_ip": attacker_ip, "computer": "FILE01",
            "logon_type": 3, "auth_package": "NTLM",
            "privileged": user == "lab-admin",
        })

    # Password spraying shape: failures across many accounts, one source,
    # few attempts each (stays under typical lockout thresholds).
    spray_targets = USERS + ["grace", "heidi", "ivan", "judy"]
    minute = 90
    for user in spray_targets:
        for _ in range(2):
            events.append({
                "timestamp": ts(minute), "event_id": 4625, "account": user,
                "source_ip": attacker_ip, "computer": "DC01",
                "logon_type": 3, "auth_package": "NTLM",
                "failure_reason": "bad password",
            })
            minute += 1

    # DCSync shape: replication GUIDs requested from a workstation by a
    # regular user account.
    events.append({
        "timestamp": ts(120), "event_id": 4662, "account": "mallory",
        "source_ip": attacker_ip, "computer": "WS99",
        "is_domain_controller": False, "object_type": "domainDNS",
        "properties": ["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                       "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
                       "89e95b76-444d-4c62-991a-0facbeda640c"],
    })

    # Deterministic shuffle so the file is not grouped by scenario, then
    # sort by timestamp like a real export would be.
    rng.shuffle(events)
    events.sort(key=lambda e: e["timestamp"])
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stdout", action="store_true",
                        help="print JSONL instead of writing the file")
    parser.add_argument("--output",
                        default=str(Path(__file__).resolve().parent.parent
                                    / "sample-data" / "events.jsonl"))
    args = parser.parse_args()

    lines = [json.dumps(e, sort_keys=True) for e in generate()]
    if args.stdout:
        print("\n".join(lines))
    else:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text("\n".join(lines) + "\n",
                                     encoding="utf-8")
        print(f"wrote {len(lines)} events to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
