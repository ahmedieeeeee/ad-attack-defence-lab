"""Unit tests for scripts/analyze_logs.py (stdlib unittest only).

Run from the project root:
    python3 -m unittest discover -s tests -v
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import analyze_logs as az  # noqa: E402
import generate_sample_data as gen  # noqa: E402


def ev(event_id, **fields):
    base = {"timestamp": "2026-01-12T09:00:00Z", "event_id": event_id,
            "account": "alice", "source_ip": "10.10.10.20"}
    base.update(fields)
    return base


class TestParsing(unittest.TestCase):
    def test_parse_skips_blank_lines(self):
        lines = ['{"event_id": 4624}', "", "  ", '{"event_id": 4625}']
        self.assertEqual(len(az.parse_events(lines)), 2)

    def test_parse_rejects_malformed_json_with_line_number(self):
        with self.assertRaisesRegex(ValueError, "line 2"):
            az.parse_events(['{"event_id": 4624}', "not json"])

    def test_parse_rejects_non_object(self):
        with self.assertRaises(ValueError):
            az.parse_events(["[1, 2, 3]"])


class TestKerberoasting(unittest.TestCase):
    def rc4_tickets(self, account="mallory", count=6, enc="0x17"):
        return [ev(4769, account=account, service_name=f"SVC{i}/host",
                   ticket_encryption=enc) for i in range(count)]

    def test_flags_many_rc4_distinct_services(self):
        findings = az.detect_kerberoasting(self.rc4_tickets())
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["mitre_attack"], "T1558.003")
        self.assertEqual(findings[0]["evidence"]["rc4_ticket_requests"], 6)

    def test_aes_tickets_not_flagged(self):
        self.assertEqual(
            az.detect_kerberoasting(self.rc4_tickets(enc="0x12")), [])

    def test_below_threshold_not_flagged(self):
        self.assertEqual(
            az.detect_kerberoasting(self.rc4_tickets(count=3)), [])

    def test_same_service_repeated_not_flagged(self):
        events = [ev(4769, account="mallory",
                     service_name="MSSQLSvc/db01", ticket_encryption="RC4-HMAC")
                  for _ in range(8)]
        self.assertEqual(az.detect_kerberoasting(events), [])


class TestAsRepRoasting(unittest.TestCase):
    def test_flags_preauth_disabled_account_once(self):
        events = [ev(4768, account="svc-legacy", pre_auth_required=False),
                  ev(4768, account="svc-legacy", pre_auth_required=False)]
        findings = az.detect_asrep_roasting(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["evidence"]["tgt_requests"], 2)

    def test_preauth_required_not_flagged(self):
        events = [ev(4768, account="alice", pre_auth_required=True)]
        self.assertEqual(az.detect_asrep_roasting(events), [])


class TestPassTheHash(unittest.TestCase):
    def type3_ntlm(self, account, source="10.10.10.99", privileged=False):
        return ev(4624, account=account, source_ip=source, logon_type=3,
                  auth_package="NTLM", privileged=privileged)

    def test_flags_many_accounts_from_one_source(self):
        events = [self.type3_ntlm(a) for a in ("alice", "bob", "carol")]
        findings = az.detect_pass_the_hash(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["mitre_attack"], "T1550.002")

    def test_kerberos_type3_not_flagged(self):
        events = [ev(4624, account=a, logon_type=3,
                     auth_package="Kerberos")
                  for a in ("alice", "bob", "carol", "dave")]
        self.assertEqual(az.detect_pass_the_hash(events), [])

    def test_privileged_ntlm_flagged_even_alone(self):
        events = [self.type3_ntlm("lab-admin", privileged=True)]
        findings = az.detect_pass_the_hash(events)
        self.assertEqual(len(findings), 1)
        self.assertIn("Privileged", findings[0]["title"])


class TestPasswordSpraying(unittest.TestCase):
    def failures(self, accounts, per_account=2, source="10.10.10.99"):
        return [ev(4625, account=a, source_ip=source)
                for a in accounts for _ in range(per_account)]

    def test_flags_spray_across_accounts(self):
        findings = az.detect_password_spraying(
            self.failures(["a", "b", "c", "d", "e"]))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["evidence"]["failures"], 10)

    def test_brute_force_single_account_not_spraying(self):
        # Many failures, one account = brute force shape, not spraying.
        self.assertEqual(
            az.detect_password_spraying(self.failures(["alice"], 20)), [])

    def test_few_typos_not_flagged(self):
        self.assertEqual(
            az.detect_password_spraying(self.failures(["alice"], 2)), [])


class TestDcSync(unittest.TestCase):
    GUID = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"

    def test_flags_replication_from_workstation(self):
        events = [ev(4662, account="mallory", computer="WS99",
                     is_domain_controller=False, properties=[self.GUID])]
        findings = az.detect_dcsync(events)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "critical")

    def test_dc_to_dc_replication_not_flagged(self):
        events = [ev(4662, account="DC02$", computer="DC01",
                     is_domain_controller=True, properties=[self.GUID])]
        self.assertEqual(az.detect_dcsync(events), [])

    def test_unrelated_4662_not_flagged(self):
        events = [ev(4662, account="alice", computer="WS01",
                     is_domain_controller=False,
                     properties=["00000000-0000-0000-0000-000000000000"])]
        self.assertEqual(az.detect_dcsync(events), [])


class TestEndToEnd(unittest.TestCase):
    def test_sample_generator_is_deterministic(self):
        self.assertEqual(gen.generate(), gen.generate())

    def test_sample_data_flags_all_five_techniques(self):
        report = az.analyze(gen.generate())
        techniques = {f["technique"] for f in report["findings"]}
        self.assertEqual(techniques, {
            "kerberoasting", "asrep_roasting", "pass_the_hash",
            "password_spraying", "dcsync"})
        # 5 techniques; pass-the-hash yields 2 findings (multi-account +
        # privileged) on the sample data.
        self.assertEqual(report["finding_count"], 6)

    def test_benign_only_events_produce_no_findings(self):
        events = [
            ev(4768, account="alice", pre_auth_required=True),
            ev(4769, account="alice", service_name="HTTP/web01",
               ticket_encryption="0x12"),
            ev(4624, account="alice", logon_type=2,
               auth_package="Kerberos"),
            ev(4625, account="alice"),
        ]
        self.assertEqual(az.analyze(events)["finding_count"], 0)

    def test_cli_json_output_on_sample_file(self):
        sample = ROOT / "sample-data" / "events.jsonl"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "analyze_logs.py"),
             str(sample), "--format", "json"],
            capture_output=True, text=True)
        # Exit 1 = findings present (documented CLI behaviour).
        self.assertEqual(proc.returncode, 1, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertGreater(report["finding_count"], 0)
        self.assertEqual(report["events_analyzed"],
                         len(sample.read_text().strip().splitlines()))

    def test_render_text_mentions_mitre_ids(self):
        text = az.render_text(az.analyze(gen.generate()))
        for mitre in ("T1558.003", "T1558.004", "T1550.002",
                      "T1110.003", "T1003.006"):
            self.assertIn(mitre, text)


if __name__ == "__main__":
    unittest.main()
