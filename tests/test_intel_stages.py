"""Domain and hash lists reach the heuristics engine and the file scanner."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
for sub in ("karamazov-heuristics", "karamazov-avd"):
    p = REPO_ROOT / "daemon" / sub
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from detectors import HeuristicDetectors  # noqa: E402
from intel import DomainIntel  # noqa: E402
from scanner import PipelineScanner  # noqa: E402


class TestDomainIntel(unittest.TestCase):
    def test_parent_match_and_custom_wins(self) -> None:
        intel = DomainIntel.from_sets(custom={"evil.example"}, feed={"evil.example", "phish.example"})
        self.assertEqual(intel.match("cdn.evil.example"), ("custom", "evil.example"))
        self.assertEqual(intel.match("PHISH.example."), ("feed", "phish.example"))
        self.assertIsNone(intel.match("example"))
        self.assertIsNone(intel.match("notevil.example"))

    def test_files_reload_when_changed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            feed = Path(tmp) / "feed.txt"
            feed.write_text("bad.example\nnot a domain\n")
            now = [0.0]
            intel = DomainIntel(feed, Path(tmp) / "missing.txt", recheck_sec=60, clock=lambda: now[0])
            self.assertEqual(intel.match("bad.example"), ("feed", "bad.example"))
            feed.write_text("other.example\n")
            os.utime(feed, (time.time() + 5, time.time() + 5))
            self.assertIsNotNone(intel.match("bad.example"))  # not re-checked yet
            now[0] = 61.0
            self.assertIsNone(intel.match("bad.example"))
            self.assertEqual(intel.match("x.other.example"), ("feed", "other.example"))


class TestThreatIntelDetector(unittest.TestCase):
    def setUp(self) -> None:
        intel = DomainIntel.from_sets(custom={"evil.example"}, feed={"phish.example"})
        self.det = HeuristicDetectors(domain_intel=intel, dns_allowlist=["safe.example"])

    def _find(self, event: dict) -> list:
        return [f for f in self.det.process_event(event) if f.detector == "threat_intel_domain"]

    def test_tls_sni_hit_targets_the_server(self) -> None:
        hits = self._find({"event_type": "tls", "src_ip": "192.168.1.10", "dest_ip": "203.0.113.9",
                           "dest_port": 443, "proto": "TCP", "tls": {"sni": "api.evil.example"}})
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].score, 95)
        self.assertEqual(hits[0].dst_ip, "203.0.113.9")

    def test_dns_hit_never_targets_the_resolver(self) -> None:
        hits = self._find({"event_type": "dns", "src_ip": "192.168.1.10", "dest_ip": "8.8.8.8",
                           "dest_port": 53, "proto": "UDP", "dns": {"rrname": "login.phish.example"}})
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].score, 88)
        self.assertEqual(hits[0].dst_ip, "")

    def test_allowlist_wins_and_no_intel_means_no_finding(self) -> None:
        self.det.domain_intel = DomainIntel.from_sets(feed={"safe.example"})
        self.assertEqual(self._find({"event_type": "tls", "src_ip": "192.168.1.10", "dest_ip": "203.0.113.9",
                                     "dest_port": 443, "tls": {"sni": "safe.example"}}), [])
        self.assertEqual([f for f in HeuristicDetectors().process_event({"event_type": "tls", "tls": {"sni": "evil.example"}})
                          if f.detector == "threat_intel_domain"], [])


class TestScannerHashLists(unittest.TestCase):
    def test_feed_and_custom_hashes_block_at_stage_one(self) -> None:
        import hashlib

        payload_a, payload_b = b"karamazov test file A", b"karamazov test file B"
        ha, hb = hashlib.sha256(payload_a).hexdigest(), hashlib.sha256(payload_b).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            feed = Path(tmp) / "feed.txt"
            custom = Path(tmp) / "custom.txt"
            feed.write_text(f"{ha}\n")
            custom.write_text(f"{hb.upper()}  sample.exe\n")
            sc = PipelineScanner(hash_files={"feed": feed, "custom": custom}, hash_recheck_sec=0)
            va, vb = sc.scan_bytes(payload_a), sc.scan_bytes(payload_b)
            self.assertEqual((va.stage, va.malicious, va.signature[:7]), ("sha256", True, "SHA256."))
            self.assertEqual((vb.stage, vb.signature[:14]), ("sha256", "Custom.SHA256."))
            feed.write_text("")
            os.utime(feed, (time.time() + 5, time.time() + 5))
            self.assertNotEqual(sc.scan_bytes(payload_a).stage, "sha256")


if __name__ == "__main__":
    unittest.main()
