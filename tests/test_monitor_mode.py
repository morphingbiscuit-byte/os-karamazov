"""The global "Monitor Only" switch must stop every automatic block, whatever the zone says.

Offline tests: no sockets, no services, no attack traffic.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
HEURISTICS_DIR = REPO_ROOT / "daemon" / "karamazov-heuristics"
TEMPLATES = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "service" / "templates" / "OPNsense" / "Karamazov"
if str(HEURISTICS_DIR) not in sys.path:
    sys.path.insert(0, str(HEURISTICS_DIR))

from detectors import Finding  # noqa: E402
from engine import build_responder_from_config  # noqa: E402


def _high_score_finding(zone: str) -> Finding:
    return Finding(
        detector="c2_beacon",
        mitre_id="T1071",
        score=95,
        src_ip="192.168.1.10",
        dst_ip="198.51.100.77",
        dst_port=443,
        proto="TCP",
        vlan_zone=zone,
        sni="example.invalid",
        ja4="",
        summary="monitor mode fixture",
        ts=1.0,
    )


class _RecordingSender:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def __call__(self, payload: dict) -> dict:
        self.calls.append(payload)
        return {"ok": True}


def _responder(cfg: dict) -> tuple[object, _RecordingSender]:
    resp = build_responder_from_config(cfg)
    sender = _RecordingSender()
    resp._enforcer_sender = sender
    return resp, sender


class TestGlobalMonitorModeCapsZones(unittest.TestCase):
    def test_global_monitor_overrides_an_enforcing_zone(self) -> None:
        resp, sender = _responder({"mode": "monitor", "zones": {"LAB": "enforce"}})
        decision = resp.handle_finding(_high_score_finding("LAB"))
        self.assertTrue(decision["action"].startswith("monitor_"), decision["action"])
        self.assertFalse(decision["enforced"])
        self.assertEqual(sender.calls, [], "monitor mode must never call the enforcer")

    def test_missing_global_mode_is_treated_as_monitor(self) -> None:
        resp, sender = _responder({"zones": {"LAB": "enforce"}})
        resp.handle_finding(_high_score_finding("LAB"))
        self.assertEqual(sender.calls, [])

    def test_unknown_global_mode_is_treated_as_monitor(self) -> None:
        resp, sender = _responder({"mode": "ENFORCE-ALL", "zones": {"LAB": "enforce"}})
        resp.handle_finding(_high_score_finding("LAB"))
        self.assertEqual(sender.calls, [])

    def test_global_enforce_lets_an_enforcing_zone_block(self) -> None:
        resp, sender = _responder({"mode": "enforce", "zones": {"LAB": "enforce"}})
        decision = resp.handle_finding(_high_score_finding("LAB"))
        self.assertEqual(decision["action"], "kill_ban_long")
        self.assertEqual([c["action"] for c in sender.calls], ["kill_state", "ban"])

    def test_global_enforce_keeps_a_monitor_zone_in_monitor(self) -> None:
        resp, sender = _responder({"mode": "enforce", "zones": {"SERVERS": "monitor"}})
        self.assertEqual(resp.handle_finding(_high_score_finding("SERVERS"))["action"][:8], "monitor_")
        self.assertEqual(sender.calls, [])


class TestDpiBlockRulesHonourMonitorMode(unittest.TestCase):
    def test_policy_template_downgrades_blocking_actions_unless_enforcing(self) -> None:
        tpl = (TEMPLATES / "karamazov-policy.rules").read_text(encoding="utf-8")
        rule_line = next(line for line in tpl.splitlines() if "rule.action" in line)
        self.assertRegex(rule_line, r"OPNsense\.Karamazov\.general\.mode")
        self.assertTrue(re.search(r"drop_rst|ban", rule_line), "guard must name the blocking actions")


if __name__ == "__main__":
    unittest.main()
