"""Setup check: each finding has the right status and a fix, and nothing is changed."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
sys.path.insert(0, str(SCRIPTS_DIR))

import health  # noqa: E402


def _cfg(**over: object) -> dict:
    cfg = {
        "general": {"enabled": True, "mode": "enforce", "memoryCapMb": 2048, "rulePriority": "first",
                    "modules": {"dpi": True, "heuristics": True, "antivirus": True}},
        "zones": [{"name": "LAN", "mode": "enforce"}],
        "dns": {"blocking": "all"},
        "inspection": {"clamdMode": "local"},
    }
    for key, value in over.items():
        section, _, field = key.partition("__")
        if field:
            cfg[section][field] = value
        else:
            cfg[section] = value
    return cfg


class TestHealth(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        r = Path(self.tmp.name)
        self.paths = {
            "config": str(r / "karamazov.json"),
            "protected": str(r / "protected-nets.conf"),
            "dpid_conf": str(r / "dpid.conf"),
            "feeds_dir": str(r / "feeds"),
            "eve": str(r / "eve.json"),
            "enforcer_sock": str(r / "enforcer.sock"),
            "dnsbl": str(r / "dnsbl.conf"),
            "unbound_pid": str(r / "unbound.pid"),
            "build": str(r / "build.json"),
            "ndpi_glob": str(r / "libndpi.so*"),
        }
        self.root = r

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _healthy(self) -> None:
        r = self.root
        (r / "karamazov.json").write_text(json.dumps(_cfg()), encoding="utf-8")
        (r / "protected-nets.conf").write_text("127.0.0.0/8\n192.0.2.10/32\n198.51.100.0/24\n", encoding="utf-8")
        (r / "dpid.conf").write_text("iface=igb1\n", encoding="utf-8")
        (r / "feeds").mkdir()
        (r / "feeds" / "karamazov-blocklist.txt").write_text("203.0.113.0/24\n", encoding="utf-8")
        (r / "eve.json").write_text("{}\n", encoding="utf-8")
        (r / "enforcer.sock").write_text("", encoding="utf-8")
        (r / "dnsbl.conf").write_text('server:\n  local-zone: "bad.example." always_nxdomain\n', encoding="utf-8")
        (r / "unbound.pid").write_text(f"{os.getpid()}\n", encoding="utf-8")
        (r / "libndpi.so.6").write_text("", encoding="utf-8")

    def _run(self, ram: int | None = 16384) -> dict[str, dict]:
        res = health.run_checks(self.paths, now=time.time(), physical_mb=lambda: ram)
        return {c["id"]: c for c in res["checks"]} | {"_": res}

    def test_healthy_setup_is_all_ok(self) -> None:
        self._healthy()
        out = self._run()
        bad = {k: v for k, v in out.items() if k != "_" and v["status"] != "ok"}
        self.assertEqual(bad, {})
        self.assertTrue(out["_"]["ok"])
        self.assertIn("1 domains blocked", out["dns"]["detail"])

    def test_missing_config_is_a_failure_with_a_fix(self) -> None:
        out = self._run()
        self.assertEqual(out["config"]["status"], "fail")
        self.assertIn("Apply", out["config"]["fix"])
        self.assertFalse(out["_"]["ok"])

    def test_common_setup_mistakes_are_reported(self) -> None:
        self._healthy()
        r = self.root
        (r / "karamazov.json").write_text(json.dumps(_cfg(zones=[], general__rulePriority="last")), encoding="utf-8")
        (r / "protected-nets.conf").write_text("127.0.0.0/8\n192.0.2.10/32\n", encoding="utf-8")
        (r / "dpid.conf").write_text("iface=\n", encoding="utf-8")
        (r / "enforcer.sock").unlink()
        (r / "unbound.pid").unlink()
        old = time.time() - 3 * 86400
        os.utime(r / "feeds" / "karamazov-blocklist.txt", (old, old))
        os.utime(r / "eve.json", (old, old))
        out = self._run(ram=4096)
        expect = {"zones": "warn", "protected": "warn", "priority": "info", "feeds": "warn", "eve": "warn",
                  "dpi": "warn", "enforcer": "fail", "dns": "warn", "memory": "warn"}
        for check_id, status in expect.items():
            self.assertEqual(out[check_id]["status"], status, check_id)
            self.assertTrue(out[check_id]["fix"], check_id)

    def test_monitor_mode_and_dns_only_in_enforce(self) -> None:
        self._healthy()
        (self.root / "karamazov.json").write_text(json.dumps(_cfg(general__mode="monitor")), encoding="utf-8")
        out = self._run()
        self.assertEqual(out["enabled"]["status"], "info")
        self.assertEqual(out["dns"]["status"], "info")
        self.assertIn("Enforce", out["dns"]["detail"])

    def test_lite_build_does_not_nag_about_ndpi(self) -> None:
        self._healthy()
        (self.root / "libndpi.so.6").unlink()
        (self.root / "build.json").write_text(json.dumps({"components": ["heuristics"]}), encoding="utf-8")
        out = self._run()
        self.assertEqual(out["dpi"]["status"], "info")
        # Lite has no local ClamAV, so it is not counted in the memory plan.
        self.assertNotIn("ClamAV", out["memory"]["detail"] if out["memory"]["status"] == "ok" else "")

    def test_check_writes_nothing(self) -> None:
        self._healthy()
        before = {p: p.stat().st_mtime_ns for p in self.root.rglob("*")}
        self._run()
        after = {p: p.stat().st_mtime_ns for p in self.root.rglob("*")}
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
