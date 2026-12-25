"""Regression tests for the 2026-12-20 production-readiness audit (F-006, F-007, F-009, F-013, F-014, F-015).

Offline only: temporary files, stub runners, in-process SQLite. No services, no traffic.
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
HEURISTICS_DIR = REPO_ROOT / "daemon" / "karamazov-heuristics"
for _d in (SCRIPTS_DIR, HEURISTICS_DIR):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

import dns_blocklist  # noqa: E402
import karamazovctl  # noqa: E402
import query_db  # noqa: E402
import self_test  # noqa: E402
from detectors import Finding  # noqa: E402
from flow_rules import FlowRules  # noqa: E402
from engine import HeuristicEngine, TelemetryDB  # noqa: E402
from responder import format_rfc5424_syslog  # noqa: E402


class _Runner:
    """Stub for subprocess.run: unbound-checkconf passes, the reload returns the scripted codes."""

    def __init__(self, reload_codes: list[int]) -> None:
        self.reload_codes = list(reload_codes)
        self.reloads = 0

    def __call__(self, argv: list[str]) -> SimpleNamespace:
        if argv == dns_blocklist.RELOAD_CMD:
            self.reloads += 1
            rc = self.reload_codes.pop(0) if self.reload_codes else 0
            return SimpleNamespace(returncode=rc, stdout="", stderr="unbound failed to start" if rc else "")
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class TestDnsReloadFailureIsVisibleAndRetried(unittest.TestCase):
    """F-006: a failed reload must not be reported as success, and must be retried."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        r = Path(self.tmp.name)
        self.custom = r / "domains.txt"
        self.custom.write_text("bad.example\n", encoding="utf-8")
        self.out = r / "karamazov-dnsbl.conf"
        self.marker = r / "dns-reload.pending"
        self.checkconf = r / "unbound-checkconf"
        self.checkconf.write_text("", encoding="utf-8")
        self.main_conf = r / "unbound.conf"
        self.main_conf.write_text("", encoding="utf-8")
        self.cfg = {"general": {"enabled": True, "mode": "enforce"}, "dns": {"blocking": "custom"}}

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _apply(self, runner: _Runner) -> dict:
        return dns_blocklist.apply(self.cfg, feed_path=self.custom, custom_path=self.custom, out_path=self.out,
                                   checkconf=self.checkconf, main_conf=self.main_conf, runner=runner,
                                   pending_marker=self.marker)

    def test_failed_reload_fails_restores_and_retries(self) -> None:
        self.out.write_text("server:\n", encoding="utf-8")  # the list Unbound was serving before
        runner = _Runner([1, 0])
        first = self._apply(runner)
        self.assertFalse(first["ok"])
        self.assertIn("did not reload", first["error"])
        self.assertEqual(self.out.read_text(encoding="utf-8"), "server:\n", "previous list must be put back")
        self.assertTrue(self.marker.is_file())

        second = self._apply(runner)  # identical input
        self.assertTrue(second["ok"], second)
        self.assertEqual(runner.reloads, 2, "the identical second apply must retry the reload")
        self.assertIn("bad.example", self.out.read_text(encoding="utf-8"))
        self.assertFalse(self.marker.exists())

    def test_marker_forces_reload_even_when_nothing_changed(self) -> None:
        self._apply(_Runner([0]))
        self.marker.write_text("reload owed\n", encoding="utf-8")
        runner = _Runner([0])
        res = self._apply(runner)
        self.assertTrue(res["ok"])
        self.assertFalse(res["changed"])
        self.assertEqual(runner.reloads, 1)
        self.assertTrue(res["reload"]["retry"])
        self.assertFalse(self.marker.exists())

    def test_unchanged_list_without_marker_does_not_reload(self) -> None:
        self._apply(_Runner([0]))
        runner = _Runner([])
        self.assertTrue(self._apply(runner)["ok"])
        self.assertEqual(runner.reloads, 0)

    def test_default_marker_stays_beside_a_custom_output(self) -> None:
        runner = _Runner([1])
        res = dns_blocklist.apply(self.cfg, feed_path=self.custom, custom_path=self.custom, out_path=self.out,
                                  checkconf=self.checkconf, main_conf=self.main_conf, runner=runner)
        self.assertFalse(res["ok"])
        self.assertTrue((self.out.parent / (self.out.name + ".pending")).is_file())


class TestServiceSelection(unittest.TestCase):
    """F-007 and F-014: what Apply starts matches what the build and settings can use."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        r = Path(self.tmp.name)
        self.dpid_conf = r / "dpid.conf"
        self.dpid_conf.write_text("iface=igb1\n", encoding="utf-8")
        self.build = r / "build.json"
        self.cfg = {"general": {"enabled": True, "modules": {"dpi": True, "heuristics": True, "antivirus": True}},
                    "inspection": {"clamdMode": "local"}, "antivirus": {"clamavEnabled": True}}

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_dpid_is_not_started_on_a_build_without_capture(self) -> None:
        self.build.write_text(json.dumps({"components": ["dpi", "heuristics", "av"], "capture": False}),
                              encoding="utf-8")
        on, why = karamazovctl.wanted_services(self.cfg, self.dpid_conf, self.build)["karamazov_dpid"]
        self.assertFalse(on)
        self.assertIn("no packet capture", why)

    def test_dpid_runs_with_capture(self) -> None:
        self.build.write_text(json.dumps({"components": ["dpi", "heuristics", "av"], "ndpi": True, "capture": True}),
                              encoding="utf-8")
        self.assertTrue(karamazovctl.wanted_services(self.cfg, self.dpid_conf, self.build)["karamazov_dpid"][0])

    def test_local_clamav_follows_the_stage_switch(self) -> None:
        self.assertTrue(karamazovctl.local_clamav_wanted(self.cfg, True))
        self.cfg["antivirus"]["clamavEnabled"] = False
        self.assertFalse(karamazovctl.local_clamav_wanted(self.cfg, True))
        self.cfg["antivirus"]["clamavEnabled"] = True
        self.cfg["inspection"]["clamdMode"] = "remote"
        self.assertFalse(karamazovctl.local_clamav_wanted(self.cfg, True))
        self.cfg["inspection"]["clamdMode"] = "local"
        self.assertFalse(karamazovctl.local_clamav_wanted(self.cfg, False))


def _finding(score: int = 95, zone: str = "LAN") -> Finding:
    return Finding(detector="c2_beacon", mitre_id="T1071", score=score, src_ip="192.0.2.10",
                   dst_ip="203.0.113.20", dst_port=443, proto="TCP", vlan_zone=zone,
                   sni="example.invalid", ja4="", summary="audit fixture", ts=1.0)


class _Responder:
    def __init__(self, decisions: list[dict]) -> None:
        self.decisions = list(decisions)

    short_ban_threshold = 70

    def ban_target(self, finding: Finding) -> str:
        return finding.dst_ip

    def handle_finding(self, _finding: Finding, **_options: object) -> dict:
        return self.decisions.pop(0)


class _Detectors:
    def __init__(self, n: int) -> None:
        self.n = n

        self.flow_rules = FlowRules(lambda _ip: True)

    def is_inside(self, _ip: str) -> bool:
        return True

    def process_event(self, _event: dict) -> list[Finding]:
        return [dataclasses.replace(_finding(), dst_ip=f"203.0.113.{i + 1}") for i in range(self.n)]


class TestBlockedActionsCountWhatTookEffect(unittest.TestCase):
    """F-009 and F-015: heuristic bans count when acknowledged; summaries are cached per generation."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "karamazov.db"
        self.db = TelemetryDB(db_path=self.db_path)

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def _summary(self) -> dict:
        return query_db.query_summary(self.db_path, Path(self.tmp.name) / "feeds")

    def test_responder_outcomes_are_counted(self) -> None:
        decisions = [
            {"action": "kill_ban_short", "enforced": True},
            {"action": "kill_ban_long", "enforced": True},
            {"action": "kill_ban_short", "enforced": False},
            {"action": "alert", "enforced": False},
        ]
        engine = HeuristicEngine(detectors=_Detectors(4), responder=_Responder(decisions), db=self.db)
        engine.process_event({})
        self.db.insert_finding(_finding(), action="drop_rst")  # a direct block from another stage
        out = self._summary()
        self.assertEqual(out["total_findings"], 5)
        self.assertEqual(out["blocked_actions"], 3)
        self.assertEqual(out["failed_blocks"], 1)

    def test_nothing_is_stored_for_a_zone_that_is_off(self) -> None:
        engine = HeuristicEngine(detectors=_Detectors(2), db=self.db,
                                 responder=_Responder([{"action": "disabled"}, {"action": "alert", "enforced": False}]))
        engine.process_event({})
        self.assertEqual(self._summary()["total_findings"], 1)

    def test_summary_is_cached_until_the_table_changes(self) -> None:
        self.db.insert_finding(_finding(), action="drop_rst")
        first = self._summary()
        self.assertNotIn("cached", first)
        again = self._summary()
        self.assertTrue(again.get("cached"))
        self.assertEqual(again["total_findings"], 1)
        self.db.insert_finding(_finding(), action="alert")
        fresh = self._summary()
        self.assertNotIn("cached", fresh)
        self.assertEqual(fresh["total_findings"], 2)

    def test_a_cached_summary_is_not_used_for_longer_than_a_minute(self) -> None:
        row = self.db.insert_finding(_finding(), action="alert", enforced=False)
        self.assertEqual(self._summary()["blocked_actions"], 0)
        # A finding that is seen again changes in place, without a new row.
        self.db._conn.execute("UPDATE findings SET enforced = 1, action = 'kill_ban_short' WHERE id = ?", (row,))
        self.db._conn.commit()
        self.assertTrue(self._summary()["cached"])
        cache = query_db._summary_cache_path(self.db_path)
        old = cache.stat().st_mtime - query_db.SUMMARY_CACHE_SEC - 1
        os.utime(cache, (old, old))
        self.assertEqual(self._summary()["blocked_actions"], 1)

    def test_the_watchdog_reads_the_whole_database_only_when_asked(self) -> None:
        for n in range(400):
            self.db.insert_finding(dataclasses.replace(_finding(), dst_ip=f"203.0.113.{n % 250 + 1}", summary="x" * 200))
        self.db.close()
        raw = bytearray(self.db_path.read_bytes())
        raw[40960:45056] = b"\xff" * 4096
        self.db_path.write_bytes(raw)
        self.assertTrue(self_test._check_sqlite_db(self.db_path, deep=False)["ok"])
        self.assertFalse(self_test._check_sqlite_db(self.db_path)["ok"])
        missing = self.db_path.with_name("none.db")
        self.assertFalse(self_test._check_sqlite_db(missing)["ok"])
        self.assertTrue(self_test._check_sqlite_db(missing, wanted=False)["ok"])

    def test_a_missing_database_is_a_fault_only_while_the_checks_are_on(self) -> None:
        cfg = Path(self.tmp.name) / "karamazov.json"
        for general, wanted in (({"enabled": True}, True), ({"enabled": False}, False),
                                ({"enabled": True, "modules": {"heuristics": False}}, False)):
            cfg.write_text(json.dumps({"general": general}), encoding="utf-8")
            self.assertEqual(self_test._findings_wanted(cfg), wanted)
        cfg.write_text("[", encoding="utf-8")
        self.assertTrue(self_test._findings_wanted(cfg))

    def test_a_mere_hint_is_listed_but_not_counted(self) -> None:
        hint = dataclasses.replace(_finding(score=60), evidence={"hint": True})
        fake = dataclasses.replace(_finding(), sni='"hint":true', evidence={"name": '"hint":true'})
        for f in (hint, fake):
            self.db.insert_finding(f, action="alert")
        out = self._summary()
        self.assertEqual((out["total_findings"], sum(out["by_zone"].values()), out["top_detectors"][0]["count"]), (1, 1, 1))
        rows = query_db.query_events(self.db_path)["items"]
        self.assertEqual([r["hint"] for r in rows], [False, True])
        self.assertTrue(format_rfc5424_syslog(hint, "alert", "enforce").startswith(b"<134>1 "))
        self.assertTrue(format_rfc5424_syslog(fake, "alert", "enforce").startswith(b"<132>1 "))
        with patch("responder.socket.gethostname", return_value="attic-router"):  # a router is not called opnsense
            self.assertEqual(format_rfc5424_syslog(fake, "alert", "enforce").split()[2], b"attic-router")

    def test_legacy_database_without_new_columns_still_summarises(self) -> None:
        import sqlite3

        legacy = Path(self.tmp.name) / "legacy.db"
        conn = sqlite3.connect(legacy)
        conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, score INTEGER, action TEXT, "
                     "vlan_zone TEXT, detector TEXT)")
        conn.executemany("INSERT INTO findings (score, action, vlan_zone, detector) VALUES (?, ?, 'LAN', 'x')",
                         [(95, "ban"), (95, "kill_ban_short")])
        conn.commit()
        conn.close()
        out = query_db.query_summary(legacy, Path(self.tmp.name) / "feeds")
        self.assertEqual(out["total_findings"], 2)
        self.assertEqual(out["blocked_actions"], 1)


class TestMemoryEstimateWarning(unittest.TestCase):
    """F-013: the watchdog compares real usage with the estimate and says so."""

    def test_over_and_under_estimate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "karamazov.json"
            cfg.write_text(json.dumps({"general": {"memoryCapMb": 1024}}), encoding="utf-8")
            over = self_test.check_memory_estimate(cfg, lambda: 2048)
            self.assertTrue(over["over_estimate"])
            under = self_test.check_memory_estimate(cfg, lambda: 100)
            self.assertFalse(under["over_estimate"])
            self.assertFalse(self_test.check_memory_estimate(cfg, lambda: None)["checked"])
            self.assertFalse(self_test.check_memory_estimate(Path(tmp) / "missing.json", lambda: 1)["checked"])


class TestPartialApplyIsReported(unittest.TestCase):
    """F-006: Apply must not say 'completed' while DNS blocking failed."""

    def test_php_controller_returns_partial_status(self) -> None:
        php = (REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "mvc" / "app" / "controllers" / "OPNsense"
               / "Karamazov" / "Api" / "ServiceController.php").read_text(encoding="utf-8")
        self.assertIn("'status' => 'partial'", php)
        js = (REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "www" / "js" / "karamazov"
              / "karamazov-ui.js").read_text(encoding="utf-8")
        self.assertIn('res.status === "partial"', js)
        ctl = (SCRIPTS_DIR / "karamazovctl.py").read_text(encoding="utf-8")
        self.assertIn('"partial": bool(ok and warnings)', ctl)



ML_DIR = REPO_ROOT / "daemon" / "karamazov-ml"
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))


class TestFalseAlarmRollback(unittest.TestCase):
    """F-010: admin false-alarm marks reach the model rollback through a shipped code path."""

    def setUp(self) -> None:
        import false_alarms

        self.fa = false_alarms
        self.tmp = tempfile.TemporaryDirectory()
        r = Path(self.tmp.name)
        self.db_path = r / "karamazov.db"
        self.model_dir = r / "models"
        self.db = TelemetryDB(db_path=self.db_path)
        self.cfg = {"general": {"mlAutoRollback": True}}
        self.now = 2_000_000_000.0

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def _ml_findings(self, n: int, zone: str = "LAN", detector: str = "ml_zeroday_flow") -> list[int]:
        ids = []
        for i in range(n):
            f = Finding(detector=detector, mitre_id="T1071", score=80, src_ip="192.0.2.10",
                        dst_ip="203.0.113.20", dst_port=443, proto="TCP", vlan_zone=zone, sni="",
                        ja4="", summary="ml fixture", ts=self.now - 600 + i)
            ids.append(self.db.insert_finding(f, action="alert"))
        return ids

    def _model_dir_older_than_findings(self) -> None:
        import os
        from model_manager import ModelManager

        ModelManager(self.model_dir)  # creates factory-default and active models
        old = self.now - 7200
        for p in self.model_dir.iterdir():
            os.utime(p, (old, old))

    def test_adaptive_alerts_never_roll_the_flow_model_back(self) -> None:
        self._model_dir_older_than_findings()
        for fid in self._ml_findings(10, detector="ml_adaptive_device"):
            self.assertTrue(self.fa.mark(self.db_path, fid)["ok"])
        self.assertIsNone(self.fa.evaluate(self.cfg, db_path=self.db_path, model_dir=self.model_dir,
                                           now=self.now)["rollback"])

    def test_cli_marks_and_rolls_back_end_to_end(self) -> None:
        self._model_dir_older_than_findings()
        ids = self._ml_findings(10)
        for fid in ids[:2]:
            self.assertTrue(self.fa.mark(self.db_path, fid)["ok"])
        # Two marks are below the minimum: nothing happens yet.
        self.assertIsNone(self.fa.evaluate(self.cfg, db_path=self.db_path, model_dir=self.model_dir,
                                           now=self.now)["rollback"])
        self.assertTrue(self.fa.mark(self.db_path, ids[2])["ok"])
        res = self.fa.evaluate(self.cfg, db_path=self.db_path, model_dir=self.model_dir, now=self.now)
        self.assertTrue(res["rollback"]["rollback_triggered"], res)
        self.assertEqual(res["rollback"]["zone"], "LAN")
        self.assertTrue((self.model_dir / self.fa.STATE_FILE).is_file())
        # Cool-down: a second evaluation in the same hour does not roll back again.
        again = self.fa.evaluate(self.cfg, db_path=self.db_path, model_dir=self.model_dir, now=self.now + 60)
        self.assertFalse(again["checked"])

    def test_non_ml_findings_and_switch_off_are_ignored(self) -> None:
        self._model_dir_older_than_findings()
        ids = self._ml_findings(10, detector="c2_beacon")
        for fid in ids[:5]:
            self.fa.mark(self.db_path, fid)
        self.assertEqual(self.fa.evaluate(self.cfg, db_path=self.db_path, model_dir=self.model_dir,
                                          now=self.now)["windows"], [])
        off = self.fa.evaluate({"general": {"mlAutoRollback": False}}, db_path=self.db_path,
                               model_dir=self.model_dir, now=self.now)
        self.assertFalse(off["checked"])

    def test_findings_from_before_the_model_was_installed_do_not_count(self) -> None:
        ids = self._ml_findings(10)
        for fid in ids[:5]:
            self.fa.mark(self.db_path, fid)
        from model_manager import ModelManager

        ModelManager(self.model_dir)  # installed "now", after the findings
        import os
        for p in self.model_dir.iterdir():
            os.utime(p, (self.now, self.now))
        res = self.fa.evaluate(self.cfg, db_path=self.db_path, model_dir=self.model_dir, now=self.now)
        self.assertIsNone(res["rollback"])

    def test_mark_validation_and_clearing(self) -> None:
        fid = self._ml_findings(1)[0]
        self.assertFalse(self.fa.mark(self.db_path, 0)["ok"])
        self.assertFalse(self.fa.mark(self.db_path, 999999)["ok"])
        self.assertTrue(self.fa.mark(self.db_path, fid, True)["ok"])
        item = query_db.query_events(self.db_path)["items"][0]
        self.assertTrue(item["false_alarm"])
        self.assertTrue(self.fa.mark(self.db_path, fid, False)["ok"])
        self.assertFalse(query_db.query_events(self.db_path)["items"][0]["false_alarm"])

    def test_mark_invalidates_the_summary_cache(self) -> None:
        fid = self._ml_findings(1)[0]
        feeds = Path(self.tmp.name) / "feeds"
        self.assertEqual(query_db.query_summary(self.db_path, feeds)["false_alarms"], 0)
        self.fa.mark(self.db_path, fid)
        self.assertEqual(query_db.query_summary(self.db_path, feeds)["false_alarms"], 1)

    def test_watchdog_runs_the_check(self) -> None:
        self._model_dir_older_than_findings()
        ids = self._ml_findings(10)
        for fid in ids[:4]:
            self.fa.mark(self.db_path, fid)
        cfg_path = Path(self.tmp.name) / "karamazov.json"
        cfg_path.write_text(json.dumps(self.cfg), encoding="utf-8")
        import time as _time
        real = _time.time
        _time.time = lambda: self.now
        try:
            out = self_test.check_false_alarms(cfg_path, self.db_path, self.model_dir)
        finally:
            _time.time = real
        self.assertTrue(out["rollback"]["rollback_triggered"], out)

    def test_cli_rejects_bad_ids(self) -> None:
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = karamazovctl.main(["false-alarm", "--id", "1;rm", "--db", str(self.db_path)])
        self.assertEqual(rc, 1)
        self.assertIn("positive integer", buf.getvalue())


class TestLiveViewQueries(unittest.TestCase):
    """F-012 and F-016: pages load history by query, the stream starts at the newest record."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "karamazov.db"
        self.db = TelemetryDB(db_path=self.db_path)
        for _ in range(5):
            self.db.insert_finding(_finding(), action="alert")

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def test_page_reports_newest_id_and_whether_more_exists(self) -> None:
        first = query_db.query_events(self.db_path, limit=2)
        self.assertEqual(first["max_id"], 5)
        self.assertTrue(first["has_more"])
        self.assertTrue(first["total_exact"])
        self.assertEqual(first["total"], 5)
        self.assertEqual([r["id"] for r in first["items"]], [5, 4])
        last = query_db.query_events(self.db_path, limit=2, offset=4)
        self.assertFalse(last["has_more"])
        self.assertEqual(len(last["items"]), 1)

    def test_text_search_skips_the_exact_count(self) -> None:
        out = query_db.query_events(self.db_path, limit=2, search="203.0.113")
        self.assertIsNone(out["total"])
        self.assertFalse(out["total_exact"])
        self.assertIn("has_more", out)

    def test_missing_database_is_an_empty_page(self) -> None:
        out = query_db.query_events(Path(self.tmp.name) / "absent.db")
        self.assertEqual((out["max_id"], out["has_more"], out["items"]), (0, False, []))
        self.assertEqual(query_db.latest_id(Path(self.tmp.name) / "absent.db"), 0)

    def _stream(self, since: str) -> list[dict]:
        import contextlib
        import io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = query_db.main(["stream", "--db", str(self.db_path), "--since-id", since, "--duration", "1"])
        self.assertEqual(rc, 0)
        lines = buf.getvalue().splitlines()
        self.assertEqual(lines[0], ": stream open")
        return [json.loads(line[len("data: "):]) for line in lines if line.startswith("data: ")]

    def test_fresh_stream_starts_at_newest_instead_of_replaying_history(self) -> None:
        self.assertEqual(query_db.latest_id(self.db_path), 5)
        self.assertEqual(self._stream("0"), [])

    def test_stream_resumes_after_a_given_id(self) -> None:
        self.assertEqual([item["id"] for item in self._stream("3")], [4, 5])


class TestUiBehaviourAndAccessibility(unittest.TestCase):
    """F-017..F-021: browser-side behaviour on a fake DOM, live-region markup and text contrast."""

    VIEWS = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "mvc" / "app" / "views" / "OPNsense" / "Karamazov"

    def test_ui_behaviour_scenarios_pass(self) -> None:
        import shutil
        import subprocess

        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed (the strict gate requires it)")
        ui_js = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "www" / "js" / "karamazov" / "karamazov-ui.js"
        proc = subprocess.run([node, str(REPO_ROOT / "tests" / "ui_behaviour.js"), str(ui_js)],
                              capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertRegex(proc.stdout, r"UI_BEHAVIOUR_OK [1-9]")

    def test_page_info_is_a_polite_status_region(self) -> None:
        threats = (self.VIEWS / "threats.volt").read_text(encoding="utf-8")
        self.assertRegex(threats, r'id="threat-page-info"[^>]*role="status"[^>]*aria-live="polite"')
        self.assertIn('id="threat-new-note"', threats)
        dashboard = (self.VIEWS / "dashboard.volt").read_text(encoding="utf-8")
        self.assertRegex(dashboard, r'id="btn-dashboard-pause"[^>]*aria-pressed="false"')

    @staticmethod
    def _contrast_on_white(hex_color: str) -> float:
        def channel(c: int) -> float:
            v = c / 255.0
            return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4

        h = hex_color.lstrip("#")
        if len(h) == 3:
            h = "".join(ch * 2 for ch in h)
        r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
        lum = 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
        return 1.05 / (lum + 0.05)

    def test_grey_text_meets_wcag_aa_on_white(self) -> None:
        import re

        css = (self.VIEWS / "karamazov_styles.volt").read_text(encoding="utf-8")
        greys = set(re.findall(r"(?<![-\w])color:\s*(#[0-9a-fA-F]{3,6})\b", css))
        self.assertTrue(greys, "no text colours found")
        for col in greys:
            self.assertGreaterEqual(self._contrast_on_white(col), 4.5, f"{col} is below 4.5:1 on white")


class TestFeedCatalogInTheApi(unittest.TestCase):
    def test_catalog_lists_every_feed_with_its_licence_and_last_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            feeds_dir = Path(tmp)
            (feeds_dir / "feeds_metadata.json").write_text(json.dumps({"active_feed_count": 1, "feeds": {
                "cins_army": {"status": "stale_cached", "entries": 15000, "fetched_at": 1797000000, "error": "timed out"},
            }}), encoding="utf-8")
            out = query_db.query_feeds(feeds_dir)
        manifest = json.loads((SCRIPTS_DIR / "feeds_manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(len(out["catalog"]), len(manifest["feeds"]))
        cins = next(c for c in out["catalog"] if c["id"] == "cins_army")
        self.assertEqual((cins["status"], cins["entries"], cins["error"]), ("stale_cached", 15000, "timed out"))
        self.assertTrue(cins["license"])
        certpl = next(c for c in out["catalog"] if c["id"] == "cert_polska_warning_list")
        self.assertEqual(certpl["status"], "not_used")
        self.assertTrue(certpl["homepage"].startswith("https://"))
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(len(query_db.query_feeds(Path(tmp))["catalog"]), len(manifest["feeds"]))


if __name__ == "__main__":
    unittest.main()
