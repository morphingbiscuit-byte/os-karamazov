"""Regression tests for the 2026-12-19 engineering review (R1, P1, R2, B1, C1, C2).

These run offline: no sockets, no services, no attack traffic.
"""

from __future__ import annotations

import dataclasses
import itertools
import importlib.util
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
HEURISTICS_DIR = REPO_ROOT / "daemon" / "karamazov-heuristics"
SCRIPTS_DIR = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
if str(HEURISTICS_DIR) not in sys.path:
    sys.path.insert(0, str(HEURISTICS_DIR))

import engine as engine_mod  # noqa: E402
from findings_db import count_findings  # noqa: E402
from detectors import Finding  # noqa: E402
from flow_rules import FlowRules  # noqa: E402
from engine import HeuristicEngine, TelemetryDB  # noqa: E402


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _finding(zone: str, score: int = 80) -> Finding:
    return Finding(
        detector="c2_beacon",
        mitre_id="T1071",
        score=score,
        src_ip="192.0.2.10",
        dst_ip="203.0.113.20",
        dst_port=443,
        proto="TCP",
        vlan_zone=zone,
        sni="example.invalid",
        ja4="",
        summary="review fixture",
        ts=1.0,
    )


class _InterleavingConnection:
    """Read connection proxy that lets a writer commit just before the Nth SELECT."""

    def __init__(self, real: sqlite3.Connection, before_select: int, write) -> None:
        object.__setattr__(self, "_real", real)
        object.__setattr__(self, "_selects", 0)
        object.__setattr__(self, "_before_select", before_select)
        object.__setattr__(self, "_write", write)

    def execute(self, sql: str, params=()):
        if sql.lstrip().upper().startswith("SELECT"):
            n = self._selects + 1
            object.__setattr__(self, "_selects", n)
            if n == self._before_select:
                self._write()
        return self._real.execute(sql, params)

    def __getattr__(self, name: str):
        return getattr(self._real, name)

    def __setattr__(self, name: str, value) -> None:
        setattr(self._real, name, value)


class TestR1DashboardReadsUseOneSnapshot(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "karamazov.db"
        self.writer = TelemetryDB(self.db_path)
        self.writer.insert_finding(_finding("LAB"), action="alert")
        self.query_db = _load_module("query_db_review_mod", SCRIPTS_DIR / "query_db.py")
        real_connect = sqlite3.connect

        def connect(*args, **kwargs):
            real = real_connect(*args, **kwargs)
            return _InterleavingConnection(
                real,
                before_select=2,
                write=lambda: self.writer.insert_finding(_finding("SERVERS"), action="alert"),
            )

        self._patch = patch.object(self.query_db.sqlite3, "connect", side_effect=connect)
        self._patch.start()

    def tearDown(self) -> None:
        self._patch.stop()
        self.writer.close()
        self._tmp.cleanup()

    def test_summary_totals_and_zone_breakdown_agree(self) -> None:
        summary = self.query_db.query_summary(self.db_path, Path(self._tmp.name) / "feeds")
        self.assertEqual(summary["total_findings"], sum(summary["by_zone"].values()))
        self.assertEqual(summary["total_findings"], 1)

    def test_event_page_total_matches_returned_rows(self) -> None:
        page = self.query_db.query_events(self.db_path, limit=50)
        self.assertEqual(page["total"], len(page["items"]))
        self.assertEqual(page["total"], 1)

    def test_writer_commit_is_not_lost(self) -> None:
        self.query_db.query_events(self.db_path, limit=50)
        self._patch.stop()
        try:
            self.assertEqual(self.query_db.query_events(self.db_path, limit=50)["total"], 2)
        finally:
            self._patch.start()


class _BatchReader:
    """Fake EVE reader: returns the queued batches, then stops the loop on the first empty poll."""

    def __init__(self, batches: list[list[dict]], stop_event: threading.Event) -> None:
        self.batches = list(batches)
        self.stop_event = stop_event

    def poll_events(self, max_events: int = 256) -> list[dict]:
        if self.batches:
            return self.batches.pop(0)
        self.stop_event.set()
        return []


class _Stub:
    flow_rules = FlowRules(lambda _ip: True)

    def is_inside(self, _ip: str) -> bool:
        return True


class _NoFindings(_Stub):
    def process_event(self, _event: dict) -> list:
        return []


class TestP1BusyBatchesDoNotSleep(unittest.TestCase):
    def test_full_quiet_batches_never_sleep_and_idle_still_sleeps(self) -> None:
        stop = threading.Event()
        quiet_batch = [{"event_type": "flow"} for _ in range(256)]
        reader = _BatchReader([quiet_batch] * 20, stop)
        eng = HeuristicEngine(detectors=_NoFindings(), reader=reader)
        with patch.object(engine_mod.time, "sleep") as fake_sleep:
            eng.run_loop(poll_interval=0.05, stop_event=stop)
        self.assertEqual(fake_sleep.call_count, 1, "only the final empty poll may sleep")

    def test_poll_once_still_returns_the_findings_list(self) -> None:
        stop = threading.Event()
        eng = HeuristicEngine(detectors=_NoFindings(), reader=_BatchReader([[{"a": 1}]], stop))
        self.assertEqual(eng.poll_once(), [])


class _CountingDB:
    def __init__(self) -> None:
        self.size_checks = 0
        self.inserts = 0

    def insert_finding(self, _finding, action: str = "alert", enforced: bool | None = None, incident: str = "") -> int:
        self.inserts += 1
        return self.inserts

    def recent_findings(self, _since: float) -> list:
        return []

    def confirmed(self, _value: int = 1) -> list:
        return []

    def marked_false(self) -> list:
        return []

    def enforce_size_cap(self, max_bytes: int) -> int:
        self.size_checks += 1
        return 0


class _AlwaysFinds(_Stub):
    def __init__(self) -> None:
        self.ports = itertools.count(1)

    def process_event(self, _event: dict) -> list:
        return [dataclasses.replace(_finding("LAB"), dst_port=next(self.ports))]


class _Responder:
    short_ban_threshold = 70

    def ban_target(self, finding) -> str:
        return finding.dst_ip

    def handle_finding(self, _finding, **_options) -> dict:
        return {"action": "alert"}


class TestR2StorageCheckRunsOnAnIdleHour(unittest.TestCase):
    def _run_idle(self, clock_values: list[float]) -> _CountingDB:
        stop = threading.Event()
        db = _CountingDB()
        ticks = iter(clock_values)
        now = {"t": next(ticks)}

        class _IdleReader:
            def poll_events(self, max_events: int = 256) -> list:
                return []

        def fake_sleep(_seconds: float) -> None:
            try:
                now["t"] = next(ticks)
            except StopIteration:
                stop.set()

        eng = HeuristicEngine(
            detectors=_NoFindings(),
            db=db,
            reader=_IdleReader(),
            maintenance_interval=3600.0,
            clock=lambda: now["t"],
        )
        with patch.object(engine_mod.time, "sleep", side_effect=fake_sleep):
            eng.run_loop(poll_interval=0.05, stop_event=stop)
        return db

    def test_no_check_before_the_deadline(self) -> None:
        self.assertEqual(self._run_idle([0.0, 1800.0, 3599.0]).size_checks, 0)

    def test_one_check_at_the_deadline_then_next_hour(self) -> None:
        self.assertEqual(self._run_idle([0.0, 3600.0, 3700.0]).size_checks, 1)
        self.assertEqual(self._run_idle([0.0, 3600.0, 3700.0, 7200.0]).size_checks, 2)

    def test_insert_trigger_still_checks_after_500_findings(self) -> None:
        db = _CountingDB()
        eng = HeuristicEngine(detectors=_AlwaysFinds(), responder=_Responder(), db=db, prune_interval=500)
        for _ in range(500):
            eng.process_event({})
        self.assertEqual(db.size_checks, 1)


class TestFindingsDatabaseTrouble(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "k.db"

    def engine(self, db: TelemetryDB, handled: list) -> HeuristicEngine:
        class Two(_AlwaysFinds):
            def process_event(self, event: dict) -> list:
                return super().process_event(event) + super().process_event(event)

        class Counting(_Responder):
            def handle_finding(self, finding, **_options) -> dict:
                handled.append(finding)
                return {"action": "alert"}

        return HeuristicEngine(detectors=Two(), responder=Counting(), db=db)

    def test_a_full_disk_does_not_end_detection(self) -> None:
        db, handled = TelemetryDB(self.path), []
        self.addCleanup(db.close)
        eng = self.engine(db, handled)
        db._conn.execute("PRAGMA max_page_count = 1;")  # nothing can be added any more
        with self.assertLogs("karamazov-heuristics", "WARNING"):
            for _ in range(200):
                eng.process_event({})
        self.assertEqual(len(handled), 400)  # the second finding of an event is judged too
        self.assertGreater(eng.db_errors, 0)
        db._conn.execute("PRAGMA max_page_count = 100000;")
        stored = count_findings(db)
        eng.process_event({})
        self.assertEqual(count_findings(db), stored + 2)  # storing goes on once there is room
        with patch.object(db, "enforce_size_cap", side_effect=sqlite3.OperationalError("database or disk is full")):
            eng._trim_db()

    def test_a_damaged_database_is_set_aside(self) -> None:
        db = TelemetryDB(self.path)
        for _ in range(300):
            db.insert_finding(_finding("LAB"))
        db.close()
        good = self.path.read_bytes()
        for damaged in (b"garbage" * 300, good[:len(good) // 2], good[:4096] + b"\xff" * 40000 + good[44096:]):
            with self.subTest(size=len(damaged)):
                self.path.write_bytes(damaged)
                with self.assertLogs("karamazov-heuristics", "ERROR"):
                    db = engine_mod.open_findings_db(self.path)
                self.assertEqual(count_findings(db), 0)
                db.insert_finding(_finding("LAB"))
                db.close()
                self.assertEqual(Path(f"{self.path}.damaged").read_bytes(), damaged)

    def test_without_a_database_detection_runs(self) -> None:
        self.path.mkdir()
        with self.assertLogs("karamazov-heuristics", "ERROR"):
            db = engine_mod.open_findings_db(self.path)
        self.assertIsNone(db)
        handled: list = []
        eng = self.engine(db, handled)
        eng.process_event({})
        self.assertEqual(len(handled), 2)
        # What was in the way is gone: findings are stored without a restart.
        self.path.rmdir()
        now, stop = [0.0], threading.Event()
        eng.db_path, eng._clock = self.path, lambda: now[0]

        def poll() -> list:
            now[0] += 200
            if now[0] > 1000:
                stop.set()
            return []
        eng.poll_once = poll
        with patch.object(engine_mod, "wait_for_events"), self.assertLogs("karamazov-heuristics", "WARNING"):
            eng.run_loop(stop_event=stop)
        self.addCleanup(eng.db.close)
        eng.process_event({})
        self.assertEqual(count_findings(eng.db), 2)


def _manifest_deps(have_ndpi: str) -> dict[str, str]:
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ)
        env.update(
            {
                "BUILD_DIR": str(Path(tmp) / "build"),
                "DIST_DIR": str(Path(tmp) / "dist"),
                "SKIP_C_BUILD": "1",
                "HAVE_NDPI": have_ndpi,
            }
        )
        proc = subprocess.run(
            ["bash", str(REPO_ROOT / "deploy" / "build_pkg.sh"), "--stage-only"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"build_pkg.sh failed: {proc.stderr}")
        manifest = (Path(tmp) / "build" / "pkg-meta" / "+MANIFEST").read_text(encoding="utf-8")
    block = re.search(r"^deps: \{\n(.*?)^\}", manifest, re.S | re.M)
    assert block is not None, manifest
    return dict(re.findall(r'^\s+([\w.+-]+): \{ origin: "([\w./+-]+)" \}', block.group(1), re.M))


class TestB1PackageDependenciesAgree(unittest.TestCase):
    def _plugin_depends(self) -> set[str]:
        mk = (REPO_ROOT / "opnsense-plugin" / "Makefile").read_text(encoding="utf-8")
        match = re.search(r"^PLUGIN_DEPENDS=\s*(.+)$", mk, re.M)
        assert match is not None
        return set(match.group(1).split())

    def test_manifest_lists_feature_dependencies(self) -> None:
        deps = _manifest_deps("0")
        self.assertEqual(
            deps,
            {
                "suricata": "security/suricata",
                "py313-sqlite3": "databases/py-sqlite3",
                "py313-yara": "security/py-yara",
                "clamav": "security/clamav",
            },
        )

    def test_ndpi_dependency_only_for_ndpi_builds(self) -> None:
        self.assertNotIn("ndpi", _manifest_deps("0"))
        self.assertEqual(_manifest_deps("1").get("ndpi"), "net/ndpi")

    def test_standalone_manifest_matches_plugin_makefile(self) -> None:
        self.assertEqual(set(_manifest_deps("1")), self._plugin_depends())


class TestC1C2WorkflowIsPinnedAndStrict(unittest.TestCase):
    def setUp(self) -> None:
        wf = REPO_ROOT / ".github" / "workflows"
        self.files = {p.name: p.read_text(encoding="utf-8") for p in sorted(wf.glob("*.yml"))}
        self.ci = self.files["ci.yml"]

    def test_every_action_is_pinned_to_a_full_commit(self) -> None:
        seen = 0
        for name, text in self.files.items():
            for ref in re.findall(r"^\s*-?\s*uses:\s*(\S+)", text, re.M):
                seen += 1
                if ref.startswith("./.github/workflows/"):
                    self.assertTrue((REPO_ROOT / ref).is_file(), f"{name}: missing local workflow {ref}")
                    continue
                self.assertRegex(ref, r"^[\w.-]+/[\w.-]+(?:/[\w.-]+)*@[0-9a-f]{40}$", f"{name}: unpinned action {ref}")
        self.assertTrue(seen)

    def test_checkout_does_not_persist_credentials(self) -> None:
        for name, text in self.files.items():
            for _ in re.findall(r"uses:\s*actions/checkout@", text):
                self.assertTrue(re.search(r"persist-credentials:\s*false", text), f"{name}: checkout persists credentials")

    def test_no_test_family_can_be_skipped_silently(self) -> None:
        for name, text in self.files.items():
            self.assertFalse("skipping" in text.lower(), f"{name} still has a skipping fallback")
            self.assertFalse(re.search(r"if \[ -f tests/|if ls tests/", text), f"{name} still guards a test family")

    def test_python_step_rejects_zero_tests_and_skips(self) -> None:
        # The rejection lives in run_all.check_unittest (exercised by test_ci_gate); the workflows
        # must run it in strict mode under bash so pipefail is on.
        tests_wf = self.files["tests.yml"]
        self.assertIn("run_all.py --strict", tests_wf)
        self.assertIn("shell: bash", tests_wf)
        runner = (REPO_ROOT / "tests" / "run_all.py").read_text(encoding="utf-8")
        self.assertIn("skipped=", runner)
        self.assertIn("Ran (", runner)


if __name__ == "__main__":
    unittest.main()
