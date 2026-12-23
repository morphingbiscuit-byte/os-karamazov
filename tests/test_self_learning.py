"""Live anomaly model, opt-in self-learning on local traffic, and the guard rails around both."""

from __future__ import annotations

import json
import os
from pathlib import Path
import random
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
for _d in (
    REPO_ROOT / "daemon" / "karamazov-ml",
    REPO_ROOT / "daemon" / "karamazov-heuristics",
    REPO_ROOT / "daemon" / "karamazov-avd",
    REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov",
):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

import live_model  # noqa: E402
from model_manager import ModelManager  # noqa: E402
from detectors import Finding, HeuristicDetectors  # noqa: E402
from responder import GraduatedResponder  # noqa: E402
import engine  # noqa: E402
import scanner  # noqa: E402
import self_test  # noqa: E402


def _benign(rng: random.Random) -> list[float]:
    return [
        0.15, min(1, abs(rng.gauss(0.02, 0.02))), 0.40, 0.45, min(1, abs(rng.gauss(0.2, 0.1))), 0.55,
        0.08, 0.08, 0.05, 0.04, 0.04, min(1, max(0, rng.gauss(0.32, 0.06))),
        0.90 if rng.random() < 0.02 else 0.03, 0.85 if rng.random() < 0.1 else 0.05, 0.0,
        min(1, abs(rng.gauss(0.02, 0.02))),
    ]


class _Clock:
    def __init__(self, start: float = 1000.0) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t


class TestFlowReservoir(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / live_model.RESERVOIR_FILE

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_one_source_cannot_define_normal(self) -> None:
        res = live_model.FlowReservoir(self.path, capacity=1000, rng=random.Random(1))
        accepted = sum(res.add([0.5] * 16, "203.0.113.66") for _ in range(500))
        self.assertEqual(accepted, res.per_source_max)
        self.assertEqual(res.per_source_max, 20)  # 2% of 1000

    def test_sources_are_stored_hashed_and_sample_survives_restart(self) -> None:
        clock = _Clock()
        res = live_model.FlowReservoir(self.path, capacity=64, rng=random.Random(2), clock=clock)
        rng = random.Random(3)
        for i in range(500):
            res.add(_benign(rng), f"192.0.2.{i % 100}")
            clock.t += 10
        res.save()
        raw = self.path.read_text(encoding="utf-8")
        self.assertNotIn("192.0.2.", raw)
        self.assertEqual(oct(os.stat(self.path).st_mode & 0o777), "0o600")
        again = live_model.FlowReservoir(self.path, capacity=64)
        self.assertEqual(len(again.vectors), 64)
        self.assertEqual(again.seen, 500)
        self.assertAlmostEqual(again.span_sec(), 4990.0)
        self.assertEqual(again.salt, res.salt)

    def test_bad_vectors_are_ignored(self) -> None:
        res = live_model.FlowReservoir(self.path)
        self.assertFalse(res.add([0.1] * 15, "a"))
        self.assertFalse(res.add([float("nan")] + [0.1] * 15, "a"))
        self.assertFalse(res.add(["x"] * 16, "a"))
        self.assertTrue(res.add([2.0] + [0.1] * 15, "a"))
        self.assertEqual(res.vectors[0][0], 1.0)  # clamped into [0, 1]

    def test_a_damaged_file_does_not_stop_anything(self) -> None:
        good = {"vectors": [[0.5] * 16], "sources": ["a"], "seen": 7, "first_ts": 1, "last_ts": 7201, "salt": "ab" * 16}
        cases = [{**good, k: v} for k in good for v in ("x", [], {}, None, True, -1, 10 ** 400, float("inf"), float("nan"), "\ud800" * 32)]
        texts = [json.dumps(c) for c in cases] + ["", "[1]", "[" * 200_000, json.dumps({**good, "vectors": [[10 ** 400] * 16]})]
        for text in texts:
            with self.subTest(text=text[:200]):
                self.path.write_text(text)
                live_model.self_learning_status(self.path.parent)
                res = live_model.FlowReservoir(self.path)
                self.assertTrue(res.add([0.1] * 16, "b"))
                res.save()
        for name in (live_model.STATE_FILE, live_model.CALIBRATION_FILE):
            for text in ('{"last_attempt": "x", "a": 1, "b": {"calibrated_at": "x"}}', "[" * 200_000):
                (self.path.parent / name).write_text(text)
                live_model.self_learning_status(self.path.parent)
                live_model.save_calibration(self.path.parent, "0" * 64, 0.5, 1)

    def test_only_plain_files_are_read(self) -> None:
        # Root reads these for the status command, in a folder that belongs to the engine.
        other = self.path.parent / "other"
        other.write_text(json.dumps({"last_result": "text of another file"}))
        state = self.path.parent / live_model.STATE_FILE
        state.symlink_to(other)
        os.mkfifo(self.path)
        out = live_model.self_learning_status(self.path.parent)
        self.assertEqual((out["samples"], out["last_result"]), (0, {}))


class TestSelfLearn(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        ModelManager(model_dir=self.dir)
        self.factory_sha = live_model.load_and_verify_karamazovml(self.dir / "active.karamazovml")["sha256_hex"]

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _collect(self, count: int, span_sec: float) -> None:
        clock = _Clock()
        res = live_model.FlowReservoir(self.dir / live_model.RESERVOIR_FILE, rng=random.Random(4), clock=clock)
        rng = random.Random(5)
        step = span_sec / max(1, count)
        for i in range(count):
            res.add(_benign(rng), f"10.0.{i % 7}.{i % 251}")
            clock.t += step
        res.save()

    def test_waits_until_it_has_seen_enough(self) -> None:
        self._collect(500, 3600)
        out = live_model.self_learn(self.dir, now=2e9, seed=1)
        self.assertEqual(out["status"], "collecting")
        self.assertFalse((self.dir / live_model.STATE_FILE).exists(), "collecting is not an attempt")

    def test_a_clock_that_was_ahead_does_not_stop_learning(self) -> None:
        self._collect(500, 3600)
        (self.dir / live_model.STATE_FILE).write_text(json.dumps({"last_attempt": 3e9}))
        self.assertEqual(live_model.self_learn(self.dir, now=2e9, seed=1)["status"], "collecting")

    def test_promotes_a_calibrated_model_and_keeps_the_old_one(self) -> None:
        self._collect(5000, 2 * 86400)
        out = live_model.self_learn(self.dir, now=2e9, seed=1)
        self.assertEqual(out["status"], "promoted", out)
        self.assertLess(out["false_alarm_rate"], 0.05)
        self.assertGreaterEqual(out["anomaly_recall"], 0.80)
        self.assertNotEqual(out["sha256"], self.factory_sha)
        prev = live_model.load_and_verify_karamazovml(self.dir / "previous.karamazovml")
        self.assertEqual(prev["sha256_hex"], self.factory_sha, "rollback target is the model it replaced")
        cal = live_model.load_calibration(self.dir)
        self.assertAlmostEqual(cal[out["sha256"]]["flow_cutoff"], out["flow_cutoff"], places=3)
        self.assertFalse((self.dir / live_model.CANDIDATE_FILE).exists())
        # The file model is carried over unchanged.
        new = live_model.load_and_verify_karamazovml(self.dir / "active.karamazovml")
        self.assertEqual(new["gbdt_trees"], prev["gbdt_trees"])

        again = live_model.self_learn(self.dir, now=2e9 + 60, seed=1)
        self.assertEqual(again["status"], "not_due")

    def test_a_candidate_that_fails_the_gates_changes_nothing(self) -> None:
        self._collect(5000, 2 * 86400)

        class _Strict:
            def __init__(self, d: Path) -> None:
                self.real = ModelManager(model_dir=d)

            def get_active_model(self) -> dict:
                return self.real.get_active_model()

            def promote_candidate(self, *_a, **_k) -> dict:
                raise ValueError("Shadow-canary rejected candidate: benign FP rate 0.120 >= 0.05")

        before = (self.dir / "active.karamazovml").read_bytes()
        out = live_model.self_learn(self.dir, now=2e9, seed=1, manager_factory=_Strict)
        self.assertEqual(out["status"], "rejected")
        self.assertIn("FP rate", out["reason"])
        self.assertEqual((self.dir / "active.karamazovml").read_bytes(), before)
        self.assertFalse((self.dir / live_model.CANDIDATE_FILE).exists())
        state = json.loads((self.dir / live_model.STATE_FILE).read_text(encoding="utf-8"))
        self.assertEqual(state["last_result"]["status"], "rejected")


class TestLiveModel(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        ModelManager(model_dir=self.dir)
        self.path = self.dir / "active.karamazovml"
        self.clock = _Clock()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_uncalibrated_model_uses_the_conservative_cutoff(self) -> None:
        live = live_model.LiveModel(self.path, clock=self.clock)
        score, cutoff = live.flow_score([0.1] * 16)
        self.assertEqual(cutoff, live_model.UNCALIBRATED_FLOW_CUTOFF)
        self.assertFalse(live.calibrated)
        self.assertTrue(0.0 <= live.file_probability([0.1] * 16) <= 1.0)

    def test_picks_up_a_new_model_and_its_calibration(self) -> None:
        live = live_model.LiveModel(self.path, check_interval_sec=30, clock=self.clock)
        live.flow_score([0.1] * 16)
        old_sha = live.model["sha256_hex"]
        rng = random.Random(9)
        forest = live_model.fit_iforest([_benign(rng) for _ in range(600)], num_trees=8, subsample_size=128, seed=3)
        active = live.model
        live_model.export_karamazovml(
            forest, {"trees": active["gbdt_trees"], "base_score": active["header"]["gbdt_base_score"]}, self.path)
        new_sha = live_model.load_and_verify_karamazovml(self.path)["sha256_hex"]
        live_model.save_calibration(self.dir, new_sha, 0.31, 100)
        live.flow_score([0.1] * 16)
        self.assertEqual(live.model["sha256_hex"], old_sha, "not re-checked before the interval")
        self.clock.t += 31
        _, cutoff = live.flow_score([0.1] * 16)
        self.assertEqual(live.model["sha256_hex"], new_sha)
        self.assertAlmostEqual(cutoff, 0.31)
        self.assertTrue(live.calibrated)

    def test_a_corrupt_replacement_keeps_the_working_model(self) -> None:
        live = live_model.LiveModel(self.path, check_interval_sec=1, clock=self.clock)
        live.flow_score([0.1] * 16)
        good = live.model["sha256_hex"]
        self.path.write_bytes(b"AGML" + b"\x00" * 100)
        self.clock.t += 2
        with self.assertLogs("karamazov-ml", level="ERROR"):
            result = live.flow_score([0.1] * 16)
        self.assertIsNotNone(result)
        self.assertEqual(live.model["sha256_hex"], good)


def _flow_event() -> dict:
    return {"event_type": "flow", "src_ip": "192.0.2.10", "dst_ip": "198.51.100.5", "dst_port": 443,
            "proto": "TCP", "vlan_zone": "LAN", "ts": time.time()}


class TestAnomalyFindingsOnlyAlert(unittest.TestCase):
    def test_flow_anomaly_scores_low_and_is_never_banned(self) -> None:
        det = HeuristicDetectors(ml_scorer=lambda _v: (0.95, 0.30))
        findings = [f for f in det.process_event(_flow_event()) if f.detector == "ml_zeroday_flow"]
        self.assertEqual(len(findings), 1)
        self.assertTrue(50 <= findings[0].score <= 65, findings[0].score)

        sent: list = []
        responder = GraduatedResponder(default_mode="enforce", global_mode="enforce",
                                       enforcer_sender=lambda *a, **k: sent.append(a) or {"ok": True},
                                       syslog_sender=lambda *a, **k: None, short_ban_threshold=50)
        strong = Finding(detector="ml_zeroday_flow", mitre_id="T1071", score=99, src_ip="203.0.113.9",
                         dst_ip="192.0.2.10", dst_port=443, proto="TCP", vlan_zone="LAN", sni="", ja4="",
                         summary="x", ts=time.time())
        decision = responder.handle_finding(strong)
        self.assertEqual(decision["action"], "alert")
        self.assertFalse(decision["enforced"])
        self.assertEqual(sent, [])

    def test_below_the_cutoff_nothing_is_reported_and_the_flow_is_offered_for_learning(self) -> None:
        offered: list = []
        det = HeuristicDetectors(ml_scorer=lambda _v: (0.20, 0.30), ml_sample_sink=lambda v, s: offered.append((v, s)))
        self.assertEqual(det.process_event(_flow_event()), [])
        self.assertEqual(len(offered), 1)
        self.assertEqual(offered[0][1], "192.0.2.10")
        self.assertEqual(len(offered[0][0]), 16)

    def test_flagged_flows_are_never_learned(self) -> None:
        offered: list = []
        det = HeuristicDetectors(ml_scorer=lambda _v: (0.95, 0.30), ml_sample_sink=lambda v, s: offered.append(v))
        self.assertTrue(det.process_event(_flow_event()))
        self.assertEqual(offered, [])

    def test_uncalibrated_float_scorer_keeps_the_fixed_cutoff(self) -> None:
        det = HeuristicDetectors(ml_scorer=lambda _v: 0.70)
        self.assertFalse([f for f in det.process_event(_flow_event()) if f.detector == "ml_zeroday_flow"])


class TestWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        ModelManager(model_dir=self.dir)
        self.model = str(self.dir / "active.karamazovml")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_heuristics_load_the_model_and_learn_only_when_asked(self) -> None:
        det = engine.build_detectors_from_config({"ml": {"model_path": self.model}})
        self.assertIsNotNone(det.ml_scorer)
        self.assertIsNone(det.ml_reservoir)
        self.assertIsNone(det.ml_sample_sink)
        det = engine.build_detectors_from_config({"ml": {"model_path": self.model, "self_learning": True}})
        self.assertIsNotNone(det.ml_reservoir)
        self.assertEqual(det.ml_reservoir.path, self.dir / live_model.RESERVOIR_FILE)
        det = engine.build_detectors_from_config({"ml": {"enabled": False}})
        self.assertIsNone(det.ml_scorer)

    def test_engine_saves_the_sample(self) -> None:
        det = engine.build_detectors_from_config({"ml": {"model_path": self.model, "self_learning": True}})
        eng = engine.HeuristicEngine(detectors=det, responder=GraduatedResponder(syslog_sender=lambda *a, **k: None))
        eng.process_event({**_flow_event(), "ml_features": [0.1] * 16})
        self.assertTrue(det.ml_reservoir.dirty)
        eng.save_ml_reservoir()
        self.assertTrue((self.dir / live_model.RESERVOIR_FILE).is_file())

    def test_file_model_alone_cannot_block_a_file(self) -> None:
        sc = scanner.PipelineScanner(ml_gbdt_scorer=lambda _f: 0.99, block_score=75)
        verdict = sc.scan_bytes(b"plain text report, nothing executable\n" * 20, filename="notes.txt")
        self.assertFalse(verdict.malicious)
        self.assertEqual(verdict.score, 74)
        self.assertTrue(verdict.details.get("ml_needs_corroboration"))
        self.assertIsNotNone(scanner.build_scanner_from_config(
            {"ml_model_path": self.model, "clamav_enabled": False}).ml_gbdt_scorer)

    def test_watchdog_learns_only_when_switched_on(self) -> None:
        cfg = self.dir / "karamazov.json"
        cfg.write_text(json.dumps({"general": {"mlSelfLearning": False}}), encoding="utf-8")
        self.assertEqual(self_test.check_self_learning(cfg, self.dir)["status"], "off")
        cfg.write_text(json.dumps({"general": {"mlSelfLearning": True}}), encoding="utf-8")
        self.assertEqual(self_test.check_self_learning(cfg, self.dir)["status"], "collecting")



class TestMonitorModeRecordsWouldBeBlocks(unittest.TestCase):
    def _finding(self, detector: str, score: int) -> Finding:
        return Finding(detector=detector, mitre_id="T1071", score=score, src_ip="203.0.113.9", dst_ip="192.0.2.10",
                       dst_port=443, proto="TCP", vlan_zone="LAN", sni="", ja4="", summary="x", ts=time.time())

    def test_monitor_mode_says_what_enforce_would_have_done(self) -> None:
        r = GraduatedResponder(default_mode="monitor", global_mode="monitor", syslog_sender=lambda *a, **k: None,
                               enforcer_sender=lambda *a, **k: self.fail("monitor mode must not ban"))
        self.assertEqual(r.handle_finding(self._finding("c2_beacon", 75))["action"], "monitor_would_ban_short")
        self.assertEqual(r.handle_finding(self._finding("c2_beacon", 95))["action"], "monitor_would_ban_long")
        self.assertEqual(r.handle_finding(self._finding("c2_beacon", 50))["action"], "monitor_alert")
        self.assertEqual(r.handle_finding(self._finding("ml_zeroday_flow", 99))["action"], "monitor_alert")

    def test_summary_counts_them(self) -> None:
        from engine import TelemetryDB
        import query_db

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "k.db"
            db = TelemetryDB(db_path=db_path)
            db.insert_finding(self._finding("c2_beacon", 75), action="monitor_would_ban_short")
            db.insert_finding(self._finding("c2_beacon", 95), action="monitor_would_ban_long")
            db.insert_finding(self._finding("c2_beacon", 50), action="monitor_alert")
            db.close()
            out = query_db.query_summary(db_path, Path(tmp) / "feeds")
        self.assertEqual(out["would_block"], 2)
        self.assertEqual(out["blocked_actions"], 0)


if __name__ == "__main__":
    unittest.main()
