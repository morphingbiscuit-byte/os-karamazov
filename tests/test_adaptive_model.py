"""The per-device model that keeps learning: detection, limits, damage, restarts and wiring."""

from __future__ import annotations

import json
import math
from pathlib import Path
import random
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
for _d in (
    REPO_ROOT / "daemon" / "karamazov-ml",
    REPO_ROOT / "daemon" / "karamazov-heuristics",
    REPO_ROOT / "daemon" / "karamazov-avd",
    REPO_ROOT / "tests",
):
    if str(_d) not in sys.path:
        sys.path.insert(0, str(_d))

import adaptive_model as am  # noqa: E402
from adaptive_model import AdaptiveModel, adaptive_status  # noqa: E402
from detectors import HeuristicDetectors  # noqa: E402
import engine  # noqa: E402
from flow_sim import FlowSim  # noqa: E402
from responder import GraduatedResponder  # noqa: E402
from zones import ZoneMap  # noqa: E402

LAN = {"zones": [{"name": "LAN", "mode": "monitor", "networks": ["192.0.2.0/24"]}]}
EXTRACT = HeuristicDetectors(zone_map=ZoneMap.from_config(LAN))._extract_fields


def setUpModule() -> None:
    _Trained.build()


def tearDownModule() -> None:
    _Trained.tmp.cleanup()


class _Clock:
    def __init__(self, t: float = 1_750_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _model(clock: _Clock, path: Path | None = None, **kw: object) -> AdaptiveModel:
    return AdaptiveModel(path, is_local=lambda ip: ip.startswith("192.0.2."), clock=clock, wall=clock, **kw)


def _feed(model: AdaptiveModel, clock: _Clock, stream) -> list[dict]:
    alerts: list[dict] = []
    for ev, _label in stream:
        clock.t = ev["timestamp"] = max(clock.t, ev["timestamp"])
        alerts += model.observe(EXTRACT(ev))
    return alerts


def _flow(ts: float, src: str = "192.0.2.10", dst: str = "198.51.100.5", port: int = 443, **flow: object) -> dict:
    return {"event_type": "flow", "timestamp": ts, "src_ip": src, "dst_ip": dst, "dst_port": port, "proto": "TCP",
            "flow": {"pkts_toserver": 5, "pkts_toclient": 5, "bytes_toserver": 900, "bytes_toclient": 4000, **flow}}


class _Trained:
    """36 hours of ordinary traffic, learned once; every test starts from the saved copy."""

    @classmethod
    def build(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.path = Path(cls.tmp.name) / am.STATE_FILE
        clock = _Clock()
        cls.model = _model(clock, cls.path)
        cls.quiet_alerts = _feed(cls.model, clock, FlowSim(seed=5).benign(36))
        cls.model.save()
        cls.end = clock.t

    @classmethod
    def load(cls) -> tuple[AdaptiveModel, _Clock]:
        clock = _Clock(cls.end)
        return _model(clock, cls.path), clock


class TestDetection(unittest.TestCase):
    def test_learns_quietly_then_watches(self) -> None:
        status = _Trained.model.status()
        self.assertEqual(status["phase"], "watching")
        self.assertEqual(status["errors"], 0)
        self.assertLessEqual(len(_Trained.quiet_alerts), 6)

    def test_reports_the_scanning_device_only_as_an_alert(self) -> None:
        model, clock = _Trained.load()
        rng = random.Random(1)
        scan = [(_flow(clock.t + i, dst="203.0.113.77", port=p, pkts_toclient=1, bytes_toclient=60), "scan")
                for i, p in enumerate(rng.sample(range(1, 60000), 200))]
        alerts = [a for a in _feed(model, clock, scan) if a["src_ip"] == "192.0.2.10"]
        self.assertTrue(alerts)
        self.assertIn("ports_on_one_dst", [s for a in alerts for s in a["evidence"]["signals"]])
        self.assertTrue(all(50 <= a["score"] <= 65 for a in alerts))
        self.assertLessEqual(len(alerts), 2, "one event must not be told again and again")

    def test_no_alert_during_the_first_day(self) -> None:
        clock = _Clock()
        model = _model(clock)
        flood = [(_flow(clock.t + i, dst=f"203.0.113.{i % 250}", port=i % 60000), "x") for i in range(3000)]
        self.assertEqual(_feed(model, clock, flood), [])
        self.assertEqual(model.status()["phase"], "learning")

    def test_a_patient_ramp_cannot_move_normal_past_the_weekly_limit(self) -> None:
        b, rng = am._Baseline(), random.Random(2)
        t = 0.0
        for _ in range(300):
            b.learn([5 + rng.gauss(0, 1)] * am.N, am.HOST_RATE, t)
            t += 600
        b.learn([5.0] * am.N, am.HOST_RATE, t)
        anchor, sd = b.am[0], math.sqrt(b.av[0] + am.VAR_FLOOR)
        while t < b.due - 600:
            t += 600
            b.learn([b.m[0] + 2.9 * math.sqrt(b.v[0] + am.VAR_FLOOR)] * am.N, am.HOST_RATE, t)
        self.assertLessEqual(b.m[0], anchor + am.CLIP_SD * sd + 1e-6)
        self.assertLessEqual(b.v[0], am.MAX_VAR_GROWTH * (b.av[0] + am.VAR_FLOOR) + 1e-6)

    def test_missing_packet_counters_are_not_unanswered_connections(self) -> None:
        for flow, unanswered in (({"bytes_toserver": 60}, 0), ({"bytes_toserver": 60, "pkts_toclient": 0}, 1)):
            clock = _Clock()
            model = _model(clock)
            event = _flow(clock.t)
            event["flow"] = flow
            model.observe(EXTRACT(event))
            host = next(iter(model.hosts.values()))
            self.assertEqual(host.scales[0].w.fail, unanswered)


class TestAlertVolume(unittest.TestCase):
    def _raise(self, model: AdaptiveModel, last: int, feature: str) -> list[dict]:
        host = model._host(f"192.0.2.{last}", "LAN")
        index = [n for n, _ in am.FEATURES].index(feature)
        out: list[dict] = []
        model._alert(model.scales[0], host, am._Window(0), [(5.0, index)], 1e6, 0.0, True, out)
        return out

    def test_many_devices_changing_together_are_one_notice(self) -> None:
        model, _ = _Trained.load()
        told = [self._raise(model, n, "new_dsts") for n in range(10, 16)]
        self.assertEqual([len(t) for t in told], [1, 1, 1, 1, 0, 0])
        self.assertEqual(told[3][0]["evidence"]["behaviour"], "network_change")
        self.assertEqual(model.counts["folded"], 3)
        self.assertEqual(len(self._raise(model, 16, "ports_on_one_dst")), 1, "a scan is never folded")

    def test_repeats_back_off_and_reset_after_a_quiet_spell(self) -> None:
        model, _ = _Trained.load()
        self.assertEqual(len(self._raise(model, 10, "flows")), 1)
        self.assertEqual(len(self._raise(model, 10, "flows")), 0)
        waits = []
        for _ in range(4):
            until, wait = model.hosts[model._id("192.0.2.10")].mute[0]
            waits.append(wait)
            model.t = until + 1
            self.assertEqual(len(self._raise(model, 10, "flows")), 1)
        self.assertEqual(waits, [3600, 7200, 14400, 21600])
        model.t += 10 * 86400
        self._raise(model, 10, "flows")
        self.assertEqual(model.hosts[model._id("192.0.2.10")].mute[0][1], 3600)


class TestLimits(unittest.TestCase):
    def test_made_up_sources_cannot_push_out_real_devices_or_grow_memory(self) -> None:
        clock = _Clock()
        model = _model(clock, max_hosts=16, max_known=64)
        for i in range(10):
            model.observe(EXTRACT(_flow(clock.t, src=f"192.0.2.{i + 1}")))
        rng = random.Random(3)
        for i in range(20000):
            clock.t += 0.05
            model.observe(EXTRACT(_flow(clock.t, src=f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(256)}",
                                        dst=f"203.0.113.{rng.randrange(256)}", port=rng.randrange(65536))))
        self.assertEqual(len(model.hosts), 16)
        self.assertTrue(all(model._id(f"192.0.2.{i + 1}") in model.hosts for i in range(10)))
        self.assertGreater(model.counts["ignored_hosts"], 19000)

    def test_one_loud_device_stays_within_every_table(self) -> None:
        clock = _Clock()
        model = _model(clock, max_known=64)
        rng = random.Random(4)
        for i in range(20000):
            clock.t += 0.02
            dst = f"{rng.randrange(20, 100)}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"
            model.observe(EXTRACT(_flow(clock.t, dst=dst, port=rng.randrange(65536))))
        host = next(iter(model.hosts.values()))
        w = host.scales[1].w
        self.assertLessEqual(len(host.known), 64)
        self.assertLessEqual(len(w.ext), am.MAX_NEW_DSTS * 2)
        self.assertLessEqual(len(w.pairs), am.MAX_PAIRS)
        self.assertLessEqual(len(w.ports), am.MAX_PORT_DSTS)
        self.assertLessEqual(len(w.young), am.MAX_YOUNG)
        self.assertLessEqual(len(model.ports), 2048)
        self.assertLessEqual(len(model.owners), 8192)

    def test_old_log_lines_and_clock_jumps_do_not_teach(self) -> None:
        clock = _Clock()
        model = _model(clock)
        model.observe(EXTRACT(_flow(clock.t - 3600)))
        self.assertEqual((model.counts["stale"], model.counts["events"]), (1, 0))
        before = model.t
        clock.t -= 10 * 86400
        model.observe(EXTRACT(_flow(clock.t)))
        self.assertGreaterEqual(model.t, before)


class TestState(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.path = self.dir / am.STATE_FILE

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_restart_keeps_what_was_learned(self) -> None:
        a, (b, _) = _Trained.model, _Trained.load()
        self.assertEqual(b.note, "")
        self.assertEqual(b.hosts.keys(), a.hosts.keys())
        self.assertAlmostEqual(b.t, a.t, delta=0.1)
        for x, y in zip(a.scales, b.scales):
            self.assertAlmostEqual(x.cutoff, y.cutoff)
            self.assertAlmostEqual(x.slow_cutoff, y.slow_cutoff)
            self.assertEqual(x.windows, y.windows)
        for key, host in a.hosts.items():
            for x, y in zip(host.scales, b.hosts[key].scales):
                self.assertEqual((x.n, bool(x.am)), (y.n, bool(y.am)))
                for p, q in zip(x.m + x.v + x.am, y.m + y.v + y.am):
                    self.assertAlmostEqual(p, q, delta=1e-3 * max(1.0, abs(p)))

    def test_a_restart_during_warm_up_is_not_damage(self) -> None:
        # Fewer totals than scores is the normal case after the first refit.
        clock = _Clock()
        model = _model(clock, self.path)
        model.scales[0].scores, model.scales[0].totals = [1.0] * 250, [0.5] * 50
        model.observe(EXTRACT(_flow(clock.t)))
        model.save()
        again = _model(clock, self.path)
        self.assertEqual(again.note, "")
        self.assertEqual((len(again.scales[0].scores), len(again.scales[0].totals)), (250, 50))

    def test_the_saved_state_names_no_address(self) -> None:
        text = _Trained.path.read_text(encoding="utf-8")
        self.assertNotIn("192.0.2.", text)
        self.assertNotIn("203.0.113.", text)

    def test_damage_means_learning_again_never_a_crash(self) -> None:
        good = _Trained.path.read_bytes()
        whole = json.loads(good)
        cases = [b"", b"{", b"[]", b"null", good[: len(good) // 2], b"\xff\xfe" + good]
        for change in ({"version": 99}, {"t": -5}, {"t": "x"}, {"salt": "00"}, {"scales": []}, {"hosts": [[1]]},
                       {"hosts": 7}, {"port_total": None}, {"features": []}):
            cases.append(json.dumps({**whole, **change}).encode())
        cases.append(good.replace(b'"t":', b'"t":NaN,"x":', 1))
        for raw in cases:
            self.path.write_bytes(raw)
            clock = _Clock()
            with self.assertLogs("karamazov-ml", "WARNING"):
                model = _model(clock, self.path)
            self.assertEqual((model.note, model.t, len(model.hosts)), ("state_reset", 0.0, 0), raw[:40])
            model.observe(EXTRACT(_flow(clock.t)))
            model.save()
            self.assertEqual(adaptive_status(self.dir)["note"], "state_reset")

    def test_random_damage_never_escapes(self) -> None:
        good = _Trained.path.read_bytes()
        rng = random.Random(6)
        with self.assertLogs("karamazov-ml", "WARNING") as logs:
            for _ in range(25):
                raw = bytearray(good)
                for _ in range(3):
                    raw[rng.randrange(len(raw))] = rng.randrange(256)
                self.path.write_bytes(raw)
                clock = _Clock()
                model = _model(clock, self.path)
                for i in range(40):  # past the first early check
                    model.observe(EXTRACT(_flow(clock.t + i)))
        self.assertTrue(logs.output)

    def test_status_reads_only_the_head_of_the_file(self) -> None:
        self.assertEqual(adaptive_status(self.dir), {"phase": "starting"})
        text = _Trained.path.read_text(encoding="utf-8")
        self.path.write_text(text[:4096], encoding="utf-8")
        status = adaptive_status(self.dir)
        self.assertEqual(status["phase"], "watching")
        self.assertEqual(status["devices"], len(_Trained.model.hosts))
        self.assertGreater(status["saved_at"], 0)
        for bad in ("", "{}", '{"status":', '{"status":{}}', '{"status":[]}', '{"status":{"phase":"x","saved_at":null}}'):
            self.path.write_text(bad, encoding="utf-8")
            self.assertEqual(adaptive_status(self.dir)["phase"], "unreadable", bad)

    def test_saves_are_rare(self) -> None:
        clock = _Clock()
        model = _model(clock, self.path)
        self.assertFalse(model.save_due())
        clock.t += am.FIRST_SAVE_SEC
        self.assertTrue(model.save_due())
        model.save()
        clock.t += am.SAVE_INTERVAL_SEC - 1
        self.assertFalse(model.save_due())


class TestWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.cfg = {**LAN, "ml": {"model_path": str(self.dir / "active.karamazovml"), "adaptive": True}}

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _engine(self, detectors: HeuristicDetectors) -> engine.HeuristicEngine:
        return engine.HeuristicEngine(detectors=detectors, responder=GraduatedResponder(syslog_sender=lambda *a, **k: None))

    def test_built_only_when_switched_on(self) -> None:
        self.assertIsNotNone(engine.build_detectors_from_config(self.cfg).adaptive)
        for ml in ({}, {"adaptive": False}, {"adaptive": "yes"}, {"adaptive": True, "enabled": False}):
            self.assertIsNone(engine.build_detectors_from_config({"ml": ml}).adaptive, ml)

    def test_zones_say_what_is_local_but_a_catch_all_does_not(self) -> None:
        zones = [{"name": "LAN", "mode": "monitor", "networks": ["192.0.2.0/24", "2001:db8::/32"]},
                 {"name": "WAN", "mode": "monitor", "networks": ["0.0.0.0/0", "::/0"]}]
        kind = engine.build_detectors_from_config({**self.cfg, "zones": zones}).adaptive._kind
        self.assertEqual([kind(ip) for ip in ("192.0.2.9", "2001:db8::9", "10.1.1.1", "203.0.113.9", "2606:4700::1", "x")],
                         [1, 1, 1, 2, 2, 0])

    def test_alerts_are_findings_that_never_ban(self) -> None:
        det = engine.build_detectors_from_config(self.cfg)
        alert = {"src_ip": "192.0.2.77", "vlan_zone": "LAN", "dst_ip": "203.0.113.5", "dst_port": 8443, "mitre_id": "T1071",
                 "score": 65, "summary": "This device x", "evidence": {"behaviour": "rare_port"}}
        with mock.patch.object(det.adaptive, "observe", return_value=[alert]):
            found = [f for f in det.process_event(_flow(time.time())) if f.detector == "ml_adaptive_device"]
        self.assertEqual([(f.src_ip, f.dst_ip, f.dst_port, f.score) for f in found], [("192.0.2.77", "203.0.113.5", 8443, 65)])
        sent: list = []
        responder = GraduatedResponder(default_mode="enforce", global_mode="enforce", short_ban_threshold=50,
                                       enforcer_sender=lambda *a, **k: sent.append(a) or {"ok": True},
                                       syslog_sender=lambda *a, **k: None)
        self.assertEqual(responder.handle_finding(found[0])["action"], "alert")
        self.assertEqual(sent, [])

    def test_a_model_error_costs_one_event_only(self) -> None:
        det = engine.build_detectors_from_config(self.cfg)
        with mock.patch.object(det.adaptive, "_flow", side_effect=RuntimeError("boom")), \
                self.assertLogs("karamazov-heuristics.detectors", "ERROR"):
            det.process_event({**_flow(time.time()), "canary_hit": True})
        self.assertEqual(det.adaptive.counts["errors"], 1)
        det.process_event(_flow(time.time()))
        self.assertEqual((det.adaptive.counts["errors"], det.adaptive.counts["events"]), (1, 2))

    def test_a_window_closes_even_when_scoring_it_fails(self) -> None:
        clock = _Clock()
        model = _model(clock)
        model.observe(EXTRACT(_flow(clock.t)))
        clock.t += 700
        with mock.patch.object(model, "_judge", side_effect=RuntimeError("boom")), self.assertRaises(RuntimeError):
            model.observe(EXTRACT(_flow(clock.t)))
        model.observe(EXTRACT(_flow(clock.t)))
        self.assertEqual(next(iter(model.hosts.values())).scales[0].w.n, 1)

    def test_hostile_values_never_raise(self) -> None:
        det = engine.build_detectors_from_config(self.cfg)
        values = (None, "", "x" * 5000, -1, 1e308, float("inf"), float("nan"), 10 ** 400, [], {}, True, "\x00", "\ud800")
        base = _flow(time.time())
        for key in ("src_ip", "dst_ip", "dst_port", "proto", "timestamp", "flow", "dns", "event_type", "vlan", "ndpi_risk_score"):
            for v in values:
                det.process_event({**base, key: v})
        for key in ("pkts_toclient", "bytes_toserver", "bytes_toclient", "age"):
            for v in values:
                det.process_event(_flow(time.time(), **{key: v}))
        for key in ("rrname", "rrtype", "type", "query"):
            for v in values:
                det.process_event({**base, "event_type": "dns", "dns": {"type": "query", "rrname": "a.example", key: v}})
        self.assertEqual(det.adaptive.counts["errors"], 0)
        det.adaptive.save()
        self.assertEqual(AdaptiveModel(self.dir / am.STATE_FILE).note, "")

    def test_one_bad_event_does_not_end_the_batch(self) -> None:
        eng = self._engine(engine.build_detectors_from_config(self.cfg))
        good = _flow(time.time())
        eng.reader = mock.Mock(poll_events=lambda max_events=0: [good, good, good])
        real, calls = eng.detectors.process_event, []

        def flaky(event: dict) -> list:
            calls.append(event)
            if len(calls) == 2:
                raise RuntimeError("boom")
            return real(event)

        with mock.patch.object(eng.detectors, "process_event", flaky), self.assertLogs("karamazov-heuristics.engine", "ERROR"):
            eng.poll_once()
        self.assertEqual((len(calls), eng.event_errors), (3, 1))

    def test_engine_saves_and_survives_a_full_disk(self) -> None:
        eng = self._engine(engine.build_detectors_from_config(self.cfg))
        eng.save_adaptive(only_if_due=True)
        self.assertFalse((self.dir / am.STATE_FILE).exists())
        eng.save_adaptive()
        self.assertEqual(adaptive_status(self.dir)["phase"], "learning")
        with mock.patch.object(am, "_atomic_write_text", side_effect=OSError("No space left")), \
                self.assertLogs("karamazov-heuristics.engine", "WARNING"):
            eng.save_adaptive()
        self._engine(HeuristicDetectors()).save_adaptive()

    def test_a_missing_module_leaves_the_other_checks_running(self) -> None:
        with mock.patch.dict(sys.modules, {"adaptive_model": None}), self.assertLogs("karamazov-heuristics.engine", "WARNING"):
            det = engine.build_detectors_from_config(self.cfg)
        self.assertIsNone(det.adaptive)
        self.assertIsInstance(det.process_event(_flow(time.time())), list)


if __name__ == "__main__":
    unittest.main()
