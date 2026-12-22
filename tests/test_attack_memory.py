"""Confirmed attacks are remembered: similar behaviour is told earlier, and nothing is blocked or hidden by it."""

import json
import math
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import test_rules_and_incidents as base  # noqa: E402
from test_rules_and_incidents import BAD, NAS, PC, WEB, finding, flow, learned, rules  # noqa: E402

from attack_memory import EARLY_MAX, EARLY_WINDOW, MAX_RECORDS, RECORD_MEMORY, TOLERANCE, AttackMemory, shape  # noqa: E402
from engine import _atomic_write_text  # noqa: E402
import false_alarms  # noqa: E402
from flow_rules import DAY  # noqa: E402

NEXT, THIRD = "203.0.113.201", "203.0.113.202"


class TestAttackMemory(unittest.TestCase):
    def setUp(self) -> None:
        self.m = AttackMemory()
        self.form = shape(300, 900, 700)

    def test_only_similar_behaviour_matches(self) -> None:
        self.assertTrue(self.m.learn("beacon", 443, self.form, 1.0, 0.0))
        self.assertTrue(self.m.recall("beacon", 8443, shape(360, 800, 800), "a", 1.0))
        for form in (shape(1000, 900, 700), shape(300, 4000, 700), shape(300, 900, 3000)):
            self.assertIsNone(self.m.recall("beacon", 443, form, "b", 1.0))
        self.assertIsNone(self.m.recall("upload", 443, shape(300), "a", 1.0))

    def test_the_port_counts_where_it_matters(self) -> None:
        self.m.learn("host_sweep", 445, [], 1.0, 0.0)
        self.assertIsNone(self.m.recall("host_sweep", 80, [], "a", 1.0))
        self.assertTrue(self.m.recall("host_sweep", 445, [], "a", 1.0))

    def test_early_alerts_are_limited_and_repeats_are_free(self) -> None:
        self.m.learn("port_scan", 0, [], 1.0, 0.0)
        told = [bool(self.m.recall("port_scan", 0, [], f"d{i}", 10.0)) for i in range(EARLY_MAX + 2)]
        self.assertEqual(told, [True] * EARLY_MAX + [False] * 2)
        self.assertTrue(self.m.recall("port_scan", 0, [], "d0", 11.0))
        self.assertTrue(self.m.recall("port_scan", 0, [], "d9", 12.0 + EARLY_WINDOW))

    def test_records_end_and_are_limited(self) -> None:
        self.m.learn("port_scan", 0, [], 1.0, 0.0)
        self.assertIsNone(self.m.recall("port_scan", 0, [], "a", RECORD_MEMORY))
        self.assertEqual(self.m.records, {})
        for i in range(MAX_RECORDS + 5):
            self.m.learn("host_sweep", i + 1, [], 1.0, float(i))
        self.assertEqual(len(self.m.records), MAX_RECORDS)
        self.assertIsNone(self.m.recall("host_sweep", 1, [], "a", 300.0))

    def test_bad_input_is_no_record(self) -> None:
        for kind, form in (("lateral_movement", []), ("beacon", [1.0]), ("beacon", None), ("beacon", "abc"), ("None", []),
                           ("upload", [math.nan]), ("upload", [True]), ("upload", [-1.0]), ("upload", ["9"]), ("upload", [1e9])):
            self.assertFalse(self.m.learn(kind, 1, form, 1.0, 0.0), (kind, form))

    def test_a_record_that_caused_a_false_alarm_does_not_come_back(self) -> None:
        self.m.learn("upload", 0, shape(1e6), 1.0, 0.0)
        self.m.forget(list(self.m.records))
        self.assertFalse(self.m.learn("upload", 0, shape(1e6), 1.0, 0.0))
        self.assertEqual(self.m.records, {})


class TestEarlierAlerts(unittest.TestCase):
    def setUp(self) -> None:
        self.r = rules()
        self.t = learned(self.r)

    def beacon(self, start: float, n: int, dst: str, src: str = PC, every: float = 300) -> list[dict]:
        return [x for i in range(n) for x in self.r.observe(flow(start + i * every, src=src, dst=dst))]

    def attack(self) -> None:
        first = self.beacon(self.t, 12, BAD)[0]
        self.r.memory.learn("beacon", 443, first["evidence"]["shape"], self.t, self.r.t)

    def test_the_same_tool_elsewhere_is_told_earlier(self) -> None:
        self.assertEqual(self.beacon(self.t + 7200, 5, THIRD, NAS), [])
        self.attack()
        out = self.beacon(self.t + 14400, 5, NEXT, NAS)
        self.assertEqual({x["evidence"]["behaviour"] for x in out}, {"beacon"})
        self.assertIn("resembles", out[0]["evidence"])
        self.assertIn("behaves like the attack confirmed from", out[0]["summary"])

    def test_different_behaviour_needs_the_usual_evidence(self) -> None:
        self.attack()
        self.assertEqual(self.beacon(self.t + 14400, 5, NEXT, NAS, every=100), [])
        self.assertNotIn("resembles", self.beacon(self.t + 30000, 30, NEXT, NAS, every=100)[-1]["evidence"])

    def test_it_does_nothing_while_learning(self) -> None:
        self.attack()
        self.r.t = 100.0
        self.assertIsNone(self.r._recall("beacon", flow(self.t), shape(300, 500, 5000), "x"))

    def test_every_behaviour_gives_a_shape_of_the_right_length(self) -> None:
        self.r.memory.records.clear()
        t, seen = self.t + 100, {}
        def see(*fs: dict) -> None:
            for f in fs:
                for x in self.r.observe(f):
                    seen.setdefault(x["evidence"]["behaviour"], x["evidence"].get("shape"))
        see(*(flow(t + i * 300, dst=BAD) for i in range(12)))
        see(*(flow(t + 4000 + i, dst=NEXT, up=30_000_000, down=1000) for i in range(3)))
        see(*(flow(t + 5000 + i, dst=NAS, port=1000 + i, up=60, down=0, pkts_in=0) for i in range(20)))
        see(*(flow(t + 6000 + i, dst=f"10.9.0.{100 + i}", port=8080, up=60, down=0, pkts_in=0) for i in range(20)))
        see(*(flow(t + 7000 + i, dst=NAS, port=22) for i in range(12)))
        see(*(flow(t + 8000 + i * 61, dst=THIRD, up=60, down=0, pkts_in=0) for i in range(70)))
        for kind, form in seen.items():
            if kind in TOLERANCE:
                self.assertEqual(len(form), len(TOLERANCE[kind]), kind)
        self.assertLessEqual({"beacon", "upload", "port_scan", "host_sweep", "repeated_login", "calls_dead_address"}, set(seen))

    def test_memory_survives_a_restart_and_damage_means_relearning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            self.r = rules(state_path=path)
            self.t = learned(self.r)
            self.attack()
            self.r.memory.recall("beacon", 443, next(iter(self.r.memory.records.values()))["shape"], "x", self.r.t)
            self.r.memory.forget(["none"])
            self.r.save(_atomic_write_text)
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(BAD, text)
            self.assertEqual(rules(state_path=path).memory.state(), self.r.memory.state())
            good = json.loads(text)
            old = {k: v for k, v in good.items() if k != "attacks"}  # the state of 1.5
            path.write_text(json.dumps(old), encoding="utf-8")
            self.assertTrue(rules(state_path=path).known_destination(WEB))
            rec = good["attacks"]["records"][0]
            for bad in (7, {"records": []}, {"records": [["x"]], "forgotten": []},
                        {"records": [[*rec[:1], "no such", *rec[2:]]], "forgotten": []},
                        {"records": [[*rec[:3], [1.0], *rec[4:]]], "forgotten": []},
                        {"records": [[*rec[:5], -1, []]], "forgotten": []}):
                path.write_text(json.dumps({**good, "attacks": bad}), encoding="utf-8")
                with self.subTest(bad=bad), self.assertLogs("karamazov-heuristics.flow_rules", "WARNING"):
                    self.assertEqual((len(rules(state_path=path).devices), rules(state_path=path).memory.records), (0, {}))


class TestConfirming(unittest.TestCase):
    setUp, learn, build, event = (getattr(base.TestEngine, n) for n in ("setUp", "learn", "build", "event"))
    event = staticmethod(base.TestEngine.event)
    clock, bans, items = base.TestEngine.clock, base.TestEngine.bans, base.TestEngine.items

    def beacon(self, start: float, n: int, dst: str, src: str = PC) -> None:
        for i in range(n):
            self.engine.process_event({**self.event(start + i * 300, dst=dst), "src_ip": src})

    def row(self, dst: str) -> dict:
        return next(r for r in self.items() if r["dst_ip"] == dst)

    def read(self) -> None:
        self.engine.read_marks()
        self.engine.read_attacks()

    def confirm(self, row: int, value: bool = True) -> dict:
        return false_alarms.confirm(self.engine.db.db_path, row, value, model_dir=self.engine.marks_path.parent)

    def mark(self, row: int) -> dict:
        return false_alarms.mark(self.engine.db.db_path, row, model_dir=self.engine.marks_path.parent)

    @property
    def memory(self) -> AttackMemory:
        return self.engine.detectors.flow_rules.memory

    def test_an_unconfirmed_finding_teaches_nothing(self) -> None:
        self.beacon(self.learn(), 30, BAD)
        self.read()
        self.assertEqual(self.memory.records, {})

    def test_the_button_teaches_and_can_be_taken_back(self) -> None:
        t = self.learn()
        self.beacon(t, 30, BAD)
        row = self.row(BAD)["id"]
        self.assertTrue(self.confirm(row)["ok"])
        self.assertTrue(self.row(BAD)["confirmed"])
        for _ in range(3):
            self.read()
        self.assertEqual(len(self.memory.records), 1)
        self.beacon(t + 40000, 5, NEXT, NAS)
        self.assertIn("behaves like", self.row(NEXT)["summary"])
        self.assertEqual(self.bans(), [])
        self.assertFalse(self.engine.detectors.flow_rules.known_destination(BAD))
        self.confirm(row, False)
        self.read()
        self.assertEqual(self.memory.records, {})
        self.confirm(row)
        self.read()
        self.assertEqual(len(self.memory.records), 1)

    def test_one_finding_is_not_both_an_attack_and_a_false_alarm(self) -> None:
        self.beacon(self.learn(), 30, BAD)
        row = self.row(BAD)["id"]
        both = lambda: (self.row(BAD)["confirmed"], self.row(BAD)["false_alarm"])  # noqa: E731
        self.mark(row)
        self.assertEqual(both(), (False, True))
        self.confirm(row)
        self.assertEqual(both(), (True, False))
        self.read()
        self.assertEqual((self.engine.incidents.marks.marks, len(self.memory.records)), ({}, 1))
        self.mark(row)
        self.assertEqual(both(), (False, True))
        self.read()
        self.assertEqual(self.memory.records, {})

    def test_a_false_alarm_on_an_early_alert_removes_the_record(self) -> None:
        t = self.learn()
        self.beacon(t, 30, BAD)
        self.confirm(self.row(BAD)["id"])
        self.read()
        self.beacon(t + 40000, 5, NEXT, NAS)
        self.mark(self.row(NEXT)["id"])
        for _ in range(3):
            self.read()
        self.assertEqual(self.memory.records, {})

    def test_a_confirmed_attack_beats_what_marks_taught_about_its_server(self) -> None:
        t = self.learn()
        self.beacon(t, 30, BAD)
        seen = finding(ts=self.engine.db.recent_findings(0.0)[-1][0].ts, dst=BAD, about=f"{BAD}|443")
        with mock.patch.object(self.engine.incidents.marks, "covering", return_value=SimpleNamespace(kind="destination", id="x", since=0.0)):
            self.assertEqual(self.engine.incidents.judge(seen).silence, "x")
            self.confirm(self.row(BAD)["id"])
            self.engine.read_attacks()
            self.assertEqual(self.engine.incidents.judge(seen).silence, "")
            seen.src_ip = NAS
            self.assertEqual(self.engine.incidents.judge(seen).silence, "")

    def test_a_virus_match_on_the_same_server_confirms_without_a_person(self) -> None:
        t = self.learn()
        self.beacon(t, 30, BAD)
        self.engine.process_event({"event_type": "av", "timestamp": t + 9000, "src_ip": BAD, "dest_ip": PC,
                                   "av": {"stage": "sha256", "signature": "SHA256.test", "score": 100, "sha256": "ab" * 32}})
        self.assertEqual(self.memory.records, {})
        self.beacon(t + 9060, 3, BAD)
        self.assertEqual([r["kind"] for r in self.memory.records.values()], ["beacon"])

    def test_a_full_memory_shaped_like_ordinary_traffic_blocks_nothing(self) -> None:
        t = self.learn()
        for i in range(MAX_RECORDS):
            self.memory.learn("beacon", 443, shape(20 + 4 * i, 500, 5000), float(i), 0.0)
        for i in range(12):
            self.beacon(t + i * 4000, 5, f"203.0.113.{210 + i}")
        self.assertEqual(self.bans(), [])


if __name__ == "__main__":
    unittest.main()
