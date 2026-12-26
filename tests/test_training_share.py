"""Shared training data: what is collected, that nothing private can get into a report, sending and deleting."""

from __future__ import annotations

import json
from pathlib import Path
import random
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
for _d in ("daemon/karamazov-ml", "daemon/karamazov-heuristics"):
    if str(REPO_ROOT / _d) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT / _d))

import adaptive_model  # noqa: E402
import engine  # noqa: E402
import training_share as ts  # noqa: E402
from detectors import Finding, HeuristicDetectors  # noqa: E402
from marks import Marks, finding_key  # noqa: E402

DEVICE = "192.0.2.7"
SECRETS = ("192.0.2.7", "203.0.113.9", "secret-name.example", "guest-zone")


class _Clock:
    t = 1_750_000_000.0

    def __call__(self) -> float:
        return self.t


def _finding(ts_: float, behaviour: str = "beacon", dst: str = "203.0.113.9") -> Finding:
    return Finding(detector="c2_beacon", mitre_id="T1071", score=70, src_ip=DEVICE, dst_ip=dst, dst_port=443, proto="TCP", ja4="", sni="secret-name.example",
                   vlan_zone="guest-zone", summary="secret-name.example", evidence={"behaviour": behaviour}, ts=ts_)


class _Case(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.clock = _Clock()
        self.model = adaptive_model.AdaptiveModel(None, is_local=lambda ip: ip.startswith("192.0.2."), clock=self.clock, wall=self.clock)
        self.share = self.collector()

    def collector(self) -> ts.Collector:
        return ts.Collector(self.dir, self.model, random.Random(5))

    def later(self, seconds: float) -> None:
        self.clock.t += seconds
        self.model.t += seconds

    def rows(self, n: int, score: float = 0.0, device: str = DEVICE) -> None:
        for i in range(n):
            start = self.model.t // 600 * 600
            self.share.window(self.model._id(device), start, start + 600, False, [i % 30] * 25, [0.5] * 25, score or i / n)

    def report(self) -> dict:
        return ts.describe(bytes.fromhex(json.loads((self.dir / ts.REPORT_FILE).read_text())["body"]))

    def tick(self, marked=(), attacks=(), back=()) -> None:
        self.share.tick(marked, attacks, back)


class TestCollecting(_Case):
    def test_a_day_keeps_the_most_surprising_and_a_fair_draw(self) -> None:
        self.rows(1000)
        day = self.share.days[0]
        self.assertEqual((len(day["top"]), len(day["rest"]), day["passed"]), (64, 64, 936))
        self.assertGreaterEqual(min(r[0] for r in day["top"]), max(r[0] for r in day["rest"]))
        self.assertAlmostEqual(sum(r[0] for r in day["rest"]) / 64, 0.468, delta=0.12)
        self.later(4 * ts.DAY)
        self.tick()
        report = self.report()
        self.assertEqual(len(report["rows"]), 128)
        self.assertAlmostEqual(sum(r["stands_for"] for r in report["rows"]), 1000, delta=40)

    def test_a_day_waits_three_days_and_later_marks_count(self) -> None:
        f = _finding(self.clock.t)
        self.rows(5)
        self.share.finding(DEVICE, f.detector, "beacon", finding_key(f), True, False)
        self.later(3.9 * ts.DAY)
        self.tick()
        self.assertFalse((self.dir / ts.REPORT_FILE).exists())
        self.later(0.2 * ts.DAY)
        self.tick([finding_key(f)])
        report = self.report()
        self.assertEqual({r["label"] for r in report["rows"]}, {"marked as a false alarm"})
        self.assertEqual(report["rules"], [{"rule": "c2_beacon", "behaviour": "beacon", "fired": 1, "told": 1, "marked_false": 1,
                                            "confirmed": 0, "blocked": 0}])

    def test_a_confirmed_attack_outlives_the_findings_database(self) -> None:
        f = _finding(self.clock.t)
        self.rows(1)
        self.share.finding(DEVICE, f.detector, "beacon", finding_key(f), True, False)
        self.tick(attacks=[finding_key(f)])
        self.tick()  # the database is empty after a restart
        self.assertEqual(self.share.days[0]["found"][0][5], ts.ATTACK)
        self.tick(back=[finding_key(f)])
        self.assertEqual(self.share.days[0]["found"][0][5], ts.NONE)

    def test_only_the_window_of_the_attack_is_an_attack(self) -> None:
        for mark, other in (("attacks", "rule fired"), ("marked", "none")):
            self.rows(1)
            self.rows(1, device="192.0.2.8")
            self.later(7200)
            self.rows(1)
            self.share.finding(DEVICE, "c2_beacon", "beacon", ("k",), True, True)
            self.later(4.1 * ts.DAY)
            self.tick(**{mark: [("k",)]})
            # What else the device did on the day of an attack is unknown, not ordinary.
            self.assertEqual(sorted(r["label"] for r in self.report()["rows"]),
                             sorted(["none", other, "confirmed as an attack" if mark == "attacks" else "marked as a false alarm"]))

    def test_survives_a_restart_but_not_a_device_model_that_starts_over(self) -> None:
        self.rows(200)
        self.share.save()
        self.assertEqual(self.collector().days, self.share.days)
        self.model.t = -1.0
        self.assertEqual(self.collector().days, [])

    def test_a_damaged_file_starts_over(self) -> None:
        good = {"start": 0, "top": [], "rest": [], "passed": 0, "found": [], "counts": {}}
        for text in ("{", '{"version":1}', json.dumps({"version": 1, "days": [{**good, "top": [[1, 1, "a", 0, 1, 0, "00", "00"]]}]})):
            (self.dir / ts.STATE_FILE).write_text(text)
            with self.assertLogs("karamazov-ml", "WARNING"):
                self.assertEqual(self.collector().days, [])

    def test_deleting_the_files_empties_the_memory_of_the_engine(self) -> None:
        self.rows(10)
        self.share.save()
        ts.discard(self.dir)
        self.tick()
        self.assertEqual(self.share.days, [])
        self.assertEqual(json.loads((self.dir / ts.STATE_FILE).read_text())["days"], [])
        self.rows(10)  # a second time, before the hourly save
        ts.discard(self.dir)
        self.tick()
        self.assertEqual(self.share.days, [])

    def test_deleting_before_the_first_save_empties_the_memory_too(self) -> None:
        self.rows(10)
        ts.discard(self.dir)
        self.share.save()
        self.assertEqual(self.share.days, [])

    def test_what_one_day_can_take_is_limited(self) -> None:
        for i in range(3000):
            self.share.finding(DEVICE, "c2_beacon", "beacon", (str(i),), True, False)
        self.assertEqual(len(self.share.days[0]["found"]), ts.MAX_FOUND)
        self.rows(1)
        self.later(4 * ts.DAY)
        self.tick()
        self.assertLess(self.report()["bytes"], 16 * 1024)


class TestNothingPrivate(_Case):
    def test_a_report_holds_only_numbers_from_its_layout(self) -> None:
        """Through the real engine: its files hold no address or name, and the report has a place for numbers only."""
        det = HeuristicDetectors(adaptive=self.model)
        eng = engine.HeuristicEngine(detectors=det, share=self.share, marks_path=self.dir / "marks.json")
        self.rows(300)
        for f in (_finding(self.clock.t), _finding(self.clock.t, "secret-name.example")):
            with mock.patch.object(det, "process_event", return_value=[f]):
                eng.process_event({})
        self.assertEqual(sorted(self.share.days[0]["counts"]), ["1.0", "1.1"])  # an unknown behaviour is only "other"
        self.share.save()
        state = (self.dir / ts.STATE_FILE).read_text()
        self.later(4 * ts.DAY)
        self.tick()
        raw = bytes.fromhex(json.loads((self.dir / ts.REPORT_FILE).read_text())["body"])
        for secret in SECRETS:
            self.assertNotIn(secret, state)
            self.assertNotIn(secret.encode(), raw)
        for device in {r[2] for r in self.share.days[0]["top"]} if self.share.days else {self.model._id(DEVICE)}:
            self.assertNotIn(bytes.fromhex(device), raw)
        head = ts.HEAD.unpack_from(raw)
        self.assertEqual(len(raw), ts.HEAD.size + head[7] * ts.ROW.size + head[8] * ts.COUNT.size)
        self.assertNotIn(struct.pack(">I", int(self.clock.t))[:3], raw)

    def test_the_order_of_the_rows_tells_nothing(self) -> None:
        self.rows(100)
        self.later(4 * ts.DAY)
        self.tick()
        seen = [r["measured"]["flows"] for r in self.report()["rows"]]
        self.assertNotEqual(seen, sorted(seen))

    def test_every_rule_and_behaviour_of_the_code_has_a_number(self) -> None:
        import incidents  # noqa: PLC0415
        self.assertEqual(set(incidents.SOURCES) - set(ts.RULES), set())
        self.assertEqual({k for k, *_ in adaptive_model.FAMILIES} - set(ts.BEHAVIOURS), set())
        found = set()
        for path in (REPO_ROOT / "daemon" / "karamazov-heuristics").glob("*.py"):
            text = path.read_text(encoding="utf-8")
            found |= set(re.findall(r'(?:say|_found)\((?:f, )?"[a-z0-9_]+", "T[\d.]+", [^,]+, "([a-z_]+)"', text))
            found |= set(re.findall(r'behaviour(?:":| ==) "([a-z_]+)"', text))
        self.assertGreater(len(found), 25)
        self.assertEqual(found - set(ts.BEHAVIOURS), set())
        self.assertEqual(len(set(ts.BEHAVIOURS)), len(ts.BEHAVIOURS))

    def test_the_model_hands_over_what_it_measured(self) -> None:
        got = []
        self.model.on_window = lambda *a: got.append(a)
        zone = {"src_ip": DEVICE, "vlan_zone": "", "event_type": "flow", "dst_port": 443, "proto": "TCP", "bytes_out": 1000,
                "bytes_in": 5000, "pkts_in": 9}
        for i in range(4 * 144):
            self.clock.t += 600
            self.model.observe({**zone, "ts": self.clock.t, "dst_ip": "203.0.113.9"})
        self.assertGreater(len(got), 100)
        device, start, end, long, x, z, score = got[-1]
        self.assertEqual((device, len(x), len(z)), (self.model._id(DEVICE), 25, 25))
        self.assertIn(end - start, adaptive_model.WINDOWS)
        self.assertEqual(long, end - start == 7200)
        self.assertLessEqual(end, self.model.t)
        self.assertGreater(start, adaptive_model.WARMUP_SEC - 7200)


class TestSending(_Case):
    URL = "https://collector.example/v1"

    def setUp(self) -> None:
        super().setUp()
        self.sent: list[bytes] = []
        self.answer = 204
        self.now = 1_800_000_000.0
        patch = mock.patch.object(ts.time, "time", lambda: self.now)
        patch.start()
        self.addCleanup(patch.stop)

    def post(self, url: str, data: bytes) -> int:
        self.assertEqual(url, self.URL + "/message")
        self.sent.append(data)
        return self.answer

    def ready(self) -> None:
        self.rows(200)
        self.later(4.01 * ts.DAY)
        self.tick()
        self.assertTrue((self.dir / ts.REPORT_FILE).exists())
        ts._identity(self.dir)

    def send(self) -> str:
        return ts.send(self.dir, self.URL, self.post)["status"]

    def test_without_a_server_nothing_leaves(self) -> None:
        self.ready()
        with mock.patch.object(ts, "post", side_effect=AssertionError):
            self.assertEqual(ts.send(self.dir, "")["status"], "no_server")

    def test_one_report_a_day_at_a_random_time(self) -> None:
        self.ready()
        self.send()
        me = json.loads((self.dir / ts.IDENTITY_FILE).read_text())
        self.assertLessEqual(me["next"], self.now + ts.DAY)
        self.now = me["next"] + 1
        self.assertEqual(self.send(), "sent")
        self.assertEqual(self.send(), "nothing_to_send")
        self.ready()
        self.assertEqual(self.send(), "not_yet")
        self.now += 29 * 3600
        self.assertEqual(self.send(), "sent")
        first, second = (ts.ENVELOPE.unpack_from(m) for m in self.sent)
        self.assertEqual(first[:4], second[:4])
        self.assertGreater(second[4], first[4])  # a copy of the first is worth nothing

    def test_the_preview_is_what_is_sent(self) -> None:
        self.rows(200)
        self.share.save()
        early = ts.preview(self.dir, self.URL)
        self.assertEqual((early["ready"], early["days_left"], len(early["report"]["rows"])), (False, 4.0, 128))
        self.later(4.01 * ts.DAY)
        self.tick()
        shown = ts.preview(self.dir, self.URL)
        self.assertTrue(shown["ready"])
        self.now += 2 * ts.DAY
        self.assertEqual(self.send(), "sent")
        self.assertEqual(ts.describe(self.sent[0][ts.ENVELOPE.size:]), shown["report"])
        self.assertEqual(len(self.sent[0]), shown["report"]["bytes"])
        # The number that goes with it is shown as well.
        self.assertEqual({early["router"], shown["router"]}, {ts.ENVELOPE.unpack_from(self.sent[0])[2].hex()})

    def test_what_is_deleted_while_the_server_is_asked_does_not_come_back(self) -> None:
        self.ready()
        self.now += 2 * ts.DAY

        def no_answer(_url: str, _data: bytes) -> int:
            self.assertTrue(ts.delete(self.dir, self.URL, self.post)["ok"])
            return 0

        self.assertEqual(ts.send(self.dir, self.URL, no_answer)["status"], "not_reached")
        self.assertFalse((self.dir / ts.REPORT_FILE).exists())

    def test_a_failed_report_is_tried_once_more(self) -> None:
        self.ready()
        self.answer = 0
        self.now += 2 * ts.DAY
        self.assertEqual(self.send(), "not_reached")
        self.assertEqual(self.send(), "not_yet")
        self.now += 2 * ts.DAY
        self.answer = 403
        self.assertEqual(self.send(), "refused")
        self.assertFalse((self.dir / ts.REPORT_FILE).exists())

    def test_the_number_is_renewed_and_the_old_data_can_still_be_deleted(self) -> None:
        self.ready()
        self.now += 2 * ts.DAY
        self.send()
        self.now += 200 * ts.DAY
        self.ready()
        self.send()
        ids = [ts.ENVELOPE.unpack_from(m)[2] for m in self.sent]
        self.assertNotEqual(*ids)
        groups = [ts.describe(m[ts.ENVELOPE.size:])["test_group"] for m in self.sent]
        self.assertEqual(*groups)
        self.sent.clear()
        self.assertTrue(ts.delete(self.dir, self.URL, self.post)["ok"])
        self.assertEqual({ts.ENVELOPE.unpack_from(m)[1:3] for m in self.sent}, {(ts.DELETE, i) for i in ids})

    def test_a_deletion_that_the_server_did_not_confirm_can_be_repeated(self) -> None:
        self.ready()
        self.now += 2 * ts.DAY
        self.send()
        me = json.loads((self.dir / ts.IDENTITY_FILE).read_text())
        self.answer = 0
        res = ts.delete(self.dir, self.URL, self.post)
        self.assertEqual((res["ok"], res["status"]), (False, "not_deleted_there"))
        self.answer = 204
        self.assertTrue(ts.delete(self.dir, self.URL, self.post)["ok"])
        self.assertEqual(ts.ENVELOPE.unpack_from(self.sent[-1])[2].hex(), me["id"])
        self.assertNotEqual(json.loads((self.dir / ts.IDENTITY_FILE).read_text())["id"], me["id"])
        self.assertEqual(ts.delete(self.dir, self.URL, self.post)["ok"], True)

    def test_invitation(self) -> None:
        code = "AEAQ-CAIB-AEAQ-CAIB-AEAQ-CAIB-AE"
        self.assertTrue(ts.join(self.dir, code, self.URL, self.post)["ok"])
        self.assertEqual(self.sent[0][ts.ENVELOPE.size:], bytes([1]) * 16)
        self.assertTrue(json.loads((self.dir / ts.IDENTITY_FILE).read_text())["invited"])
        for bad in ("", "AEAQ", "1" * 26, "x" * 500):
            self.assertFalse(ts.join(self.dir, bad, self.URL, self.post)["ok"])
        self.assertEqual(len(self.sent), 1)

    def test_https_only_and_no_redirect(self) -> None:
        with self.assertRaises(ValueError):
            ts.post("http://collector.example/v1/message", b"")
        self.assertIsNone(ts._NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.example"))

    def test_a_router_without_the_idna_codec_gets_an_answer(self) -> None:
        code = """
import json, sys, types
sys.modules["encodings.idna"] = None
sys.path[:0] = [sys.argv[1], sys.argv[2], sys.argv[3]]
import karamazov_openwrt as kow
import training_share
from pathlib import Path
training_share.SERVER, kow.MODEL_DIR, find = "https://localhost:1/v1", Path(sys.argv[4]), kow._import
kow._import = lambda name: types.SimpleNamespace(drop_root=lambda user: None) if name == "drop_root" else find(name)
print(json.dumps(kow.cmd_training("join", "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AA")))
"""
        root = Path(__file__).resolve().parent.parent
        paths = [root / "openwrt/karamazov/files/lib", root / "daemon/karamazov-ml", root / "opnsense-plugin/src/opnsense/scripts/OPNsense/Karamazov"]
        res = subprocess.run([sys.executable, "-B", "-c", code, *map(str, paths), str(self.dir)], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout)["status"], "not_reached")

    def test_files_are_for_the_service_only(self) -> None:
        ts._identity(self.dir)
        self.assertEqual((self.dir / ts.IDENTITY_FILE).stat().st_mode & 0o007, 0)


class TestSwitch(_Case):
    def test_off_means_nothing_is_kept(self) -> None:
        self.rows(10)
        self.share.save()
        cfg = {"ml": {"model_path": str(self.dir / "active.karamazovml"), "adaptive": True}}
        self.model.on_window = None
        self.assertIsNone(engine.build_share(cfg, self.model))
        self.assertIsNone(self.model.on_window)
        self.assertFalse((self.dir / ts.STATE_FILE).exists())
        cfg["ml"]["share_training"] = True
        self.assertIsNotNone(engine.build_share(cfg, self.model))
        self.assertIsNone(engine.build_share(cfg, None))

    def test_marks_reach_the_collector_through_the_engine(self) -> None:
        det = HeuristicDetectors(adaptive=self.model)
        eng = engine.HeuristicEngine(detectors=det, share=self.share, marks_path=self.dir / "marks.json")
        f = _finding(self.clock.t)
        with mock.patch.object(det, "process_event", return_value=[f]):
            eng.process_event({})
        marks = Marks()
        marks.add(f, f.ts)
        marks.save(self.dir / "marks.json")
        eng._next_marks_read = 0.0
        with mock.patch.object(det, "process_event", return_value=[]):
            eng.process_event({})
        self.assertEqual(self.share.days[0]["found"][0][5], ts.FALSE_ALARM)

    def test_version_is_the_version_of_the_packages(self) -> None:
        text = (REPO_ROOT / "openwrt" / "karamazov" / "Makefile").read_text(encoding="utf-8")
        self.assertIn(f"PKG_VERSION:={ts.VERSION}\n", text)

    def test_the_server_is_reached_over_https_only(self) -> None:
        self.assertRegex(ts.SERVER, r"^https://[a-z0-9.-]+(:[0-9]+)?/v1$")


if __name__ == "__main__":
    unittest.main()
