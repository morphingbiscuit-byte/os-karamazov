"""False alarm marks: how far one reaches, when it ends, what several teach, and what survives.

Offline. Public addresses are documentation ranges.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import test_rules_and_incidents as base  # sets the import path
from test_rules_and_incidents import BAD, DAY, NAS, PC, WEB, finding

sys.path.insert(0, str(base.REPO_ROOT / "openwrt" / "karamazov" / "files" / "lib"))
import false_alarms
import karamazovctl
import marks as marks_module
import query_db
from incidents import Incidents
from marks import MARKS_FILE, MAX_MARKS, Marks, finding_key, size_of

T = 1_750_000_000.0
MODEL = "ml_adaptive_device"


def f(behaviour="beacon", ts=T, src=PC, dst=BAD, detector="c2_beacon", **ev):
    return finding(detector, behaviour, dst=dst, ts=ts, src=src, **ev)


def spread(n, ts=T, port=22, **ev):
    out = f("lateral_movement", ts, detector="lateral_recon", dst=NAS, new_targets=n, about=str(port), **ev)
    out.dst_port = port
    return out


def model(ts=T, src=PC, level=8.0, behaviour="spread", zone="LAN", dst="", port=0):
    out = f(behaviour, ts, src, dst, MODEL, level=level)
    out.vlan_zone, out.dst_port = zone, port
    return out


class TestReach(unittest.TestCase):
    """What one mark covers."""

    def quiet(self, marked, *others) -> list[bool]:
        m = Marks()
        m.add(marked, T)
        return [m.covering(o) is not None for o in others]

    def test_a_mark_covers_its_own_case_up_to_twice_the_size(self) -> None:
        self.assertEqual(self.quiet(spread(4), spread(4), spread(8), spread(9), spread(60)), [True, True, False, False])
        self.assertEqual(self.quiet(model(), model(level=16), model(level=16.1)), [True, False])
        up = lambda n: f("upload", detector="exfil_asymmetry", bytes_out=n)
        self.assertEqual(self.quiet(up(10e6), up(20e6), up(21e6)), [True, False])

    def test_a_mark_on_one_administration_port_says_nothing_about_another(self) -> None:
        self.assertEqual(self.quiet(spread(4), spread(4, port=445)), [False])

    def test_other_devices_destinations_and_behaviour_stay_visible(self) -> None:
        self.assertEqual(self.quiet(f(), f(src=NAS), f(dst=WEB), f("upload")), [False] * 3)
        self.assertEqual(self.quiet(model(), model(behaviour="transfer"), model(src=NAS)), [False] * 2)

    def test_time_is_not_a_size(self) -> None:
        self.assertEqual(self.quiet(f(callbacks=10), f(callbacks=64)), [True])
        self.assertEqual(self.quiet(f("calls_dead_address", tries=60), f("calls_dead_address", tries=5000)), [True])

    def test_a_size_that_is_no_number_limits_nothing_and_breaks_nothing(self) -> None:
        for bad in ("9", None, True, float("nan"), float("inf"), -4, [1]):
            self.assertEqual(size_of(spread(bad)), 0.0)

    def test_every_rule_that_has_a_size_names_an_existing_number(self) -> None:
        source = "".join((Path(marks_module.__file__).parent / name).read_text(encoding="utf-8")
                         for name in ("flow_rules.py", "stealth_rules.py"))
        for behaviour, field in marks_module.SIZES.items():
            self.assertIn('f"new_{kind}"' if behaviour.startswith("new_") else f'"{behaviour}"', source)
            self.assertIn(f'"{field}"', source)


class TestEnd(unittest.TestCase):
    def test_a_week_then_a_month_then_three(self) -> None:
        m, now = Marks(), T
        for days in (7, 30, 90, 90):
            m.add(f(), now)
            self.assertIsNotNone(m.covering(f(ts=now + days * DAY - 1)))
            now += days * DAY
            self.assertIsNone(m.covering(f(ts=now)))

    def test_clicking_twice_does_not_make_it_longer(self) -> None:
        m = Marks()
        m.add(f(), T)
        self.assertEqual(m.add(f(), T + DAY).ends, T + 8 * DAY)

    def test_only_a_second_mark_lets_a_destination_become_ordinary(self) -> None:
        m = Marks()
        m.add(f(), T)
        self.assertEqual(m.released(T), [])
        m.add(f(), T + 8 * DAY)
        self.assertEqual(m.released(T + 8 * DAY), [BAD])
        self.assertEqual(m.released(T + 39 * DAY), [])

    def story(self) -> tuple[Incidents, list]:
        i, m = Incidents(), Marks()
        i.judge(f())
        i.stored(f(), 7)
        m.add(f(), T + 60)
        i.use_marks(m, {finding_key(f()): 7})
        return i, [i.judge(f(ts=T + d * DAY + 120)) for d in range(7)]

    def test_what_still_goes_on_when_the_mark_ends_is_told_once_more(self) -> None:
        i, week = self.story()
        self.assertEqual({(v.news, v.row, v.hold) for v in week}, {("repeat", 7, "marked as a false alarm")})
        back = f(ts=T + 7 * DAY + 120)
        self.assertEqual(i.judge(back).news, "incident")
        self.assertEqual(back.evidence["shown_again"], "ended")
        self.assertEqual(i.judge(f(ts=T + 7 * DAY + 500)).news, "repeat")

    def test_a_mark_on_the_start_up_summary_also_covers_what_goes_on_afterwards(self) -> None:
        for marked in (False, True):
            i, m = Incidents(), Marks()
            i.judge(f(learning=True))
            if marked:
                m.add(f(learning=True), T + 60)
                i.use_marks(m, {})
            self.assertEqual(i.judge(f(ts=T + DAY, since_start=True)).news, "repeat" if marked else "incident")

    def test_a_restart_does_not_tell_it_again(self) -> None:
        i, _ = self.story()
        again = Incidents()
        again.use_marks(i.marks, {})
        told = T + 7 * DAY + 120
        again.restore([(f(ts=told), 7, 9, "x", False, False, BAD, T), (f(ts=told + 60), 8, 2, "y", False, False, BAD, told)])
        self.assertEqual((again.judge(f(ts=told + 120)).news, again.judge(f(ts=told + 121)).row), ("repeat", 8))
        # And one where the mark ended while it was off: only the marked finding is stored.
        again = Incidents()
        again.use_marks(i.marks, {})
        again.restore([(f(ts=told - 600), 7, 9, "x", False, False, BAD, T)])
        self.assertEqual(again.judge(f(ts=told)).news, "escalation")

    def test_a_mark_counts_on_the_finding_before_the_database_labels_it(self) -> None:
        i, m = Incidents(), Marks()
        i.judge(f())
        i.stored(f(), 7)
        m.add(f(), T + 60)
        i.use_marks(m, {})
        self.assertEqual(i.judge(f(ts=T + 90)).row, 7)

    def test_a_late_event_is_told_once_not_each_time(self) -> None:
        i, m = Incidents(), Marks()
        m.add(spread(4), T)
        i.use_marks(m, {})
        self.assertEqual([i.judge(spread(20, T - 5 + n)).news for n in range(4)], ["incident", "repeat", "repeat", "repeat"])


class TestEvidence(unittest.TestCase):
    def test_a_silenced_contact_still_confirms_a_threat_list(self) -> None:
        i, m = Incidents(), Marks()
        m.add(f(), T)
        i.use_marks(m, {})
        self.assertTrue(i.judge(f(ts=T + 1)).hold)  # never blocks by itself
        self.assertEqual(i.judge(f("", T + 2, detector="threat_intel_domain")).hold, "")

    def test_a_marked_threat_list_hit_confirms_nothing_until_the_mark_ends(self) -> None:
        listed = lambda ts: f("", ts, detector="threat_intel_domain")
        i, m = Incidents(), Marks()
        m.add(listed(T), T)
        i.use_marks(m, {})
        i.judge(listed(T + 1))
        self.assertTrue(i.judge(f(ts=T + 2)).hold)
        i.judge(listed(T + 8 * DAY))
        self.assertEqual(i.judge(f(ts=T + 8 * DAY + 1)).hold, "")


class TestLearned(unittest.TestCase):
    def test_three_devices_teach_a_destination(self) -> None:
        m = Marks()
        other = f(ts=T + DAY, src="10.9.0.99", dst="203.0.113.9")  # the same network
        for n in range(3):
            self.assertIsNone(m.covering(other))
            m.add(f(src=f"10.9.0.{n + 1}"), T)
        self.assertEqual(m.covering(other).kind, "destination")
        for loud in (f("upload", T + DAY, "10.9.0.99"), f(ts=T + DAY, src="10.9.0.99", dst=WEB), f(ts=T + 31 * DAY, src="10.9.0.99"),
                     f(ts=T + DAY, src="10.9.0.99", learning=True)):
            self.assertIsNone(m.covering(loud))
        far = f(ts=T + DAY, src="10.9.0.99")
        far.dst_port = 8443
        self.assertIsNone(m.covering(far))

    def test_one_device_cannot_teach_however_often(self) -> None:
        m = Marks()
        for n in range(20):
            m.add(f(dst=f"203.0.113.{n + 1}"), T + n * DAY / 4)
        self.assertEqual(m.learned, {})

    def test_five_devices_on_three_days_teach_a_zone_and_only_the_model(self) -> None:
        def taught(devices: int, days: int) -> Marks:
            m = Marks()
            for n in range(devices):
                m.add(model(src=f"10.9.0.{n + 1}"), T + (n % days) * DAY)
            return m

        new = model(T + 4 * DAY, "10.9.0.99")
        self.assertIsNone(taught(4, 3).covering(new))
        self.assertIsNone(taught(5, 1).covering(new))
        m = taught(5, 3)
        self.assertEqual(m.covering(new).kind, "zone")
        for loud in (model(T + 4 * DAY, "10.9.0.99", level=16.5), model(T + 4 * DAY, "10.9.0.99", zone="GUEST"),
                     model(T + 4 * DAY, "10.9.0.99", behaviour="transfer"),
                     f("spread", T + 4 * DAY, "10.9.0.99", "", "lateral_recon")):
            self.assertIsNone(m.covering(loud))

    def test_scans_threat_lists_and_first_day_findings_teach_nothing(self) -> None:
        m = Marks()
        for n in range(8):
            for x in (spread(4), f("host_sweep", detector="lateral_recon", unique_hosts=9, about="445"),
                      f("", detector="threat_intel_domain"), f("", detector="ids_alert", about="9"),
                      f("probe", detector="deception_canary"), f(learning=True), f("upload", widespread=True)):
                x.src_ip = f"10.9.0.{n + 1}"
                m.add(x, T + n * DAY)
        self.assertEqual(m.learned, {})

    def test_undo_of_a_mark_takes_back_what_it_taught(self) -> None:
        m = Marks()
        ids = [m.add(f(src=f"10.9.0.{n + 1}"), T).id for n in range(3)]
        self.assertEqual(len(m.learned), 1)
        self.assertEqual(m.remove(ids[0], T).kind, "mark")
        self.assertEqual(m.learned, {})

    def test_undo_of_a_lesson_needs_new_marks_to_come_back(self) -> None:
        m = Marks()
        for n in range(3):
            m.add(f(src=f"10.9.0.{n + 1}"), T)
        lesson = next(iter(m.learned.values())).id
        self.assertEqual(m.remove(lesson, T + 60).kind, "destination")
        self.assertIsNotNone(m.covering(f(ts=T + 90)) or m.covering(f(ts=T + 90, src="10.9.0.1")))  # the marks stay
        for n in range(3):
            self.assertEqual(m.learned, {})
            m.add(f(src=f"10.9.0.{n + 11}"), T + 120)
        self.assertEqual(len(m.learned), 1)

    def test_a_device_whose_own_mark_was_outgrown_is_not_hidden_by_the_others(self) -> None:
        m = Marks()
        up = lambda src, n: f("upload", src=src, detector="exfil_asymmetry", bytes_out=n, about=BAD)
        m.add(up("10.9.0.1", 1e6), T)
        for n in (2, 3, 4):
            m.add(up(f"10.9.0.{n}", 50e6), T)
        self.assertIsNone(m.covering(up("10.9.0.1", 40e6)))
        self.assertIsNotNone(m.covering(up("10.9.0.9", 40e6)))


class TestFile(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / MARKS_FILE

    def test_round_trip(self) -> None:
        def fill(m: Marks) -> None:
            for n in range(3):
                m.add(f(src=f"10.9.0.{n + 1}"), T)
            m.add(spread(5), T)
            m.remove(next(iter(m.learned.values())).id, T + 1)

        marks_module.change(self.path, fill)
        a = Marks.load(self.path)
        self.assertEqual((len(a.marks), a.learned, len(a.refused)), (4, {}, 1))
        self.assertEqual(a.marks[finding_key(spread(5))].size, 5)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o640)
        self.assertEqual([p.name for p in self.path.parent.iterdir()], [MARKS_FILE])

    def test_a_damaged_file_is_set_aside_and_hides_nothing(self) -> None:
        good = json.dumps({"version": 1, "refused": {}, "marks": [["r", "d", "b", "a", "x", 1, "z", 1.0, T, T + 1, 1, True, "s"]]})
        Marks.load(self.path)  # no file
        self.path.write_text(good)
        self.assertEqual(len(Marks.load(self.path).marks), 1)
        for bad in ("", "[]", "{", good.replace('"version": 1', '"version": 9'), good.replace("true", "1"), good.replace('"d"', "5"),
                    good.replace(f"{T}", "NaN"), good.replace('"refused": {}', '"refused": 1'), good.replace(', "s"', ""), "[" * 100000):
            self.path.write_text(bad)
            with self.assertRaises(ValueError, msg=bad[:60]):
                Marks.load(self.path)
        marks_module.change(self.path, lambda m: m.add(f(), T))
        self.assertEqual(len(Marks.load(self.path).marks), 1)
        self.assertTrue(self.path.with_name(MARKS_FILE + ".damaged").exists())

    def test_a_forged_end_date_is_cut_to_the_longest_length(self) -> None:
        self.path.write_text(json.dumps({"version": 1, "refused": {}, "marks": [
            ["r", "d", "b", "a", "x", 1, "z", 1.0, T, T * 9, 1, True, "s"]]}))
        self.assertEqual(next(iter(Marks.load(self.path).marks.values())).ends, T + 90 * DAY)

    def test_a_planted_link_or_pipe_is_not_followed(self) -> None:
        secret = self.path.with_name("secret")
        secret.write_text("private")
        self.path.symlink_to(secret)
        with self.assertRaises(ValueError):
            Marks.load(self.path)
        marks_module.change(self.path, lambda m: m.add(f(), T))
        self.assertFalse(self.path.is_symlink())
        self.assertEqual(secret.read_text(), "private")
        self.path.unlink()
        os.mkfifo(self.path)
        with self.assertRaises(ValueError):
            Marks.load(self.path)

    def test_two_clicks_at_once_lose_nothing(self) -> None:
        jobs = [threading.Thread(target=marks_module.change, args=(self.path, lambda m, n=n: m.add(f(src=f"10.9.0.{n}"), T)))
                for n in range(12)]
        for j in jobs:
            j.start()
        for j in jobs:
            j.join()
        self.assertEqual(len(Marks.load(self.path).marks), 12)

    def test_the_number_of_marks_is_bounded_and_the_new_one_stays(self) -> None:
        m = Marks()
        for n in range(MAX_MARKS):
            m.marks[("r", str(n), "", "")] = marks_module.Mark("r", str(n), "", "", "", 0, "", 0.0, T, T + 1e9 + n, 1, True, "")
        m.add(f(), T)
        self.assertEqual(len(m.marks), MAX_MARKS)
        self.assertIn(finding_key(f()), m.marks)
        self.assertNotIn(("r", "0", "", ""), m.marks)


class TestInTheEngine(unittest.TestCase):
    """Marks set through the commands, read by a running engine."""

    clock = 1000.0
    build, items = base.TestEngine.build, base.TestEngine.items

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.calls: list[dict] = []
        self.engine = self.build()
        self.path = self.engine.db.db_path
        self.marks_file = self.path.with_name(MARKS_FILE)

    def feed(self, *findings) -> None:
        self.engine.detectors.process_event = lambda batch: batch
        self.engine._next_marks_read = 0.0
        self.engine.process_event(list(findings))

    def listed(self, **kw) -> list[dict]:
        return false_alarms.silenced(self.path, **kw)["items"]

    def teach_destination(self) -> None:
        now = time.time()
        self.feed(*(finding(ts=now, src=f"10.9.0.{n + 1}") for n in range(3)))
        for item in self.items():
            res = false_alarms.mark(self.path, item["id"])
        self.assertEqual([s["kind"] for s in res["learned"]], ["destination"])

    def test_the_answer_says_what_is_quiet_and_until_when(self) -> None:
        self.feed(spread(5, time.time()))
        res = false_alarms.mark(self.path, self.items()[0]["id"])
        s = res["silence"]
        self.assertEqual((s["destination"], s["port"]), ("", 22))  # not the last address it reached
        self.assertEqual((s["device"], s["size"], s["largest"], s["size_of"], s["times"]), (PC, 5, 10, "new_targets", 1))
        self.assertAlmostEqual(s["until"], time.time() + 7 * DAY, delta=60)
        self.assertEqual([x["id"] for x in self.listed()], [s["id"]])
        self.assertEqual(self.listed(now=time.time() + 8 * DAY), [])

    def test_the_stored_finding_grows_so_nobody_marks_more_than_they_see(self) -> None:
        now = time.time()
        for n, after in ((4, 0), (5, 1), (30, 2), (31, 3)):
            self.feed(spread(n, now + after))
        row, = self.items()
        self.assertEqual(json.loads(row["evidence_json"])["new_targets"], 30)
        self.assertEqual(false_alarms.mark(self.path, row["id"])["silence"]["largest"], 60)

    def test_learned_silence_is_counted_but_not_listed_and_undo_shows_it(self) -> None:
        self.teach_destination()
        total = query_db.query_summary(self.path, self.path.parent)["total_findings"]
        now = time.time()
        for after in (1, 400, 800):
            self.feed(finding(ts=now + after, src="10.9.0.77"))
        self.assertEqual(len(self.items()), 3)
        self.assertEqual(query_db.query_stream_once(self.path)["items"][-1]["id"], 3)
        self.assertEqual(query_db.query_summary(self.path, self.path.parent)["total_findings"], total)
        lesson = next(s for s in self.listed() if s["kind"] == "destination")
        self.assertEqual((lesson["hidden"], lesson["destination"], lesson["devices"]), (3, "203.0.113.0/24", 3))
        self.assertTrue(false_alarms.unsilence(self.path, lesson["id"])["ok"])
        self.feed(finding(ts=now + 900, src="10.9.0.77"))
        self.assertEqual(self.items()[0]["src_ip"], "10.9.0.77")
        self.assertEqual(len(self.listed()), 3)

    def test_taking_a_mark_back_continues_the_same_finding(self) -> None:
        self.feed(finding(ts=time.time()))
        row = self.items()[0]["id"]
        s = false_alarms.mark(self.path, row)["silence"]
        self.feed(finding(ts=time.time() + 400))
        self.assertTrue(self.items()[0]["false_alarm"])
        self.assertTrue(false_alarms.unsilence(self.path, s["id"])["ok"])
        self.assertFalse(false_alarms.unsilence(self.path, s["id"])["ok"])
        self.feed(finding(ts=time.time() + 800))
        item, = self.items()
        self.assertEqual((item["id"], item["false_alarm"]), (row, False))

    def test_marks_outlive_a_full_database_and_a_reboot_that_empties_it(self) -> None:
        self.feed(finding(ts=time.time()))
        false_alarms.mark(self.path, 1)
        self.engine.db.enforce_size_cap(max_rows=0)
        self.assertEqual(self.items(), [])
        self.assertEqual(len(self.listed()), 1)
        self.engine.db.close()
        for suffix in ("", "-wal", "-shm"):
            Path(f"{self.path}{suffix}").unlink(missing_ok=True)
        self.engine = self.build()
        self.feed(finding(src=NAS, ts=time.time()), finding(ts=time.time()))
        self.assertEqual([(i["src_ip"], i["repeats"]) for i in self.items()], [(NAS, 1)])  # row 1 is another finding now
        self.assertTrue(false_alarms.unsilence(self.path, self.listed()[0]["id"])["ok"])

    def test_marks_of_1_5_are_taken_over_for_a_week(self) -> None:
        self.feed(finding(ts=time.time() - 60 * DAY))
        conn = sqlite3.connect(self.path)
        conn.execute("UPDATE findings SET false_alarm = 1;")
        conn.commit()
        conn.close()
        self.assertFalse(self.marks_file.exists())
        self.engine = self.build()
        self.assertAlmostEqual(self.listed()[0]["until"], time.time() + 7 * DAY, delta=60)
        first = self.marks_file.read_text()
        self.build()
        self.assertEqual(self.marks_file.read_text(), first)

    def test_an_unreadable_marks_file_shows_everything_again(self) -> None:
        self.feed(finding(ts=time.time()))
        false_alarms.mark(self.path, 1)
        self.marks_file.write_text("{")
        with self.assertLogs("karamazov-heuristics.engine", "WARNING"):
            self.engine.read_marks()
        self.assertEqual(self.engine.incidents.marks.marks, {})
        self.assertFalse(false_alarms.silenced(self.path)["ok"])

    def test_a_mark_that_cannot_be_saved_is_not_shown_as_set(self) -> None:
        self.feed(finding(ts=time.time()))
        res = false_alarms.mark(self.path, 1, model_dir=self.path.parent / "gone")
        self.assertFalse(res["ok"])
        self.assertFalse(self.items()[0]["false_alarm"])

    def test_why_a_finding_is_back(self) -> None:
        now = time.time()
        self.feed(spread(4, now))
        false_alarms.mark(self.path, 1, now=now)
        self.feed(spread(40, now + 60))
        item = self.items()[0]
        self.assertEqual((item["shown_again"], item["marked_before"]), ("larger", round(now)))
        self.assertNotIn("shown_again", self.items()[1])

    def ctl(self, *argv: str) -> tuple[int, dict]:
        out = io.StringIO()
        with redirect_stdout(out):
            code = karamazovctl.main([*argv, "--db", str(self.path), "--model-dir", str(self.path.parent)])
        return code, json.loads(out.getvalue())

    def test_engine_and_commands_use_the_same_file(self) -> None:
        import engine
        import karamazov_openwrt

        self.assertEqual(engine.DEFAULT_MODEL_PATH.parent, karamazovctl.DEFAULT_MODEL_DIR)
        template = (base.REPO_ROOT / "opnsense-plugin/src/opnsense/service/templates/OPNsense/Karamazov/karamazov-heuristics.json")
        self.assertIn(f'"model_path": "{engine.DEFAULT_MODEL_PATH}"', template.read_text(encoding="utf-8"))
        self.assertTrue(karamazov_openwrt.MODEL_DIR.is_relative_to("/etc"))  # flash, not RAM

    def test_the_commands_find_the_module_in_the_folders_of_a_router(self) -> None:
        lib = Path(self.tmp.name) / "lib"
        for folder, source in (("scripts", false_alarms.__file__), ("heuristics", marks_module.__file__)):
            (lib / folder).mkdir(parents=True)
            shutil.copy(source, lib / folder)
        out = subprocess.run([sys.executable, "-c", "import false_alarms as f; from pathlib import Path; "
                              "print(f.silenced(Path('none.db'), model_dir=Path('.')))"], cwd=self.tmp.name, capture_output=True, text=True,
                             env={**os.environ, "PYTHONPATH": str(lib / "scripts"), "KARAMAZOV_LIBEXEC_DIR": str(lib)}, check=False)
        self.assertIn("'ok': True", out.stdout, out.stderr)

    def test_router_commands(self) -> None:
        import karamazov_openwrt as router

        self.feed(finding(ts=time.time()))
        with mock.patch.multiple(router, DB_PATH=self.path, MODEL_DIR=self.path.parent, _import=lambda _n: false_alarms,
                                 _as_service=lambda: None):
            s = router.cmd_false_alarm(1, True)["silence"]
            self.assertEqual(router.cmd_silenced()["items"][0]["id"], s["id"])
            self.assertFalse(router.cmd_unsilence("$(id)")["ok"])
            self.assertTrue(router.cmd_unsilence(s["id"])["ok"])

    def test_command_line(self) -> None:
        self.feed(finding(ts=time.time()))
        self.assertEqual(self.ctl("false-alarm", "--id", "1", "--config", "/nonexistent")[0], 0)
        code, res = self.ctl("silenced")
        self.assertEqual((code, res["count"]), (0, 1))
        for bad in ("", "../x", "A" * 16, "0" * 15, "0" * 16 + "\n"):
            self.assertEqual(self.ctl("unsilence", "--id", bad)[0], 1)
        self.assertEqual(self.ctl("unsilence", "--id", res["items"][0]["id"])[0], 0)
        self.assertEqual(self.ctl("silenced")[1]["count"], 0)


if __name__ == "__main__":
    unittest.main()
