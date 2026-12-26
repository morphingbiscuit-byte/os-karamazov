"""Behaviour rules that learn what is usual, incidents, and what may block.

Offline tests: no sockets, no services, no attack traffic. Public addresses are documentation ranges.
"""

from __future__ import annotations

import json
from pathlib import Path
import random
import sys
import tempfile
import time
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
for _name in ("karamazov-heuristics", "karamazov-avd"):
    sys.path.insert(0, str(REPO_ROOT / "daemon" / _name))
sys.path.insert(0, str(REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"))

import false_alarms  # noqa: E402
import query_db  # noqa: E402
from detectors import Finding, HeuristicDetectors  # noqa: E402
from engine import HeuristicEngine, TelemetryDB, _atomic_write_text, protected_addresses  # noqa: E402
from flow_rules import DAY, FlowRules  # noqa: E402
from incidents import Incidents  # noqa: E402
from marks import Marks, finding_key  # noqa: E402
from responder import GraduatedResponder  # noqa: E402
from zones import ZoneMap  # noqa: E402

PC, NAS, TV, WEB, BAD = "10.9.0.5", "10.9.0.9", "10.9.0.11", "198.51.100.7", "203.0.113.66"
NOW = time.time()


def flow(ts, src=PC, dst=WEB, port=443, up=500, down=5000, pkts_in=6, proto="TCP", age=2):
    return {"src_ip": src, "dst_ip": dst, "dst_port": port, "ts": ts, "event_type": "flow", "proto": proto,
            "bytes_out": up, "bytes_in": down, "pkts_in": pkts_in, "age": age, "dns_query": ""}


def rules(**kw) -> FlowRules:
    return FlowRules(lambda ip: ip.startswith("10."), **kw)


def learned(r: FlowRules, start: float = 1000.0) -> float:
    """Two ordinary days of three devices, at irregular times; returns the time after them."""
    rng = random.Random(3)
    times = sorted(start + rng.random() * 48 * 3600 for _ in range(47))
    for ts in (start, *times, start + 48 * 3600):
        for src in (NAS, TV, PC):
            assert not r.observe(flow(ts, src=src))
    return start + 48 * 3600


def names(found) -> set[str]:
    return {x["evidence"]["behaviour"] for x in found}


class TestFlowRules(unittest.TestCase):
    def setUp(self) -> None:
        self.r = rules()
        self.t = learned(self.r)

    def see(self, *flows) -> set[str]:
        return names(x for f in flows for x in self.r.observe(f))

    def test_regular_contact_is_a_beacon_only_when_the_address_is_new(self) -> None:
        self.assertEqual(self.see(*(flow(self.t + i * 300) for i in range(30))), set())
        self.assertEqual(self.see(*(flow(self.t + i * 300, dst=BAD) for i in range(30))), {"beacon"})

    def test_an_address_another_device_uses_is_no_beacon(self) -> None:
        self.assertEqual(self.see(*(flow(self.t + i * 300, src="10.9.0.12") for i in range(30))), set())

    def wait(self, start: float, hours: int) -> None:
        """Ordinary traffic: the clock of the rules advances an hour per event at most."""
        self.assertEqual(self.see(*(flow(start + h * 3600) for h in range(1, hours + 1))), set())

    def visit(self, at: float, *devices: str, dst: str = BAD) -> set[str]:
        return self.see(*(flow(at, src=d, dst=dst) for d in devices))

    def test_waiting_a_day_after_one_contact_is_no_excuse(self) -> None:
        self.visit(self.t, PC)
        self.wait(self.t, 29)
        later = self.t + 30 * 3600
        self.assertFalse(self.r.known_destination(BAD))
        self.assertEqual(self.beacon(later, 3), {"beacon"})
        big = 8 * 1024 * 1024
        self.assertIn("upload", self.see(*(flow(later + 9 * 3600 + i, dst=BAD, up=big, down=9000) for i in range(4))))

    def test_a_check_for_updates_once_a_day_is_no_beacon(self) -> None:
        for day in range(20):
            self.assertEqual(self.visit(self.t + day * DAY, PC), set())
            self.wait(self.t + day * DAY, 23)

    def test_two_devices_cannot_vouch_for_an_address_but_three_can(self) -> None:
        self.visit(self.t, PC, NAS)
        self.wait(self.t, 29)
        self.assertEqual(self.beacon(self.t + 30 * 3600, 3), {"beacon"})
        other = "203.0.113.67"
        self.visit(self.t + 40 * 3600, PC, NAS, dst=other)
        self.wait(self.t + 40 * 3600, 20)
        self.visit(self.t + 60 * 3600, TV, dst=other)
        self.assertFalse(self.r.known_destination(other))  # nobody has used it for a day yet
        self.wait(self.t + 60 * 3600, 5)
        self.assertTrue(self.r.known_destination(other))

    def test_addresses_and_ports_in_use_are_not_forgotten(self) -> None:
        for i in range(12_000):  # one device meets thousands of others, as file sharing does
            self.r.observe(flow(self.t + i / 10, dst=f"203.{i // 250}.{i % 250}.7", port=10_000 + i % 6000))
        self.assertLessEqual(len(self.r.users.few), 4096)
        self.r.observe(flow(self.t + 1300, src=NAS))
        self.assertTrue(self.r.known_destination(WEB))
        self.assertTrue(self.r._vouched(self.r.port_users.get(443)))

    def test_made_up_source_addresses_cannot_vouch(self) -> None:
        self.visit(self.t, PC, *(f"10.9.0.{i}" for i in range(100, 110)))
        self.wait(self.t, 29)
        self.assertEqual(self.beacon(self.t + 30 * 3600, 3), {"beacon"})
        clean = "203.0.113.67"
        self.visit(self.t + 40 * 3600, *(f"10.9.0.{i}" for i in range(100, 110)), dst=clean)
        self.visit(self.t + 40 * 3600, PC, NAS, TV, dst=clean)  # they do not keep the real devices out either
        self.wait(self.t + 40 * 3600, 25)
        self.assertTrue(self.r.known_destination(clean))

    def test_a_device_that_joined_later_vouches_after_a_week(self) -> None:
        new = ("10.9.0.50", "10.9.0.51", "10.9.0.52")
        self.visit(self.t, *new)
        for day in range(1, 8):
            self.assertFalse(self.r.known_destination(BAD), day)
            self.wait(self.t + (day - 1) * DAY, 24)
        self.assertTrue(self.r.known_destination(BAD))

    def test_what_a_device_did_on_the_learning_day_is_not_told_for_ever(self) -> None:
        self.r = rules()
        self.assertEqual(self.beacon(1000.0, 23), {"beacon"})  # part of the start-up summary
        self.beacon(1000.0 + 23 * 3600, 2)
        self.assertIsNotNone(self.r._pending(self.r._id(BAD)))
        self.r.first_day.clear()  # as after 30 days, or on a first day with too many such destinations
        later = 1000.0 + 50 * 3600
        self.assertEqual(self.beacon(later, 6), set())
        self.assertFalse(self.r.known_destination(BAD))  # but a threat list may still block it
        big = 8 * 1024 * 1024  # and another behaviour is told
        self.assertIn("upload", self.see(*(flow(later + 9 * 3600 + i, dst=BAD, up=big, down=9000) for i in range(4))))

    def test_guessing_passwords_on_a_familiar_server(self) -> None:
        self.see(*(flow(self.t + i * 3600, dst=NAS, port=22) for i in range(31)))
        t = self.t + 31 * 3600
        self.assertEqual(self.see(*(flow(t + i * 10, dst=NAS, port=22) for i in range(20))), set())
        self.assertEqual(self.see(*(flow(t + 9000 + i * 10, dst=NAS, port=22) for i in range(40))), {"repeated_login"})

    def test_an_unusual_port_stays_unusual_when_one_device_uses_it(self) -> None:
        self.see(flow(self.t, dst=BAD, port=3333))
        self.wait(self.t, 29)
        t = self.t + 30 * 3600
        self.assertIn("lasting_contact", self.see(*(
            flow(t + i * 1800, dst=BAD, port=3333, up=90_000, down=90_000, age=1750) for i in range(1, 6))))

    def test_state_of_1_5_is_taken_over_without_a_burst_of_notices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            self.r = rules(state_path=path)
            self.t = learned(self.r)
            self.visit(self.t, PC)
            self.wait(self.t, 30)
            self.r.save(_atomic_write_text)
            old = json.loads(path.read_text(encoding="utf-8"))
            for name in ("users", "port_users", "excused", "vouching_since"):
                del old[name]
            path.write_text(json.dumps(old), encoding="utf-8")
            self.r = rules(state_path=path)
            self.assertTrue(self.r.known_destination(WEB))  # three devices had used it
            self.assertFalse(self.r.known_destination(BAD))
            t = self.t + 31 * 3600
            self.assertEqual(self.beacon(t, 23), set())  # what it did before the update counts as learned
            self.wait(t + 23 * 3600, 2)
            self.r.save(_atomic_write_text)
            self.r = rules(state_path=path)
            self.assertEqual(self.beacon(t + 25 * 3600, 9), set())
            big = 8 * 1024 * 1024
            self.assertIn("upload", self.see(*(flow(t + 40 * 3600 + i, dst=BAD, up=big, down=9000) for i in range(4))))

    def test_vouching_survives_a_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            self.r = rules(state_path=path)
            learned(self.r)
            self.r.excused.put(("a", ("b", 443), "beacon"), True)
            self.r.save(_atomic_write_text)
            again = rules(state_path=path)
            self.assertEqual(list(again.excused), list(self.r.excused))
            self.assertEqual(again.users.rows(), self.r.users.rows())
            self.assertEqual(again.port_users.rows(), self.r.port_users.rows())
            self.assertEqual(again.vouching_since, self.r.vouching_since)
            self.assertTrue(again.known_destination(WEB))

    def beacon(self, start: float, hours: float, src: str = PC) -> set[str]:
        return self.see(*(flow(start + i * 300, src=src, dst=BAD) for i in range(int(hours * 12))))

    def test_a_reported_server_does_not_become_ordinary(self) -> None:
        self.assertEqual(self.beacon(self.t, 30), {"beacon"})
        self.assertFalse(self.r.known_destination(BAD))
        self.assertTrue(self.r.known_destination(WEB))
        later = self.t + 40 * 3600
        self.assertEqual(self.beacon(later, 3, src=NAS), {"beacon"})  # the next device it takes over
        self.assertEqual(self.beacon(later + 9 * 3600, 3), {"beacon"})  # and the first one again

    def test_a_reported_server_marked_as_false_alarm_becomes_ordinary(self) -> None:
        self.beacon(self.t, 30)
        self.r.clear([BAD, ""])
        self.assertTrue(self.r.known_destination(BAD))
        self.assertEqual(self.beacon(self.t + 40 * 3600, 3, src=NAS), set())
        self.r.clear([])  # the mark was taken back
        self.assertFalse(self.r.known_destination(BAD))

    def test_a_service_reported_for_many_devices_becomes_ordinary(self) -> None:
        for i in range(4):
            self.assertFalse(self.r.known_destination(BAD))
            self.assertEqual(self.beacon(self.t + i * 30 * 3600, 6, src=f"10.9.0.{30 + i}"), {"beacon"})
        self.assertTrue(self.r.known_destination(BAD))
        self.assertEqual(self.beacon(self.t + 130 * 3600, 6, src="10.9.0.40"), set())

    def test_a_sweep_does_not_fill_the_table_of_reported_servers(self) -> None:
        seen = self.see(*(flow(self.t + i, dst=f"203.0.113.{i + 1}", port=22, pkts_in=None) for i in range(200)),
                        *(flow(self.t + 300 + i, dst=BAD, port=1000 + i, pkts_in=None) for i in range(20)))
        self.assertIn("port_scan", seen)
        self.assertEqual(len(self.r.reported), 0)

    def test_what_was_suspicious_on_the_first_day_is_told_again_but_stays_protected(self) -> None:
        self.r = rules()
        self.assertEqual(self.beacon(1000.0, 23), {"beacon"})
        again = [x for i in range(12 * 7) for x in self.r.observe(flow(1000.0 + 23 * 3600 + i * 300, dst=BAD))]
        late = [x["evidence"] for x in again if "learning" not in x["evidence"]]
        self.assertTrue(late and all(e.get("since_start") and "shared" not in e for e in late))
        self.assertFalse(self.r.known_destination(BAD))  # one device alone does not make it ordinary
        self.r.clear([BAD])
        self.assertEqual(self.beacon(1000.0 + 31 * 3600, 3), set())

    def test_a_service_that_several_devices_use_is_marked_as_shared(self) -> None:
        self.r = rules()
        found = [x for i in range(12 * 30) for n in range(4)
                 for x in self.r.observe(flow(1000.0 + i * 300 + n, src=f"10.9.0.{20 + n}", dst=BAD))]
        late = [x["evidence"] for x in found if x["evidence"].get("since_start")]
        self.assertTrue(late and all(e.get("shared") for e in late))
        self.assertEqual(self.beacon(1000.0 + 31 * 3600, 5, src="10.9.0.77"), set())  # a device that came later

    def test_one_device_cannot_fill_the_first_day_list(self) -> None:
        r = rules()
        r.t = 100.0
        beacon = [{"evidence": {"behaviour": "beacon", "learning": True}}]
        for i in range(5000):
            r._remember(f"x{i}", "noisy", beacon)
        self.assertEqual(len(r.first_day), 64)
        r._remember("y", "quiet", beacon)
        self.assertEqual(r._pending("y"), ["quiet"])

    def test_common_attacks_are_known_from_the_first_minute(self) -> None:
        def ask(i):
            return {**flow(1000 + i, dst="", port=53), "event_type": "dns", "dns_query": f"{i:060d}.drop.example", "dns_type": "query"}

        dead = {"down": 0, "pkts_in": 0}
        for name, seen in {
            "port_scan": [flow(1000 + i, dst=NAS, port=2000 + i, **dead) for i in range(10)],
            "host_sweep": [flow(1000 + i, dst=f"203.0.113.{i + 1}", port=23, **dead) for i in range(9)],
            "login_sweep": [flow(1000 + i * 300, dst=f"10.9.0.{i + 20}", port=(22, 445, 3389)[i % 3], **dead) for i in range(6)],
            "repeated_login": [flow(1000 + i * 5, dst=NAS, port=22) for i in range(10)],
            "flood": [flow(1000 + i * .03, dst=BAD, port=53, proto="UDP", **dead) for i in range(70)],
            "dns_volume": [ask(i) for i in range(12)],
            "beacon": [flow(1000 + i * 300, dst=BAD, port=4444) for i in range(12)],
            "lasting_contact": [flow(1000 + i * 1800, dst=BAD, port=3333, up=90_000, down=90_000, age=1750) for i in range(5)],
        }.items():
            with self.subTest(attack=name):
                r = rules()
                found = [x["evidence"] for f in seen for x in r.observe(f)]
                self.assertTrue(any(e["behaviour"] == name and e.get("known_attack") and e["learning"] for e in found))

    def test_a_flood_in_one_connection(self) -> None:
        flood = {"port": 27015, "proto": "UDP", "up": 60_000_000, "down": 0, "pkts_in": 0, "age": 30}
        r = rules()
        t = learned(r) + 3600
        found = r.observe(flow(t, dst=BAD, **flood))
        self.assertEqual(names(found), {"flood"})
        self.assertNotIn("known_attack", found[0]["evidence"])
        for title, kw in {"answered": {"pkts_in": 900, "down": 50_000}, "slow": {"age": 3000}, "small": {"up": 400_000, "age": 1}}.items():
            with self.subTest(title):
                self.assertNotIn("flood", names(r.observe(flow(t + 60, dst=BAD, **{**flood, **kw}))))
        for group in ("239.1.2.3", "ff0e::1"):
            self.assertEqual(r.observe(flow(t + 90, dst=group, **flood)), [])
        r = rules()  # a camera that has always sent its picture blindly to a server
        first = r.observe(flow(1000, dst=BAD, **flood))
        self.assertTrue(first[0]["evidence"]["learning"])
        self.assertNotIn("flood", names(r.observe(flow(learned(r) + 60, dst=BAD, **flood))))

    def test_data_sent_in_pings(self) -> None:
        def ping(t, count, size, age):
            return flow(t, dst=BAD, port=0, proto="ICMP", up=count * size, down=count * size, pkts_in=count, age=age)

        for title, records, told in (
                ("large pings", [(5_000, 1400, 60)], True), ("small pings", [(2_000, 84, 20)] * 6, True),
                ("one a second for ten hours", [(36_000, 84, 36_000)], False), ("the same, largest packets", [(36_000, 1500, 36_000)], False),
                ("a check with large packets", [(500, 1500, 500)], False)):
            with self.subTest(title):
                r = rules()
                t = learned(r) + 3600
                found = [x for i, record in enumerate(records) for x in r.observe(ping(t + i * 30, *record))]
                self.assertEqual("upload" in names(found), told)

    def test_many_local_devices_in_a_few_minutes(self) -> None:
        r = rules()
        found = [r.observe(flow(1000 + i * 8, dst=f"10.9.0.{i + 20}", port=445)) for i in range(40)]
        self.assertFalse(any(x["evidence"].get("known_attack") for out in found[:31] for x in out))  # a management server
        self.assertIn("login_sweep", names(found[-1]))

    def test_ordinary_services_are_no_known_attack(self) -> None:
        for kw in ({"port": 443}, {"port": 8883}, {"port": 41234, "proto": "UDP"}):
            r = rules()
            found = [x["evidence"] for i in range(40) for x in r.observe(flow(1000 + i * 300, dst=BAD, **kw))]
            self.assertTrue(found and not any(e.get("known_attack") for e in found), kw)
        r = rules()
        self.assertFalse(any(x["evidence"].get("known_attack") for i in range(40) for x in r.observe(flow(1000 + i, dst=NAS, port=445))))
        # the network's own mail server
        self.assertFalse(any(x["evidence"].get("known_attack") for i in range(30)
                             for x in r.observe(flow(1000 + i * 60, dst=f"203.0.113.{i + 1}", port=25))))
        # a device that lost its name server
        self.assertFalse(any(x["evidence"].get("known_attack") for i in range(99)
                             for x in r.observe(flow(9000 + i * .5, dst=BAD, port=53, proto="UDP", down=0, pkts_in=0))))

    def test_reports_survive_a_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            self.r = rules(state_path=path)
            self.t = learned(self.r)
            self.beacon(self.t, 30)
            self.r.first_day["kept"] = [self.r.t, ["a", "b"]]
            self.r.save(_atomic_write_text)
            again = rules(state_path=path)
            self.assertEqual(again.first_day["kept"][1], ["a", "b"])
            self.assertTrue(again.known_destination(WEB))
            self.assertFalse(again.known_destination(BAD))

    def test_irregular_contact_is_no_beacon(self) -> None:
        rng = random.Random(1)
        t, seen = self.t, []
        for _ in range(60):
            t += rng.expovariate(1 / 300)
            seen.append(flow(t, dst=BAD))
        self.assertEqual(self.see(*seen), set())

    def test_clock_servers_are_no_beacon_and_no_sweep(self) -> None:
        seen = [flow(self.t + i * 64, dst=f"203.0.113.{i % 9 + 1}", port=123, proto="UDP", up=76, down=76 * (i % 2),
                     pkts_in=i % 2) for i in range(300)]
        self.assertEqual(self.see(*seen), set())

    def test_first_day_is_marked_as_learning(self) -> None:
        r = rules()
        found = [x for i in range(30) for x in r.observe(flow(1000 + i * 300))]
        self.assertTrue(found and all(x["evidence"]["learning"] for x in found))

    def test_scans_need_connections_that_fail(self) -> None:
        ok = [flow(self.t + i, dst=NAS, port=1000 + i) for i in range(12)]
        self.assertEqual(self.see(*ok), set())
        bad = [flow(self.t + 100 + i * 600, dst=NAS, port=2000 + i, down=0, pkts_in=0) for i in range(10)]
        self.assertEqual(self.see(*bad), {"port_scan"})
        bad = [flow(self.t + 9000 + i * 60, dst=f"10.9.0.{50 + i}", port=80, down=0, pkts_in=0) for i in range(9)]
        self.assertEqual(self.see(*bad), {"host_sweep"})

    def test_calls_and_games_on_high_udp_ports_are_no_scan(self) -> None:
        seen = [flow(self.t + i, dst=BAD, port=30000 + i, down=0, pkts_in=0, proto="UDP") for i in range(40)]
        self.assertEqual(self.see(*seen), set())

    def test_calling_an_address_that_never_answers(self) -> None:
        seen = [flow(self.t + i * 60, dst=BAD, port=50, down=0, pkts_in=0) for i in range(70)]
        self.assertEqual(self.see(*seen), {"calls_dead_address"})

    def test_unanswered_calls_during_an_outage_are_one_story(self) -> None:
        def sweep(start: float, src: str) -> list[dict]:
            return [x for i in range(12) for x in self.r.observe(
                flow(start + i, src=src, dst=f"2001:db8:{int(start):x}::{i:x}", pkts_in=0, down=0, age=0))]

        def usual(start: float, **kw) -> None:
            for src, dst in zip((PC, NAS, TV), servers, strict=True):
                self.r.observe(flow(start, src=src, dst=dst, age=0, **kw))

        servers = [WEB, "198.51.100.8", "198.51.100.9"]
        usual(self.t)
        self.wait(self.t, 49)
        self.t += 49 * 3600
        usual(self.t)
        down = {"pkts_in": 0, "down": 0}
        self.assertNotIn("offline", sweep(self.t + 10, PC)[-1]["evidence"], "one device that scans")
        usual(self.t + 600, **down)
        found = sweep(self.t + 610, NAS)
        self.assertTrue(found and all(x["evidence"]["widespread"] and x["evidence"]["offline"] for x in found))
        usual(self.t + 700)
        found = sweep(self.t + 710, NAS)
        self.assertEqual((len(found), any("offline" in x["evidence"] for x in found)), (5, False), "the line is back, counting starts again")
        self.r.observe(flow(self.t + 5000, **down, age=0))
        self.r.observe(flow(self.t + 5001, src=NAS, dst=servers[1], **down, age=0))
        self.assertFalse(any("offline" in x["evidence"] for x in sweep(self.t + 5010, TV)), "two devices are no outage")

    def test_web_pages_do_not_push_out_the_local_devices_one_administers(self) -> None:
        local = [flow(self.t + i, dst=f"10.9.0.{30 + i}", port=5985) for i in range(8)]
        self.assertIn("lateral_movement", self.see(*local))
        with tempfile.TemporaryDirectory() as tmp:
            for path in (None, Path(tmp) / "a.json"):
                r = self.r if path is None else rules(state_path=path)
                for i in range(1200):
                    r.observe(flow(self.r.t + 40, dst=f"2001:db8:9::{i:x}"))
                self.assertEqual(names(x for f in local for x in r.observe({**f, "ts": r.t + 9000})), set())
                self.r.state_path = Path(tmp) / "a.json"
                self.r.save(_atomic_write_text)

    def test_lateral_movement_and_repeated_login(self) -> None:
        self.assertEqual(self.see(*(flow(self.t + i, dst=f"10.9.0.{20 + i}", port=445) for i in range(3))), set())
        self.assertEqual(self.see(flow(self.t + 9, dst="10.9.0.30", port=445)), {"lateral_movement"})
        self.assertEqual(self.see(*(flow(self.t + 9000 + i, dst=NAS, port=22) for i in range(10))), {"repeated_login"})

    def test_upload_to_new_address_only(self) -> None:
        big = 8 * 1024 * 1024
        self.assertEqual(self.see(*(flow(self.t + i, up=big) for i in range(4))), set())
        self.assertEqual(self.see(*(flow(self.t + 10 + i, dst=BAD, up=big, down=9000) for i in range(4))), {"upload"})

    def test_long_contact_on_a_port_nobody_uses(self) -> None:
        seen = [flow(self.t + i * 1800, dst=BAD, port=3333, up=90_000, down=90_000, age=1750) for i in range(1, 6)]
        self.assertIn("lasting_contact", self.see(*seen))

    def test_a_reported_long_contact_is_still_told_when_a_false_alarm_mark_ends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.r = rules(state_path=Path(tmp) / "state.json")
            self.t = learned(self.r)
            for i in range(1, 9 * 48):
                seen = self.see(flow(self.t + i * 1800, dst=BAD, port=3333, up=90_000, down=90_000, age=1750))
                if i == 200:
                    self.r.save(_atomic_write_text)
                    self.r = rules(state_path=self.r.state_path)
            self.assertIn("lasting_contact", seen)

    def test_dns_volume_needs_many_different_names(self) -> None:
        def ask(i, name):
            return {**flow(self.t + i, dst="", port=53), "event_type": "dns", "dns_query": name, "dns_type": "query"}

        same = [ask(i, "a" * 60 + ".cdn.example") for i in range(50)]
        self.assertEqual(self.see(*same), set())
        self.assertEqual(self.see(*(ask(i, f"{i:060d}.drop.example") for i in range(12))), {"dns_volume"})

    def test_new_addresses_on_most_devices_are_a_network_change(self) -> None:
        r = rules()
        devices = [f"10.9.0.{i}" for i in range(10, 16)]
        t = 1000.0
        for hour in range(49):
            for d in devices:
                r.observe(flow(t + hour * 3600, src=d))
                r.observe(flow(t + hour * 3600 + 5, src=d))
        t += 48 * 3600
        self.assertFalse(r.network_moved)
        for i in range(60):
            for d in devices[:2]:
                r.observe(flow(t + i, src=d, dst=BAD))
        self.assertFalse(r.network_moved, "two devices alone must not look like a change of the network")
        for i in range(60):
            for d in devices:
                r.observe(flow(t + 60 + i, src=d, dst=BAD))
        self.assertTrue(r.network_moved)

    def test_one_device_cannot_fake_a_network_change(self) -> None:
        r = rules()
        devices = [f"10.9.0.{i}" for i in range(10, 16)]
        for hour in range(49):
            for d in devices * 2:
                r.observe(flow(1000.0 + hour * 3600, src=d))
        t = 1000.0 + 48 * 3600
        for i in range(9000):  # more addresses than the table of the whole network holds
            r.observe(flow(t + i / 10, src=devices[0], dst=f"203.{i // 250}.{i % 250}.7"))
        for i in range(60):
            for d in devices[1:]:
                r.observe(flow(t + 1000 + i, src=d))
        self.assertFalse(r.network_moved)

    def test_a_clock_jump_does_not_end_learning(self) -> None:
        r = rules()
        r.observe(flow(1000.0))
        r.observe(flow(1000.0 + 365 * DAY))
        self.assertTrue(r.learning)
        r.observe(flow(5000.0))  # set back again
        self.assertLess(r.t, 2 * 3600 + 1)

    def test_state_survives_a_restart_and_damage_means_relearning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flow-rules.json"
            r = rules(state_path=path)
            learned(r)
            r.save(_atomic_write_text)
            self.assertNotIn(WEB, path.read_text(encoding="utf-8"))
            self.assertTrue(rules(state_path=path).known_destination(WEB))
            good = json.loads(path.read_text(encoding="utf-8"))
            for bad in ("", "[]", '{"version":0}', json.dumps({**good, "t": "x"}), json.dumps({**good, "salt": "00"}),
                        json.dumps({**good, "devices": [["a", 1, [["b", 443, float("inf")]]]]}),
                        json.dumps({**good, "users": [["a", "b", -1]]}), json.dumps({**good, "port_users": [["x", "b", 1]]}),
                        json.dumps({**good, "excused": [["a", "b"]]}), json.dumps({**good, "vouching_since": "x"})):
                path.write_text(bad, encoding="utf-8")
                fresh = rules(state_path=path)
                self.assertTrue(fresh.learning and not fresh.devices, bad[:40])

    def test_a_flood_of_made_up_devices_and_addresses_stays_bounded(self) -> None:
        r = rules(max_devices=16)
        learned(r)
        t = self.t
        for i in range(20_000):
            r.observe(flow(t + i / 50, src=f"10.{i % 200}.{i % 251}.{i % 253}", dst=f"203.0.113.{i % 250}", port=i % 60000,
                           down=0, pkts_in=0))
        self.assertLessEqual(len(r.devices), 16)
        self.assertGreater(r.ignored_devices, 0)
        self.assertEqual(r.observe(flow(t + 500)), [])  # the real device is still known
        for d in r.devices.values():
            self.assertLessEqual(max((len(x) for x in d.hosts.values()), default=0), 64)

    def test_made_up_devices_do_not_push_out_a_settled_one_that_paused(self) -> None:
        r = rules(max_devices=16)
        learned(r)
        r.observe(flow(self.t + 3 * 86400))  # settled: its last new destination was days ago
        t = self.t + 3 * 86400 + 3600        # and it has been quiet for an hour
        for i in range(400):
            r.observe(flow(t + i / 50, src=f"10.9.{i % 200}.{i % 251}", port=1 + i, down=0, pkts_in=0))
        self.assertIn(r._id(PC), r.devices)
        self.assertTrue(r.devices[r._id(PC)].known)

    def test_a_new_device_gets_a_place_soon_after_a_flood_of_made_up_ones(self) -> None:
        r = rules(max_devices=16)
        learned(r)
        t = self.t
        for i in range(400):
            r.observe(flow(t + i / 50, src=f"10.9.{i % 200}.{i % 251}", port=1 + i, down=0, pkts_in=0))
        r.observe(flow(t + 60, src="10.1.1.77"))
        self.assertNotIn(r._id("10.1.1.77"), r.devices)
        r.observe(flow(t + 700, src="10.1.1.77"))
        self.assertIn(r._id("10.1.1.77"), r.devices)
        self.assertLessEqual(set(r.unproven), set(r.devices))


def finding(detector="c2_beacon", behaviour="beacon", dst=BAD, ts=NOW, score=88, src=PC, **ev) -> Finding:
    return Finding(detector=detector, mitre_id="T1071", score=score, src_ip=src, dst_ip=dst, dst_port=443, proto="TCP",
                   vlan_zone="LAN", sni="", ja4="", summary="fixture", ts=ts, evidence={"behaviour": behaviour, **ev})


class TestIncidents(unittest.TestCase):
    def setUp(self) -> None:
        self.i = Incidents()

    def test_one_incident_per_device_and_repeats_only_count(self) -> None:
        a = self.i.judge(finding())
        self.i.stored(finding(), 7)
        b = self.i.judge(finding("exfil_asymmetry", "upload"))
        again = self.i.judge(finding(ts=NOW + 400))
        self.assertEqual((a.news, b.news, a.incident), ("incident", "escalation", b.incident))
        self.assertEqual((again.news, again.row, again.count, again.write), ("repeat", 7, 2, True))
        self.assertFalse(self.i.judge(finding(ts=NOW + 401)).write)
        self.assertEqual(self.i.judge(finding(ts=NOW - 5)).news, "repeat")  # slightly out of order
        self.assertEqual(self.i.judge(finding(ts=NOW + 9 * DAY)).news, "incident")

    def test_first_day_and_network_change_are_one_story_each(self) -> None:
        for extra in ({"learning": True}, {"widespread": True}):
            i = Incidents()
            v = [i.judge(finding(src=f"10.9.0.{n}", **extra)) for n in range(10)]
            self.assertEqual([x.news for x in v], ["incident"] + [""] * 9)
            self.assertEqual(len({x.incident for x in v}), 1)
            self.assertTrue(all(x.hold for x in v))

    def test_a_common_attack_on_the_first_day_is_told_for_its_device_and_the_rest_once_more_later(self) -> None:
        first = [self.i.judge(finding(src=f"10.9.0.{n}", learning=True)) for n in range(3)]
        attack = self.i.judge(finding("lateral_recon", "port_scan", learning=True, known_attack=True))
        self.assertEqual([v.news for v in (*first, attack)], ["incident", "", "", "incident"])
        self.assertIn("learning", attack.hold)
        shared = self.i.judge(finding(ts=NOW + DAY, src="10.9.0.2", since_start=True, shared=True))
        later = [self.i.judge(finding(ts=NOW + DAY + s, src=f"10.9.0.{n}", since_start=True)) for s in (0, 9) for n in range(2)]
        self.assertEqual([v.news for v in (shared, *later)], ["", "incident", "", "repeat", "repeat"])  # two devices, one story

    def test_a_hint_of_a_rule_stays_one_after_a_restart(self) -> None:
        first = finding("exfil_asymmetry", "upload", may_be_work=True)
        v = self.i.judge(first)
        self.assertEqual((v.news, first.evidence["hint"]), ("", True))
        again = Incidents()
        again.restore([(first, 7, 1, v.incident, False, False, BAD, NOW)])
        self.assertEqual({again.judge(finding("exfil_asymmetry", "upload", ts=NOW + d * DAY / 2, may_be_work=True)).news for d in range(1, 9)}, {"repeat"})
        self.assertEqual(again.judge(finding(ts=NOW + 60)).news, "incident")

    def test_a_regular_contact_with_neighbouring_addresses_is_told_once(self) -> None:
        def news(i: Incidents, *a: str, **kw: object) -> str:
            return i.judge(finding(*a, **kw)).news

        for a, b, far in (("198.51.100.1", "198.51.100.200", "203.0.113.1"), ("2001:db8:1:2::1", "2001:db8:1:2::ffff", "2001:db8:1:3::1")):
            i = Incidents()
            self.assertEqual(news(i, dst=a), "incident")
            self.assertEqual(news(i, dst=b, ts=NOW + 2 * DAY), "")
            self.assertEqual(news(i, dst=far, ts=NOW + 4 * DAY), "incident")
            self.assertEqual(news(i, dst=b[:-1] + "1", ts=NOW + 12 * DAY), "incident")  # over a week later
        i = Incidents()
        self.assertEqual([news(i, src=f"10.9.0.{n}", dst=f"198.51.100.{n + 1}") for n in range(5)], ["incident"] * 3 + [""] * 2)
        self.assertEqual(news(i, "exfil_asymmetry", "upload", src="10.9.0.9", dst="198.51.100.77"), "incident")
        self.assertEqual(news(i, src="10.9.0.10", dst="198.51.100.78", known_attack=True), "incident")
        i.use_attacks([finding(dst="198.51.100.80")])
        self.assertEqual(news(i, src="10.9.0.11", dst="198.51.100.80"), "incident")

    def test_transfers_to_neighbouring_addresses_are_told_again_for_others_and_when_they_grow(self) -> None:
        def news(n: int, src: str, level: float) -> str:
            self.i.hints.put(src, {"beacon": NOW + n * DAY})  # another sign, so that the model is not alone
            return self.i.judge(finding("ml_adaptive_device", "transfer", dst=f"198.51.100.{n}", ts=NOW + n * DAY, src=src, level=level)).news

        self.assertEqual([news(1, PC, 5.0), news(2, PC, 6.0), news(3, "10.9.0.7", 5.0), news(5, PC, 8.0), news(7, PC, 8.0)],
                         ["incident", "", "incident", "incident", ""])

    def test_a_quiet_contact_does_not_hide_what_comes_next(self) -> None:
        def news(n: int, dst: str, hours: float, *a: str) -> str:
            return self.i.judge(finding(*a, src=f"10.9.0.{n}", dst=dst, ts=NOW + hours * 3600)).news

        for n in range(3):
            news(n, f"198.51.100.{n + 1}", n)
        self.assertEqual(news(9, "198.51.100.77", 4), "")
        self.assertEqual(news(9, "203.0.113.5", 5), "incident", "the first notice about this device must not be used up")

    def test_an_outbreak_is_told_again_as_it_grows(self) -> None:
        told = [n for n in range(1, 41) if self.i.judge(finding(src=f"10.9.0.{n}", ts=NOW + n)).news]
        self.assertEqual(told, [1, 2, 3, 8, 16, 32])

    def test_the_neighbours_of_a_confirmed_attacker_are_never_quiet(self) -> None:
        self.assertEqual(self.i.judge(finding(dst="198.51.100.1")).news, "incident")
        self.i.use_attacks([finding(dst="198.51.100.1")])
        self.assertEqual(self.i.judge(finding(dst="198.51.100.2", ts=NOW + 2 * DAY)).news, "incident")

    def test_a_habit_that_many_devices_change_on_one_day_is_told_as_it_spreads(self) -> None:
        def news(n: int, ts: float = NOW, behaviour: str = "unanswered", **kw: object) -> str:
            f = finding("ml_adaptive_device", behaviour, dst="", src=f"10.9.0.{n}", ts=ts)
            f.dst_port = int(str(kw.get("port", 0)))
            return self.i.judge(f).news

        self.assertEqual([n for n in range(1, 20) if news(n)], [3, 8, 16])  # one device alone is a hint
        self.assertEqual([news(n, NOW + 1.1 * DAY) for n in (30, 31, 32)], ["", "", "incident"])  # another day
        self.assertEqual([n for n in range(40, 50) if news(n, NOW + 5 * DAY, "repeated_login", port=80)], [42, 47])
        self.assertEqual(len([n for n in range(50, 60) if news(n, NOW + 9 * DAY, "repeated_login", port=22)]), 10)

    def test_three_noisy_devices_do_not_hide_the_others_for_good(self) -> None:
        def habit(n: int, hour: float, behaviour: str = "unanswered", dst: str = "", port: int = 0, **ev: object) -> Finding:
            for x in (self.i, i, again):  # another sign, so that the model is not alone
                x.hints.put(f"10.9.0.{n}", {"beacon": NOW + hour * 3600})
            f = finding("ml_adaptive_device", behaviour, dst=dst, src=f"10.9.0.{n}", ts=NOW + hour * 3600, **ev)
            f.dst_port = port
            return f

        told, i, again = {}, Incidents(), Incidents()
        for hour in range(72):
            for n in (1, 2, 3, *((9,) if hour >= 30 else ())):
                if self.i.judge(habit(n, hour)).news not in ("", "repeat"):
                    told.setdefault(n, []).append(hour)
        self.assertEqual(told, {1: [0], 2: [0], 3: [0], 9: [30]}, "the day of the first three was over")
        for n in (1, 2, 3, 9):
            quiet = i.judge(habit(n, n))
        self.assertEqual((quiet.news, i.judge(habit(9, 20)).news), ("", "repeat"))
        again.restore([(habit(n, n), n, 1, f"i{n}", False, False, "", NOW + n * 3600) for n in (1, 2, 3, 9)])
        for x in (i, again):
            self.assertEqual(x.judge(habit(9, 34)).news, "incident", "it goes on after that day")
            self.assertEqual(x.judge(habit(9, 35)).news, "repeat")

    def test_the_model_alone_gives_a_hint_until_something_else_agrees(self) -> None:
        def news(i: Incidents, detector: str = "ml_adaptive_device", behaviour: str = "spread", hour: float = 0, **ev: object) -> str:
            f = finding(detector, behaviour, dst="", ts=NOW + hour * 3600, **ev)
            v = i.judge(f)
            self.assertEqual(f.evidence.get("hint") is True, v.news == "" and detector == "ml_adaptive_device" and behaviour != "dns_names")
            i.stored(f, 1)
            rows.append((f, len(rows), 1, v.incident, False, False, "", f.ts))
            return v.news

        rows: list = []
        i = Incidents()
        self.assertEqual(news(i), "")
        self.assertEqual(news(i, behaviour="transfer", hour=2), "incident", "two different kinds")
        i = Incidents()
        self.assertEqual([news(i), news(i, behaviour="transfer", hour=30)], ["", ""], "a day later it is no second sign")
        i = Incidents()
        self.assertEqual([news(i, "c2_beacon", "beacon"), news(i, hour=1)], ["incident", "escalation"], "a rule is told at once")
        i = Incidents()
        self.assertEqual([news(i, "c2_beacon", "beacon", since_start=True), news(i, hour=1)], ["incident", ""], "no sign of a change")
        i = Incidents()
        self.assertEqual([news(i, "c2_beacon", "beacon"), news(i, hour=1, offline=True)], ["incident", ""], "the line was down")
        self.assertEqual(news(Incidents(), resembles_ts=NOW - DAY), "incident", "like a confirmed attack")

        rows.clear()
        i, again = Incidents(), Incidents()
        news(i)
        again.restore(rows)
        for x in (i, again):  # it goes on, also over a restart
            self.assertEqual([x.judge(finding("ml_adaptive_device", "spread", dst="", ts=NOW + h * 3600)).news for h in (8, 25, 26)],
                             ["repeat", "incident", "repeat"])
        again = Incidents()
        again.restore(rows[:1])
        self.assertEqual(again.judge(finding("ml_adaptive_device", "transfer", ts=NOW + 3600)).news, "incident", "the hint counts after a restart")

    def test_a_hint_changes_no_block(self) -> None:
        for detector, dst in (("threat_intel_domain", "198.51.100.7"), ("av_verdict", "198.51.100.8")):
            i, plain = Incidents(), Incidents()
            plain._alone = lambda *_a: False
            holds = [[x.judge(finding(d, b, dst=dst, ts=NOW + n, **ev)).hold for n, (d, b, ev) in enumerate((
                ("ml_adaptive_device", "transfer", {}), (detector, "", {"exact": True}), ("ml_adaptive_device", "transfer", {})))] for x in (i, plain)]
            self.assertEqual(holds[0], holds[1])
            self.assertEqual(holds[0][1:], ["", ""])

    def test_guessing_a_password_inside_and_calls_to_an_attacker_are_no_habit(self) -> None:
        def news(n: int, dst: str, port: int = 443) -> str:
            f = finding("ml_adaptive_device", "repeated_login", dst=dst, src=f"10.9.0.{n}")
            f.dst_port = port
            return self.i.judge(f).news

        self.i.use_attacks([finding(dst="198.51.100.1")])
        self.assertEqual([news(n, "203.0.113.7") for n in (1, 2, 3, 4)], ["", "", "incident", ""])
        self.assertEqual((news(5, "10.9.0.254", 8080), news(6, "198.51.100.1")), ("incident", "incident"))
        self.assertEqual(news(7, "10.9.0.254", 53), "")  # asking a name server again and again is no login
        self.i.is_own = lambda ip: ip == "203.0.113.7"
        self.assertEqual(news(8, "203.0.113.7", 8080), "incident")

    def test_one_kind_of_evidence_never_blocks(self) -> None:
        for f in (finding(), finding("ml_adaptive_device", "transfer"), finding("exfil_asymmetry", "upload"),
                  finding("threat_intel_domain", "", src=NAS, dst="203.0.113.9")):
            self.assertTrue(self.i.judge(f).hold)

    def test_a_list_and_behaviour_together_may_block_in_either_order(self) -> None:
        self.assertTrue(self.i.judge(finding()).hold)
        self.assertEqual(self.i.judge(finding("threat_intel_domain", "")).hold, "")
        self.assertEqual(self.i.judge(finding(ts=NOW + 400)).hold, "")

    def test_a_domain_the_administrator_listed_blocks_alone_but_not_a_protected_address(self) -> None:
        f = finding("threat_intel_domain", "", source="custom")
        self.assertEqual(self.i.judge(f).hold, "")
        self.assertIn("gateway", Incidents(is_protected=lambda ip: ip == BAD).judge(f).hold)
        self.assertTrue(Incidents().judge(finding("threat_intel_domain", "", source="feed")).hold)

    def test_a_repeat_acts_at_once_when_it_is_confirmed_or_after_a_restart(self) -> None:
        self.i.judge(finding("threat_intel_domain", ""))
        self.assertFalse(self.i.judge(finding("threat_intel_domain", "", ts=NOW + 1)).write)
        self.i.judge(finding(ts=NOW + 2))
        v = self.i.judge(finding("threat_intel_domain", "", ts=NOW + 3))
        self.assertEqual((v.hold, v.write), ("", True))
        self.assertFalse(self.i.judge(finding("threat_intel_domain", "", ts=NOW + 4)).write)
        again = Incidents()
        again.restore([(finding(ts=NOW + 5), 7, 3, "x", True, False, BAD)])
        v = again.judge(finding(ts=NOW + 6))
        self.assertEqual((v.row, v.count, v.hold, v.write), (7, 4, "", True))

    def test_what_was_confirmed_for_one_address_blocks_no_other(self) -> None:
        """An upload to many new addresses is one finding. Only one of them is on a list."""
        def upload(dst: str, t: float) -> Finding:
            return finding("exfil_asymmetry", "spread_upload", dst=dst, ts=NOW + t, about="")

        other = "198.51.100.9"
        self.i.judge(finding("threat_intel_domain", "", ts=NOW))
        self.assertEqual(self.i.judge(upload(BAD, 1)).hold, "")
        again = Incidents()
        again.restore([(finding("threat_intel_domain", "", ts=NOW), 1, 1, "x", False, False, BAD), (upload(other, 1), 2, 5, "x", True, False, other)])
        for i in (self.i, again):
            for t in (400, 800):
                self.assertIn("second kind", i.judge(upload(other, t)).hold)
                self.assertEqual(i.judge(upload(BAD, t + 1)).hold, "")

    def test_evidence_survives_a_restart_but_not_from_older_versions(self) -> None:
        def after(incident: str, marked: bool = False) -> str:
            i = Incidents()
            if marked:
                marks = Marks()
                marks.add(finding(), NOW)
                i.use_marks(marks, {finding_key(finding()): 7})
            i.restore([(finding(), 7, 3, incident, False, False, BAD)])
            return i.judge(finding("threat_intel_domain", "", ts=NOW + 60)).hold

        self.assertEqual(after("x"), "")
        self.assertTrue(after(""))
        self.assertEqual(after("x", marked=True), "")  # quiet, but still evidence

    def test_two_judgements_of_the_same_name_count_once(self) -> None:
        self.i.judge(finding("nrd_nod", ""))
        self.assertTrue(self.i.judge(finding("threat_intel_domain", "")).hold)

    def test_a_guess_about_a_file_does_not_confirm(self) -> None:
        self.i.judge(finding())
        self.assertTrue(self.i.judge(finding("av_verdict", "malicious_file", exact=False)).hold)
        self.assertEqual(self.i.judge(finding("av_verdict", "malicious_file", exact=True, about="b")).hold, "")

    def test_what_never_blocks(self) -> None:
        def both(i: Incidents, **kw) -> str:
            i.judge(finding(**kw))
            return i.judge(finding("threat_intel_domain", "", **kw)).hold

        self.assertEqual(both(Incidents()), "")
        self.assertIn("ordinary use", both(Incidents(known_destination=lambda ip: ip == BAD)))
        self.assertIn("gateway", both(Incidents(is_protected=lambda ip: ip == BAD)))
        self.assertIn("learning", both(Incidents(), learning=True))
        self.assertIn("many devices", both(Incidents(), widespread=True))

    def test_decoy_blocks_the_one_who_touched_it_and_nobody_else(self) -> None:
        i = Incidents(is_own=lambda ip: ip == PC)
        self.assertEqual(i.judge(finding("deception_canary", "", src=PC, dst=NAS), PC).hold, "")
        self.assertTrue(self.i.judge(finding("deception_canary", ""), BAD).hold)

    def test_a_tunnelled_packet_cannot_get_an_address_blocked(self) -> None:
        # Suricata reads the inner source of a tunnel, which a sender outside can forge. A decoy touch does not block,
        self.assertTrue(Incidents().judge(finding("deception_canary", "", src=BAD, dst=NAS, tunnelled=True), BAD, True).hold)
        # and a tunnelled severe alert is not the second kind of evidence that confirms another finding.
        i = Incidents()
        i.judge(finding("c2_beacon", "beacon", src=PC, dst=BAD))
        self.assertTrue(i.judge(finding("ids_alert", "", src=PC, dst=BAD, tunnelled=True), BAD).hold)
        i.judge(finding("ids_alert", "", src=PC, dst=BAD))  # the same from a plain packet does confirm
        self.assertEqual(i.judge(finding("c2_beacon", "beacon", src=PC, dst=BAD), BAD).hold, "")

    def test_an_outside_decoy_touch_needs_a_second_kind(self) -> None:
        # One forged packet is enough for a touch.
        self.assertTrue(Incidents().judge(finding("deception_canary", "", src=BAD, dst=NAS), BAD, True).hold)

    def test_a_wrong_protocol_does_not_confirm_a_listed_name(self) -> None:
        """A web page can load http://NAME:443/ from any address, if somebody lets a listed name point there."""
        for first, second in (("threat_intel_domain", "port_proto_mismatch"), ("port_proto_mismatch", "threat_intel_domain")):
            i = Incidents()
            i.judge(finding(first, "", src=PC, dst=BAD), BAD)
            self.assertIn("second kind", i.judge(finding(second, "", src=PC, dst=BAD), BAD).hold)
            self.assertEqual(i.judge(finding("ids_alert", "", src=PC, dst=BAD), BAD).hold, "")  # a third one that read the traffic
        i = Incidents()
        i.judge(finding("ids_alert", "", src=PC, dst=BAD), BAD)
        self.assertEqual(i.judge(finding("port_proto_mismatch", "", src=PC, dst=BAD), BAD).hold, "")

    def test_evidence_of_the_day_before_does_not_count(self) -> None:
        self.i.judge(finding())
        self.assertTrue(self.i.judge(finding("threat_intel_domain", "", ts=NOW + 2 * DAY)).hold)


class TestEngine(unittest.TestCase):
    """Events in, stored findings and enforcer calls out."""

    def test_forged_packets_from_outside_block_nobody(self) -> None:
        def scan(t: float) -> None:
            for i in range(20):
                self.engine.process_event({"event_type": "flow", "timestamp": t + i, "src_ip": BAD, "vlan_zone": "LAN", "dest_ip": NAS, "dest_port": 2000 + i,
                                           "proto": "TCP", "flow": {"pkts_toserver": 1, "pkts_toclient": 0, "bytes_toserver": 60, "bytes_toclient": 0}})

        def alert(t: float, proto: str = "UDP", **more) -> None:
            self.engine.process_event({"event_type": "alert", "timestamp": t, "src_ip": BAD, "vlan_zone": "LAN", "dest_ip": NAS, "dest_port": 53,
                                       "proto": proto, "alert": {"severity": 1, "signature_id": 7, "signature": "x"}, **more})

        def visit(t: float, content: int) -> None:
            self.engine.process_event({"event_type": "flow", "timestamp": t, "src_ip": BAD, "vlan_zone": "LAN", "dest_ip": NAS, "dest_port": 80, "proto": "TCP",
                                       "flow": {"pkts_toserver": 6, "pkts_toclient": 5, "bytes_toserver": 700, "bytes_toclient": 5 * 52 + content}})

        t = time.time() - 9 * DAY
        for i in range(60):  # two and a half ordinary days
            self.engine.process_event({"event_type": "flow", "timestamp": t + 3600 * i, "src_ip": PC, "dest_ip": WEB, "dest_port": 443, "proto": "TCP",
                                       "flow": {"pkts_toserver": 6, "pkts_toclient": 5, "bytes_toserver": 700, "bytes_toclient": 5000}})
        t += 61 * 3600
        alert(t)
        scan(t)
        alert(t + 30)
        self.assertEqual(self.calls, [])
        alert(t + 40, "TCP")  # an alert of a connection is one kind; the scan proves nothing yet
        scan(t + 100)
        self.assertEqual(self.calls, [])
        visit(t + 150, 100)  # as large as repeated first answers
        scan(t + 200)
        self.assertEqual(self.calls, [])
        visit(t + 300, 5000)  # the scanner really was here
        scan(t + 400)
        self.assertIn(BAD, {c["ip"] for c in self.calls})

    def test_an_alert_about_an_answer_over_udp_counts(self) -> None:
        for more, proven in (({}, False), ({"flow": {"src_ip": BAD}}, False), ({"direction": "to_server"}, False), ({"flow": {"src_ip": NAS}}, True),
                             ({"direction": "to_client"}, True), ({"src_ip": NAS, "dest_ip": BAD}, True)):
            found = self.engine.detectors.process_event({
                "event_type": "alert", "timestamp": 1e9, "src_ip": BAD, "dest_ip": NAS, "dest_port": 5000, "proto": "UDP",
                "alert": {"severity": 1, "signature_id": 7, "signature": "x"}, **more})
            self.assertEqual([f.evidence.get("unconfirmed") is not True for f in found if f.detector == "ids_alert"], [proven], more)

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.calls: list[dict] = []
        self.engine = self.build()

    def build(self, mode: str = "enforce") -> HeuristicEngine:
        zones = ZoneMap.from_config({"zones": [{"name": "LAN", "mode": "enforce", "networks": ["10.9.0.0/24"]}]})
        det = HeuristicDetectors(zone_map=zones, configured_dns_ips={"10.9.0.1"})
        db = TelemetryDB(Path(self.tmp.name) / "k.db")
        self.addCleanup(db.close)
        eng = HeuristicEngine(
            detectors=det, db=db, clock=lambda: self.clock,
            responder=GraduatedResponder(zone_modes={"LAN": "enforce"}, global_mode=mode,
                                         enforcer_sender=lambda p: self.calls.append(p) or {"ok": True}))
        return eng

    clock = 1000.0

    def bans(self) -> list[str]:
        return [c["ip"] for c in self.calls if c["action"] == "ban"]

    def learn(self) -> float:
        start = time.time() - 3 * DAY
        for hour in range(49):
            self.engine.process_event(self.event(start + hour * 3600))
        return start + 48 * 3600

    @staticmethod
    def event(ts, dst=WEB, **kw) -> dict:
        return {"event_type": "flow", "timestamp": ts, "src_ip": PC, "dest_ip": dst, "dest_port": 443, "proto": "TCP",
                "flow": {"bytes_toserver": 500, "bytes_toclient": 5000, "pkts_toclient": 6, "age": 2}, **kw}

    def items(self) -> list[dict]:
        return query_db.query_events(self.engine.db.db_path)["items"]

    def test_ordinary_regular_traffic_never_blocks_and_never_alerts(self) -> None:
        t = self.learn()
        before = len(self.items())
        for i in range(2000):
            self.engine.process_event(self.event(t + i * 60))
        self.assertEqual((self.bans(), len(self.items())), ([], before))

    def test_beacon_alone_alerts_and_an_antivirus_match_confirms_it(self) -> None:
        t = self.learn()
        for i in range(60):
            self.engine.process_event(self.event(t + i * 300, dst=BAD))
        rows = [r for r in self.items() if r["dst_ip"] == BAD]
        self.assertEqual((len(rows), rows[0]["action"], self.bans()), (1, "alert", []))
        self.assertGreater(rows[0]["repeats"], 10)
        self.assertIn("second kind", rows[0]["block_held"])
        av = {"event_type": "av", "timestamp": t + 60 * 300, "src_ip": BAD, "dest_ip": PC,
              "av": {"stage": "sha256", "signature": "SHA256.test", "score": 100, "sha256": "ab" * 32}}
        self.engine.process_event(av)
        self.assertEqual(self.bans(), [BAD])
        row = self.items()[0]
        self.assertEqual((row["src_ip"], row["dst_ip"], row["incident"]), (PC, BAD, rows[0]["incident"]))

    def test_a_policy_alert_of_clamav_confirms_nothing(self) -> None:
        t = self.learn()
        for i in range(60):
            self.engine.process_event(self.event(t + i * 300, dst=BAD))
        for signature, banned in (("Heuristics.Encrypted.PDF", []), ("PUA.Win.Packer.Upx-1", []), ("Test.Signature", [BAD])):
            self.engine.process_event({"event_type": "av", "timestamp": t + 60 * 300, "src_ip": BAD, "dest_ip": PC,
                                       "av": {"stage": "clamav", "signature": signature, "score": 100, "sha256": "ab" * 32}})
            self.assertEqual(self.bans(), banned, signature)

    def test_monitor_mode_never_calls_the_enforcer(self) -> None:
        self.engine = self.build("monitor")
        self.test_state = self.learn()
        for i in range(60):
            self.engine.process_event(self.event(self.test_state + i * 300, dst=BAD))
        self.engine.process_event({"event_type": "alert", "timestamp": self.test_state + 60 * 300, "src_ip": PC,
                                   "dest_ip": BAD, "dest_port": 443, "proto": "TCP",
                                   "alert": {"severity": 1, "signature_id": 9, "signature": "test"}})
        self.assertEqual(self.calls, [])
        self.assertTrue(self.items()[0]["action"].startswith("monitor_would_ban"))

    def test_only_severe_intrusion_rules_and_high_dpi_risk_are_taken_up(self) -> None:
        t = self.learn()
        base = {"src_ip": PC, "dest_ip": BAD, "dest_port": 443, "proto": "TCP", "timestamp": t}
        before = len(self.items())
        for ev in ({"event_type": "alert", "alert": {"severity": 2, "signature_id": 5}},
                   {"event_type": "dpi", "ndpi_risk_score": 100.0, "dpi": {"action": "alert"}}):
            self.engine.process_event({**base, **ev})
        self.assertEqual(len(self.items()), before)
        self.engine.process_event({**base, "event_type": "dpi", "ndpi_risk_score": 160.0, "dpi": {"action": "alert"}})
        self.engine.process_event({**base, "event_type": "alert", "alert": {"severity": 1, "signature_id": 5}})
        self.assertEqual([r["detector"] for r in self.items()[:2]], ["ids_alert", "dpi_verdict"])

    def test_restart_keeps_counts_and_does_not_repeat_the_news(self) -> None:
        t = self.learn()
        for i in range(30):
            self.engine.process_event(self.event(t + i * 300, dst=BAD))
        n = len(self.items())
        again = self.build()
        v = again.incidents.judge(finding(ts=t + 30 * 300, about=f"{BAD}|443"))
        self.assertEqual((v.news, v.row), ("repeat", self.items()[0]["id"]))
        self.assertEqual(len(self.items()), n)

    def test_false_alarm_mark_is_narrow_and_can_be_taken_back(self) -> None:
        self.engine.db.insert_finding(finding(ts=NOW - 30 * DAY))
        row = self.items()[0]["id"]
        self.assertTrue(false_alarms.mark(self.engine.db.db_path, row, True)["ok"])
        self.engine.read_marks()
        judge = self.engine.incidents.judge
        self.assertEqual((judge(finding()).news, judge(finding()).row), ("repeat", row))
        self.assertEqual(judge(finding(dst="203.0.113.67")).news, "incident")
        self.assertNotEqual(judge(finding(src=NAS)).news, "repeat")
        self.assertNotEqual(judge(finding("exfil_asymmetry", "upload")).news, "repeat")
        false_alarms.mark(self.engine.db.db_path, row, False)
        self.engine.read_marks()
        self.assertEqual(self.engine.incidents.marks.marks, {})

    def test_a_false_alarm_mark_does_not_cover_a_much_wider_spread(self) -> None:
        def spread(n: int, after: float = 0.0) -> Finding:
            return finding("lateral_recon", "lateral_movement", ts=NOW + after, new_targets=n, about="")

        judge = self.engine.incidents.judge

        def record(f: Finding):
            v = judge(f)
            if v.news != "repeat":
                self.engine.incidents.stored(f, self.engine.db.insert_finding(f, incident=v.incident))
            return v

        record(spread(4))
        row = self.items()[0]["id"]
        false_alarms.mark(self.engine.db.db_path, row, True)
        self.engine.read_marks()
        for n in (4, 6, 8):
            v = record(spread(n, 60.0 * n))
            self.assertEqual((v.news, v.row), ("repeat", row))
        v = record(spread(9, 600))
        self.assertEqual(v.news, "escalation")  # told, although it is the same incident
        wider = self.items()[0]["id"]
        self.assertNotEqual(wider, row)
        for n in (10, 60, 4):  # told once
            self.assertEqual((record(spread(n, 700)).news), "repeat")
        self.assertEqual(judge(spread(60, 701)).row, wider)
        false_alarms.mark(self.engine.db.db_path, wider, True)
        self.engine.read_marks()
        self.assertEqual(judge(spread(18, 800)).hold, "marked as a false alarm")
        self.assertEqual(judge(spread(4, 6 * DAY)).hold, "marked as a false alarm")
        self.assertNotEqual(judge(spread(19, 6.1 * DAY)).hold, "marked as a false alarm")

    def test_marks_and_reports_survive_a_restart(self) -> None:
        f = finding("lateral_recon", "lateral_movement", new_targets=4, about="")
        self.engine.db.insert_finding(f)
        false_alarms.mark(self.engine.db.db_path, self.items()[0]["id"], True)
        again = self.build()
        self.assertEqual(again.incidents.judge(f).hold, "marked as a false alarm")
        f.evidence["new_targets"] = 9
        self.assertEqual(again.incidents.judge(f).news, "incident")

    def test_database_of_1_4_0_is_upgraded(self) -> None:
        import sqlite3

        path = Path(self.tmp.name) / "old.db"
        db = TelemetryDB(path)
        db.insert_finding(finding())
        db.close()
        conn = sqlite3.connect(path)
        for c in ("incident", "repeats", "last_ts"):
            conn.execute(f"ALTER TABLE findings DROP COLUMN {c}")
        conn.commit()
        conn.close()
        self.assertEqual(query_db.query_events(path)["items"][0]["repeats"], 1)  # read before the upgrade
        db = TelemetryDB(path)
        self.addCleanup(db.close)
        self.assertEqual(len(db.recent_findings(NOW - DAY)), 1)

    def test_protected_addresses(self) -> None:
        conf = Path(self.tmp.name) / "resolv.conf"
        conf.write_text("# x\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nsearch lan\n", encoding="utf-8")
        check = protected_addresses({"dns_resolver_ip": "10.9.0.1"}, conf)
        self.assertEqual([check(x) for x in ("192.0.2.53", "10.9.0.1", "fe80::1", BAD, "", "x")],
                         [True, True, True, False, False, False])

    def test_a_tunnelled_canary_flow_is_marked(self) -> None:
        det = self.engine.detectors
        out = det.process_event({**self.event(NOW, dst=NAS, dest_port=31337), "pkt_src": "gre tunnel"})
        canary = [f for f in out if f.detector == "deception_canary"]
        self.assertTrue(canary and canary[0].evidence.get("tunnelled") is True)
        out = det.process_event(self.event(NOW, dst=NAS, dest_port=31337))
        canary = [f for f in out if f.detector == "deception_canary"]
        self.assertTrue(canary and "tunnelled" not in canary[0].evidence)

    def test_a_decoy_port_on_the_internet_is_not_a_decoy(self) -> None:
        det = self.engine.detectors
        out = det.process_event(self.event(NOW, dst="9.9.9.9", dest_port=31337))
        self.assertFalse([f for f in out if f.detector == "deception_canary"])
        out = det.process_event(self.event(NOW, dst=NAS, dest_port=31337))
        self.assertTrue([f for f in out if f.detector == "deception_canary"])


class TestAntivirusTellsTheEngine(unittest.TestCase):
    def run_scan(self, engine_up: bool) -> tuple[list[dict], list[dict]]:
        from scanner import FilestoreWatcher, ScanVerdict

        class Scanner:
            def scan_bytes(self, _data, **_kw):
                return ScanVerdict(malicious=True, stage="clamav", signature="Test", score=100, sha256="cd" * 32,
                                   details={})

        verdicts: list[dict] = []
        enforcer: list[dict] = []
        with tempfile.TemporaryDirectory() as tmp:
            spool = Path(tmp) / "f"
            spool.write_bytes(b"x")
            Path(f"{spool}.meta").write_text(json.dumps({"src_ip": BAD, "dst_ip": PC}), encoding="utf-8")
            FilestoreWatcher(filestore_dir=tmp, scanner=Scanner(), enforcer_sender=enforcer.append,
                             verdict_sender=lambda e: verdicts.append(e) or engine_up).scan_once()
        return verdicts, enforcer

    def test_engine_decides_when_it_runs(self) -> None:
        verdicts, enforcer = self.run_scan(True)
        self.assertEqual((verdicts[0]["event_type"], verdicts[0]["av"]["stage"]), ("av", "clamav"))
        self.assertEqual([c["action"] for c in enforcer], ["kill_state"])

    def test_direct_ban_when_the_engine_is_off(self) -> None:
        self.assertEqual([c["action"] for c in self.run_scan(False)[1]], ["kill_state", "ban"])


if __name__ == "__main__":
    unittest.main()
