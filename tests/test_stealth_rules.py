"""Rules that watch new contacts for days: slow, moving and spread-out behaviour.

Offline tests: no sockets, no services, no attack traffic. Public addresses are documentation ranges.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import random
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-heuristics"))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from detectors import HeuristicDetectors  # noqa: E402
from engine import _atomic_write_text  # noqa: E402
from flow_rules import FlowRules  # noqa: E402
from flow_sim import FlowSim  # noqa: E402
from incidents import SOURCES, Incidents  # noqa: E402
from stealth_rules import StealthRules  # noqa: E402
from quiet_sim import QuietCase  # noqa: E402
from zero_day_sim import Case  # noqa: E402

CAM, PC, NAS, BAD, USUAL = "10.9.0.7", "10.9.0.5", "10.9.0.9", "203.0.113.66", "198.51.100.7"
HOUR, DAY = 3600.0, 86400.0


def flow(ts, dst=BAD, src=CAM, port=443, up=500, down=2000, pkts_in=6, proto="TCP", age=0, **kw):
    return {"src_ip": src, "dst_ip": dst, "dst_port": port, "ts": ts, "event_type": "flow", "proto": proto, "app_proto": "",
            "bytes_out": up, "bytes_in": down, "pkts_in": pkts_in, "age": age, "dns_query": "", **kw}


def query(ts, name, src=CAM):
    return {**flow(ts, dst="10.9.0.1", src=src, port=53), "event_type": "dns", "dns_query": name, "dns_type": "query"}


class Pair:
    """Both rule sets, as the detectors run them, after some ordinary days."""

    def __init__(self, days=5, folder=None):
        self.folder = folder
        self.start()
        self.t = 1000.0
        for i in range(int(days * 24 * 4)):  # every 15 minutes
            self.t += 900
            for src in (CAM, PC, NAS):
                self.see(flow(self.t, USUAL, src))

    def start(self):
        path = self.folder and self.folder / "flow-rules.json"
        self.rules = FlowRules(lambda ip: ip.startswith("10."), state_path=path)
        self.stealth = StealthRules(self.rules, state_path=path and path.with_name("stealth-rules.json"))

    def save(self):
        self.rules.save(_atomic_write_text)  # saves both

    def see(self, *flows):
        """What only the watching rules report."""
        out = set()
        for f in sorted(flows, key=lambda x: x["ts"]):
            self.rules.observe(f)
            out |= {x["evidence"]["behaviour"] for x in self.stealth.observe(f)}
        return out

    def busy(self, src=PC, per_day=40, days=4):
        """The device meets many new addresses every day, as a computer with a browser does."""
        rng = random.Random(1)
        for i in range(days * per_day):
            self.t += DAY / per_day
            self.see(flow(self.t, f"2001:db8:9::{i:x}", src, up=rng.lognormvariate(8, 1.2)), flow(self.t, USUAL, NAS))


def ordinary(p, hours, src=PC):
    return [flow(p.t + i * 900, USUAL, src) for i in range(int(hours * 4))]


def morning(**kw):
    """Two hours into a day, so that what a test does within a day is counted as one."""
    p = Pair(**kw)
    during(p, 2)
    return p


def during(p, hours, *flows):
    """These flows among the ordinary ones of all devices, without which the clock of the rules stands still."""
    got = p.see(*flows, *(f for src in (CAM, PC, NAS) for f in ordinary(p, hours, src)))
    p.t += hours * HOUR
    return got


class TestStealthRules(unittest.TestCase):
    def setUp(self) -> None:
        self.p = Pair()

    def test_a_beacon_every_four_hours_is_found_on_a_busy_device(self) -> None:
        self.p.busy()
        t = self.p.t
        calls = [flow(t + i * 4 * HOUR, src=PC, up=500 + i % 3 * 20) for i in range(1, 10)]
        self.assertIn("beacon", self.p.see(*calls, *ordinary(self.p, 48)))

    def test_visits_of_all_sizes_at_human_times_are_no_beacon(self) -> None:
        self.p.busy()
        rng, t = random.Random(3), self.p.t
        visits = [flow(t + d * DAY + rng.uniform(9, 18) * HOUR, src=PC, up=rng.lognormvariate(8, 1.2)) for d in range(3) for _ in range(6)]
        self.assertEqual(self.p.see(*visits, *ordinary(self.p, 72)), set())

    def test_an_address_several_devices_use_is_a_service(self) -> None:
        for src in (CAM, PC, NAS):
            self.p.see(flow(self.p.t, src=src))
        self.assertEqual(self.p.see(*(flow(self.p.t + i * 2 * HOUR) for i in range(1, 20)), *ordinary(self.p, 40)), set())

    def test_even_calls_to_changing_addresses(self) -> None:
        self.p.busy()
        t = self.p.t
        calls = [flow(t + i * HOUR, f"2001:db8:5::{i:x}", PC, up=812) for i in range(1, 20)]
        self.assertIn("moving_beacon", self.p.see(*calls, *ordinary(self.p, 20)))
        rng, other = random.Random(5), Pair()
        other.busy()
        uneven = [flow(other.t + rng.uniform(0, 20 * HOUR), f"2001:db8:5::{i:x}", PC, up=812) for i in range(1, 20)]
        self.assertNotIn("moving_beacon", other.see(*uneven, *ordinary(other, 20)))

    def test_a_settled_device_that_returns_to_a_new_address(self) -> None:
        t = self.p.t
        self.assertEqual(self.p.see(flow(t + 60), flow(t + 120)), set())
        self.assertIn("settled_contact", self.p.see(flow(t + 2 * HOUR), flow(t + 5 * HOUR)))

    def test_many_new_addresses_count_against_the_devices_own_days(self) -> None:
        new = [f"2001:db8:7::{i:x}" for i in range(5)]
        t = self.p.t + 60
        self.assertIn("new_out", self.p.see(*(flow(t + i, d) for i, d in enumerate(new))))
        self.assertIn("new_failed", self.p.see(*(flow(t + 99 + i, d + "1", port=23, pkts_in=0, down=0) for i, d in enumerate(new))))
        self.assertIn("new_in", self.p.see(*(flow(t + 199 + i, f"10.9.0.{50 + i}", port=445) for i in range(5))))
        self.p.busy()
        t = self.p.t + 60
        self.assertEqual(self.p.see(*(flow(t + i, f"2001:db8:8::{i:x}", PC) for i in range(30))), set())

    def test_connection_back_to_an_address_that_called_in(self) -> None:
        t = self.p.t
        inbound = flow(t, NAS, BAD, 80)
        self.assertIn("connect_back", self.p.see(inbound, flow(t + 30, BAD, NAS, 4444)))
        self.assertNotIn("connect_back", self.p.see(flow(t + 60, NAS, "203.0.113.67", 443), flow(t + 90, "203.0.113.67", NAS, 443)))
        self.assertNotIn("connect_back", self.p.see(flow(t + 99, NAS, "203.0.113.68", 80, pkts_in=0, down=0), flow(t + 120, "203.0.113.68", NAS, 4444)))

    def test_connection_to_an_address_whose_packet_was_not_answered(self) -> None:
        def knock(wait, to=NAS, port=4444, by=("TCP", 80), **kw):
            p = Pair()
            return p.see(flow(p.t, to, BAD, by[1], pkts_in=0, down=0, proto=by[0]), flow(p.t + wait, BAD, NAS, port, **kw))
        self.assertIn("knock_back", knock(9))
        self.assertIn("knock_back", knock(1809, age=1800))  # told when the connection has ended
        self.assertIn("knock_back", knock(9, by=("UDP", 69)))
        self.assertNotIn("knock_back", knock(9, by=("UDP", 6881)))
        self.assertNotIn("knock_back", knock(9, by=("ICMP", 0)))
        self.assertNotIn("knock_back", knock(600))
        self.assertNotIn("knock_back", knock(9, to=PC))
        self.assertIn("knock_back", knock(9, port=25))
        self.assertIn("knock_back", knock(9, port=53))
        self.assertNotIn("knock_back", knock(9, port=53, proto="UDP"))
        server = Pair()
        server.see(flow(server.t, "203.0.113.80", NAS, 25), flow(server.t, BAD, NAS, 53))  # its mail partner, its name server
        during(server, 30)
        t = server.t
        self.assertNotIn("knock_back", server.see(flow(t, NAS, BAD, 80, pkts_in=0, down=0), flow(t + 5, BAD, NAS, 53), flow(t + 9, BAD, NAS, 25)))
        self.assertNotIn("knock_back", knock(9, app_proto="bittorrent"))

    def test_a_ping_to_a_new_address_and_then_a_connection_to_it(self) -> None:
        def ping(wait=12, port=4444, size=84, dst=BAD, **kw):
            p = Pair()
            return p.see(flow(p.t, dst, port=0, proto="ICMP", up=size, down=size, pkts_in=1), flow(p.t + wait, dst, port=port, **kw))
        self.assertIn("ping_first", ping())
        self.assertIn("ping_first", ping(3612, age=3600))
        self.assertNotIn("ping_first", ping(300))
        self.assertNotIn("ping_first", ping(proto="UDP"))
        self.assertNotIn("ping_first", ping(dst=USUAL))
        self.assertNotIn("ping_first", ping(port=443))  # used by every device here

    def test_pings_that_watch_a_line_are_no_beacon(self) -> None:
        def pings(size):
            p = Pair()
            found = set()
            for i in range(1, 400):
                f = flow(p.t + i * 300, port=0, proto="ICMP", up=size, down=size, pkts_in=1)
                found |= {x["evidence"]["behaviour"] for x in p.rules.observe(f) + p.stealth.observe(f)}
            return found
        self.assertEqual(pings(84), set())
        self.assertIn("beacon", pings(900))  # carries something

    def test_a_lookup_that_wakes_a_device_which_is_no_name_server(self) -> None:
        def ask(p, ts, **kw):
            return flow(ts, NAS, PC, 53, up=90, proto="UDP", **{"down": 0, "pkts_in": 0, **kw})
        def wake(*before, wait=5, port=4444, **kw):
            p = Pair()
            p.t += 7200
            return during(p, 1, *(f(p) for f in before), ask(p, p.t), flow(p.t + wait, BAD, NAS, port, **kw))
        self.assertIn("lookup_wake", wake())
        self.assertIn("lookup_wake", wake(port=53))
        self.assertIn("lookup_wake", wake(port=53, proto="UDP"))
        self.assertNotIn("lookup_wake", wake(wait=60))
        self.assertNotIn("lookup_wake", wake(lambda p: ask(p, p.t - 900, down=200, pkts_in=1)))  # it is a name server
        self.assertNotIn("lookup_wake", wake(lambda p: ask(p, p.t - 90)))  # someone keeps asking
        self.assertNotIn("lookup_wake", (p := Pair()).see(ask(p, p.t), flow(p.t + 5, USUAL, NAS)))

    def test_records_in_the_order_in_which_suricata_writes_them(self) -> None:
        """Records of real connections between network namespaces, by Suricata 7.0.3 with its default time limits: twice a name
        lookup, a ping and an unanswered packet, each followed by a connection, first of 2 seconds and then of 90. Their
        records come after those of the short connections, and by the time of the record a long one seems to begin too early."""
        path = REPO_ROOT / "tests" / "data" / "suricata-flow-order.jsonl"
        records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        found = []
        middle = sorted(r["flow"]["start"] for r in records)[len(records) // 2]
        for part in (records, [r for r in records if r["flow"]["start"] > middle]):
            d = HeuristicDetectors()
            seconds = datetime.fromisoformat(records[0]["flow"]["start"]).timestamp() - 5 * DAY
            for i in range(5 * 96):  # five ordinary days
                for src in ("10.9.2.9", "10.9.1.5", "10.9.1.6"):
                    d.process_event({"event_type": "flow", "timestamp": seconds + i * 900 - 1000, "src_ip": src, "dest_ip": USUAL, "dest_port": 443,
                                     "proto": "TCP", "flow": {"pkts_toclient": 6, "bytes_toserver": 500, "bytes_toclient": 2000, "age": 0}})
            found.append({(f.evidence["behaviour"], f.src_ip, f.dst_ip, f.dst_port) for r in part for f in d.process_event(r)})
        first, long_only = found
        self.assertLessEqual({("lookup_wake", "10.9.2.9", BAD, 4444), ("ping_first", "10.9.2.9", "203.0.113.67", 4445),
                              ("knock_back", "10.9.2.9", BAD, 4446), ("knock_back", "10.9.2.9", BAD, 4452)}, first)
        self.assertLessEqual({("lookup_wake", "10.9.2.9", BAD, 4450), ("knock_back", "10.9.2.9", BAD, 4452)}, long_only)

    def test_what_woke_a_device_is_recorded_after_its_call(self) -> None:
        def late(before, after, wait=5):
            p = Pair()
            p.t += 7200
            call = {**flow(p.t + 20, BAD, NAS, **{"port": 4444, **after}), "begun": p.t + wait}
            return p.see(call, {**flow(p.t + 31, **before), "begun": p.t})
        asked = {"dst": NAS, "src": PC, "port": 53, "proto": "UDP", "pkts_in": 0, "down": 0}
        knock = {"dst": NAS, "src": BAD, "port": 80, "pkts_in": 0, "down": 0}
        ping = {"dst": BAD, "src": NAS, "port": 0, "proto": "ICMP", "up": 84, "down": 84, "pkts_in": 1}
        for name, before, limit in (("lookup_wake", asked, 10), ("knock_back", knock, 60), ("ping_first", ping, 60)):
            self.assertIn(name, late(before, {}))
            self.assertNotIn(name, late(before, {}, wait=limit), "too late")
            self.assertNotIn(name, late(before, {}, wait=-1), "the call came first")
        self.assertNotIn("knock_back", late(knock, {"app_proto": "bittorrent"}))
        held = {"dst": NAS, "src": BAD, "port": 80}  # the first connection stays open while the second is in use
        self.assertIn("connect_back", late(held, {}))
        self.assertNotIn("connect_back", late(held, {}, wait=-1))
        self.assertNotIn("connect_back", late(held, {"port": 80}))
        self.assertNotIn("lookup_wake", late({**asked, "pkts_in": 1, "down": 90}, {}), "a name server")

    def test_upload_over_many_addresses_or_many_hours(self) -> None:
        self.p.busy()
        t = self.p.t
        parts = [flow(t + i * 600, f"2001:db8:6::{i:x}", PC, up=3_000_000, down=9000) for i in range(8)]
        self.assertIn("spread_upload", self.p.see(*parts))
        self.assertIn("upload", self.p.see(*(flow(t + 2 * HOUR + i * 1500, src=PC, up=250_000 + i * 9000, down=900) for i in range(12))))
        shared = Pair()
        shared.busy()
        self.assertNotIn("spread_upload", shared.see(*({**f, "ts": f["ts"] - t + shared.t, "dst_port": 51413} for f in parts)))

    def test_in_an_office_a_provider_several_devices_meet_is_a_service(self) -> None:
        def office(neighbours):
            p, rng = Pair(), random.Random(6)
            for i in range(60):
                p.see(flow(p.t + i, USUAL, f"10.9.1.{i}"))
            p.busy()
            p.see(*(flow(p.t + i, f"2001:db8:3::{i:x}", f"10.9.1.{i}") for i in range(neighbours)), *(
                flow(p.t + 60 + i, USUAL, f"10.9.1.{i}") for i in range(60)))
            t = p.t
            beacon = p.see(*(flow(t + i * 4 * HOUR, "2001:db8:3::99", PC) for i in range(1, 10)), *ordinary(p, 40))
            files = p.see(*(flow(t + 2 * DAY + i * 600, f"2001:db8:3::a{i:x}", PC, up=9_000_000 + rng.randrange(9999), down=9000) for i in range(8)))
            return beacon | files
        self.assertEqual(office(0), {"beacon", "spread_upload"})
        self.assertEqual(office(5), set())

    def test_slow_names_below_a_new_domain(self) -> None:
        rng, t = random.Random(2), self.p.t
        def ask(zone, n, length=30, start=t):
            return self.p.see(*(query(start + i * 1200, "".join(rng.choices("abcdef234", k=length)) + "." + zone) for i in range(n)))
        self.assertEqual(ask("short.test", 40, 9), set())
        self.assertEqual(ask("few.test", 12), set())
        self.assertEqual(ask("slow.test", 40), {"dns_volume"})
        self.assertEqual(ask("slow.co.uk", 40, start=self.p.t + 2 * DAY), {"dns_volume"})

    def test_new_ways_into_local_devices_count_against_the_devices_own_days(self) -> None:
        def reach(p, n, port=22):
            return during(p, 20, *(flow(p.t + i * 3 * HOUR, f"10.9.0.{50 + i}", PC, port) for i in range(n)))
        self.assertNotIn("new_admin", reach(morning(), 3))
        for port in (22, 2323, 7547, 8291, 37215):
            self.assertIn("new_admin", reach(morning(), 5, port), port)
        self.assertNotIn("new_admin", reach(morning(), 5, 8080))
        admin = morning()  # someone who looks after other devices meets some every day
        for day in range(4):
            during(admin, 24, *(flow(admin.t + i * HOUR, f"10.9.{day + 1}.{i}", PC, 22) for i in range(3)))
        self.assertNotIn("new_admin", reach(admin, 5))

    def test_passwords_tried_slowly(self) -> None:
        def logins(p, n=40, up=1800, down=2400, dst=NAS):
            return during(p, 20, *(flow(p.t + i * 1500, dst, PC, 22, up=up, down=down, age=2) for i in range(n)))
        self.assertIn("slow_logins", logins(morning()))
        self.assertNotIn("slow_logins", logins(morning(), up=90_000, down=400_000))  # real sessions
        self.assertNotIn("slow_logins", logins(morning(), dst=USUAL))
        habit = morning()  # a program that copies files like this every day
        for _ in range(8):
            logins(habit)
            during(habit, 4)
        self.assertNotIn("slow_logins", logins(habit, 47))

    def test_slow_calls_for_a_server_that_is_gone(self) -> None:
        def calls(gaps, hosts=2):
            p = morning()
            t, out = p.t, []
            for i, gap in enumerate(gaps):
                t += gap
                out.append(flow(t, f"203.0.113.{80 + i % hosts}", port=8443, pkts_in=0, down=0))
            return during(p, 20, *out)
        even = [2400 + i % 3 * 60 for i in range(14)]
        self.assertIn("calls_dead_address", calls(even))
        self.assertNotIn("calls_dead_address", calls(even[:10]))
        self.assertNotIn("calls_dead_address", calls(even, hosts=9))
        rng = random.Random(8)
        self.assertNotIn("calls_dead_address", calls([rng.expovariate(1 / 2400) + 60 for _ in range(14)]))

    def test_ports_of_one_device_tried_over_a_day(self) -> None:
        def tries(n, **kw):
            p = morning()
            return during(p, 20, *(flow(p.t + 60 + i * 7000, NAS, PC, 8000 + i, **kw) for i in range(n)))
        self.assertIn("port_scan", tries(9, pkts_in=0, down=0))
        self.assertNotIn("port_scan", tries(7, pkts_in=0, down=0))
        self.assertNotIn("port_scan", tries(9))

    def test_mail_sent_directly_to_many_servers(self) -> None:
        def mail(p, n, start=0):
            return during(p, 24, *(flow(p.t + i * 2 * HOUR, f"2001:db8:25::{start:x}:{i:x}", port=25) for i in range(n)))
        self.assertIn("mail_burst", mail(morning(), 8))
        self.assertNotIn("mail_burst", mail(morning(), 5))
        server = morning()  # it has sent mail for days, only never to so many
        for start in range(1, 4):
            mail(server, 3, start)
        self.assertNotIn("mail_burst", mail(server, 8, 77))

    def test_new_even_calls_to_a_service_in_use(self) -> None:
        cloud = "198.51.100.9"

        def used():  # every device uses it, at no fixed times
            p, rng = morning(), random.Random(9)
            during(p, 48, *(flow(p.t + rng.uniform(0, 47 * HOUR), cloud, src, up=rng.lognormvariate(8, 1.5))
                            for src in (CAM, PC, NAS) for _ in range(30)))
            return p

        def calls(p, src=PC, n=24, gap=lambda i: 1200 + i % 5 * 20, up=lambda i: 700 + i % 4 * 9, dst=cloud):
            t, out = p.t, []
            for i in range(n):
                t += gap(i)
                out.append(flow(t, dst, src, up=up(i)))
            return during(p, 20, *out)
        rng = random.Random(10)
        self.assertIn("service_calls", calls(used()))
        self.assertNotIn("service_calls", calls(used(), n=12))
        self.assertNotIn("service_calls", calls(used(), gap=lambda i: rng.expovariate(1 / 1200) + 5))
        self.assertNotIn("service_calls", calls(used(), up=lambda i: rng.lognormvariate(8, 2)))
        p = used()  # a program that another device runs too
        calls(p, CAM)
        self.assertNotIn("service_calls", calls(p))
        # The usual address of these tests is called evenly by all devices since the first day.
        self.assertNotIn("service_calls", calls(morning(), dst=USUAL))

        def calls_of(p, src=PC, hours=30, asleep=None, up=lambda: 700):
            rng, t, out = random.Random(12), p.t, []
            while (t := t + rng.choice((200, 1200, 6000)) * rng.uniform(.5, 1.5)) < p.t + hours * HOUR:
                if asleep is None or not asleep <= (t - p.t) / HOUR < asleep + 7:
                    out.append(flow(t, cloud, src, up=up() + rng.randrange(20)))
            return out

        def irregular(p, src=PC, hours=30, **kw):
            return during(p, hours, *calls_of(p, src, hours, **kw))
        self.assertIn("service_calls", irregular(used()))
        self.assertNotIn("service_calls", irregular(used(), hours=20))
        self.assertNotIn("service_calls", irregular(used(), hours=40, asleep=12))  # a program that rests when its owner does
        rng = random.Random(13)
        self.assertNotIn("service_calls", irregular(used(), up=lambda: rng.lognormvariate(8, 2)))
        p = used()
        irregular(p, CAM)
        self.assertNotIn("service_calls", irregular(p))
        p = used()  # a new program, started on two devices within two hours
        later = [flow(f["ts"] + 2 * HOUR, cloud, CAM, up=700) for f in calls_of(p)]
        self.assertNotIn("service_calls", during(p, 32, *calls_of(p), *later))

    def test_answers_to_pings_that_are_larger_than_the_pings(self) -> None:
        def ping(src=PC, dst=BAD, count=5, back=None, up=420, down=420, proto="ICMP"):
            p = morning()
            return "ping_answers" in during(p, 1, flow(p.t + 60, dst, src, 0, up, down, count if back is None else back, proto, pkts_out=count))
        for title, kw, told in (
                ("output of a command, asked for from outside", {"src": BAD, "dst": PC, "down": 6000}, True),
                ("a command in the answer", {"down": 900}, True), ("many small answers", {"count": 30, "up": 30 * 84, "down": 30 * 120}, True), ("IPv6", {"down": 900, "proto": "IPV6-ICMP"}, True),
                ("an honest answer", {}, False), ("one from outside", {"src": BAD, "dst": PC}, False),
                ("a server that shortens large answers", {"up": 7000}, False), ("more fragments on the way back", {"up": 9000, "down": 9080}, False),
                ("empty pings filled up by the network card", {"count": 3600, "up": 3600 * 42, "down": 3600 * 60}, False),
                ("with a mark for the virtual network", {"count": 30, "up": 30 * 42, "down": 30 * 64}, False),
                ("two devices answered", {"back": 10, "down": 840}, False),
                ("a small answer more, to hide the large ones", {"back": 6, "down": 7000}, True), ("many of them", {"back": 100, "down": 20000}, True), ("between local devices", {"dst": NAS, "down": 900}, False),
                ("not a ping", {"proto": "UDP", "down": 900}, False)):
            with self.subTest(title):
                self.assertEqual(ping(**kw), told)
        p = morning()  # no count of the packets sent
        self.assertNotIn("ping_answers", p.see(flow(p.t + 60, BAD, PC, 0, 420, 900, 5, "ICMP")))

    def test_several_devices_change_to_an_unknown_name_server(self) -> None:
        def ask(p, dst=BAD, devices=(CAM, PC, NAS), n=12, after=0.0):
            return during(p, 5, *(flow(p.t + after + i * 300, dst, src, 53, up=80, down=200, pkts_in=1, proto="UDP") for src in devices for i in range(n)))
        self.assertIn("new_name_server", ask(morning()))
        p = morning()
        p.stealth.name_servers_from = p.rules.t - 60 * HOUR
        self.assertNotIn("new_name_server", ask(p), "an office that was closed since the update")
        self.assertNotIn("new_name_server", ask(morning(), devices=(CAM, PC)))
        self.assertNotIn("new_name_server", ask(morning(), n=5), "asked in passing")
        for public in ("9.9.9.9", "2606:4700:4700::1111", "2606:4700:4700:0000:0000:0000:0000:1111"):
            self.assertNotIn("new_name_server", ask(morning(), dst=public), "changed on purpose")
        p, guests = morning(), ("10.9.3.1", "10.9.3.2", "10.9.3.3")
        p.see(*(flow(p.t, USUAL, src) for src in guests))
        self.assertNotIn("new_name_server", ask(p, devices=guests), "new devices have changed nothing")
        self.assertFalse(p.stealth.only_looks_up(PC, BAD), "one computer with three addresses")
        p = morning()
        p.rules._may_vouch = lambda device: True
        p.see(flow(p.t, USUAL, "10.9.0.11"))  # a device that looks names up itself, or wants to fill the table
        during(p, 3, *(flow(p.t + i * 3, f"198.18.{i // 2560}.{i // 10 % 256}", "10.9.0.11", 53, up=80, down=200, pkts_in=1, proto="UDP") for i in range(2600)))
        self.assertLessEqual(len(p.stealth.name_servers), 16)
        self.assertIn("new_name_server", ask(p, devices=(CAM, NAS, PC)))
        p = morning()
        ask(p, devices=(CAM,))
        during(p, 26)
        self.assertNotIn("new_name_server", ask(p), "in use here for a day")
        self.assertTrue(p.stealth.only_looks_up(PC, BAD))
        self.assertFalse(p.stealth.only_looks_up(PC, USUAL))
        during(p, 1, *(flow(p.t + i * 4, BAD, PC, 53, up=4000, down=300, pkts_in=1, proto="UDP") for i in range(200)))
        self.assertFalse(p.stealth.only_looks_up(PC, BAD), "far more than lookups")
        self.assertTrue(p.stealth.only_looks_up(CAM, BAD))
        during(p, 9)
        self.assertTrue(p.stealth.only_looks_up(PC, BAD))
        with tempfile.TemporaryDirectory() as tmp:
            p = morning(folder=Path(tmp))
            ask(p, devices=(CAM, PC))
            p.save()
            with self.assertNoLogs("karamazov-heuristics.stealth_rules", "WARNING"):
                p.start()
            self.assertIn("new_name_server", ask(p, devices=(NAS,)))
            p.save()
            path = Path(tmp) / "stealth-rules.json"
            self.assertNotIn(BAD, path.read_text())
            st = json.loads(path.read_text())
            del st["name_servers"], st["name_servers_from"]  # the state of 2.2
            path.write_text(json.dumps(st))
            p.start()
            self.assertNotIn("new_name_server", ask(p), "after an update every name server would be new")

    def test_the_model_does_not_judge_lookups_at_a_shared_name_server(self) -> None:
        d = HeuristicDetectors()
        alert = {"src_ip": PC, "vlan_zone": "", "dst_ip": BAD, "dst_port": 53, "mitre_id": "T1048", "score": 70, "summary": "x",
                 "evidence": {"behaviour": "transfer"}}

        class Model:
            counts: dict = {}

            def observe(self, f):
                return [alert]
        d.adaptive = Model()
        event = {"dst_ip": BAD, "src_ip": PC, "ts": 5e5}
        d._mk_finding = lambda f, **kw: kw["evidence"]["behaviour"]
        self.assertEqual(d._detect_adaptive({**event, "proto": "UDP"}), ["transfer"])
        d.stealth_rules.name_servers.put(d.flow_rules._id(BAD), (0.0, ["a", "b", "c"]))
        self.assertEqual(d._detect_adaptive({**event, "proto": "UDP"}), [])
        alert["dst_port"] = 443
        self.assertEqual(d._detect_adaptive({**event, "proto": "UDP"}), ["transfer"])

    def test_the_model_knows_when_the_internet_connection_was_down(self) -> None:
        d = HeuristicDetectors()
        alert = {"src_ip": PC, "vlan_zone": "", "dst_ip": "", "dst_port": 0, "mitre_id": "T1046", "score": 60, "summary": "x",
                 "evidence": {"behaviour": "unanswered", "signals": ["unanswered"]}}

        class Model:
            counts: dict = {}

            def observe(self, f):
                return [alert]
        d.adaptive = Model()
        d._mk_finding = lambda f, **kw: "offline" in kw["evidence"]
        event = {"dst_ip": BAD, "src_ip": PC, "ts": 5e5, "proto": "TCP"}
        self.assertEqual(d._detect_adaptive(event), [False])
        d.flow_rules._back_online()
        self.assertEqual(d._detect_adaptive(event), [True])
        alert["evidence"]["signals"] = ["local_unanswered"]
        self.assertEqual(d._detect_adaptive(event), [False], "an outage outside does not explain trouble inside")
        alert["evidence"]["signals"] = []
        d.flow_rules.t += 7201
        self.assertEqual(d._detect_adaptive(event), [False])

    def test_much_more_sent_to_services_in_use(self) -> None:
        def send(p, total, src=PC):
            got = during(p, 4, *(flow(p.t + i * 600, USUAL, src, up=total // 10, down=9000) for i in range(10)))
            during(p, 20)
            return got
        self.assertIn("service_upload", send(morning(), 900_000_000))
        self.assertNotIn("service_upload", send(morning(), 300_000_000))
        copy = morning()  # a copy every day
        for _ in range(8):
            send(copy, 800_000_000)
        self.assertNotIn("service_upload", send(copy, 2_000_000_000))
        office = morning()  # where another device sends as much on some days
        office.see(*(flow(office.t + i, USUAL, f"10.9.1.{i}") for i in range(60)))
        send(office, 4_000_000_000, NAS)
        self.assertNotIn("service_upload", send(office, 900_000_000))
        self.assertIn("service_upload", send(office, 9_000_000_000))

    def test_the_new_counts_survive_a_restart_and_the_state_of_2_0_loads(self) -> None:
        def logins(p, n):
            return during(p, 5, *(flow(p.t + i * 900 + 60, NAS, PC, 22, up=1800, down=2400, age=2) for i in range(n)))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stealth-rules.json"
            p = morning(folder=Path(tmp))
            self.assertEqual(logins(p, 15), set())
            p.save()
            regulars = dict(p.stealth.regulars)
            with self.assertNoLogs("karamazov-heuristics.stealth_rules", "WARNING"):
                p.start()
            self.assertTrue(regulars)
            self.assertEqual(regulars.keys(), p.stealth.regulars.keys())
            self.assertIn("slow_logins", logins(p, 15))
            p.save()
            st = json.loads(path.read_text())
            del st["regulars"], st["regulars_from"]
            for device in st["devices"]:
                del device[5]
                del device[3]["admin"]
                device[4] = [day[:3] for day in device[4]]
            path.write_text(json.dumps(st))
            with self.assertNoLogs("karamazov-heuristics.stealth_rules", "WARNING"):
                p.start()
            self.assertEqual(len(p.stealth.devices), 3)
            self.assertEqual(logins(p, 20) | logins(p, 20), set())  # the busiest day is not known yet
            self.assertIn("new_out", p.see(*(flow(p.t + i, f"2001:db8:7::{i:x}", PC) for i in range(5))))

    def test_nothing_is_reported_while_the_network_is_learned(self) -> None:
        p = Pair(days=0.5)
        found = p.see(*(flow(p.t + i * 1800) for i in range(20)), *(flow(p.t + i, f"2001:db8:7::{i:x}") for i in range(20)))
        self.assertEqual(found, set())

    def test_state_survives_a_restart_and_damage_means_starting_over(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Pair(folder=Path(tmp))
            p.busy()
            calls = [flow(p.t + i * 4 * HOUR, src=PC) for i in range(1, 9)]
            p.see(*(flow(p.t, "203.0.113.99", src) for src in (CAM, NAS, PC)))  # a service: watched without visits
            p.see(*calls[:4])
            p.save()
            text = (Path(tmp) / "stealth-rules.json").read_text()
            for secret in (BAD, PC, CAM, USUAL):
                self.assertNotIn(secret, text)
            with self.assertNoLogs("karamazov-heuristics.stealth_rules", "WARNING"):
                p.start()
            self.assertIn("beacon", p.see(*calls[4:]))
            st = json.loads(text)
            for bad in ("", "[]", "{}", text[:-9], json.dumps({**st, "of": "x"}), json.dumps({**st, "users": [[1]]}),
                        json.dumps({**st, "zones": [["a", -1, []]]}), json.dumps({**st, "devices": [["a", 1e99, 0, {}, [], []]]})):
                (Path(tmp) / "stealth-rules.json").write_text(bad)
                with self.assertLogs("karamazov-heuristics.stealth_rules", "WARNING"):
                    p.start()
                self.assertFalse(p.stealth.devices)
                p.see(flow(p.t + 9 * DAY))

    def test_made_up_devices_and_addresses_stay_bounded(self) -> None:
        for i in range(3000):
            self.p.see(flow(self.p.t + i / 100, src=f"10.{i % 200}.{i % 251}.{i % 17}", pkts_in=0, down=0),
                       query(self.p.t + i / 100, f"{'x' * 20}{i}.zone{i}.test"), flow(self.p.t + i / 100, f"2001:db8:4::{i:x}"))
        s = self.p.stealth
        self.assertIn(self.p.rules._id(PC), s.devices)
        self.assertLessEqual(len(s.devices), 3)
        for table in (s.users, s.callers, s.zones, s.spreads, *(t for w in s.devices.values() for t in (w.contacts, w.pools, w.zones, w.dead, w.habits, w.ports)),
                      s.regulars, s.name_servers):
            self.assertLessEqual(len(table), table.cap)
        self.assertLessEqual(max(len(v) for w in s.devices.values() for v in w.today.values()), 256)

    def test_a_record_without_a_valid_address_is_ignored(self) -> None:
        for i in range(60):
            self.p.see(flow(self.p.t + i, USUAL, f"10.9.1.{i}"))
        for i, dst in enumerate(("\0", "not an address", "999.1.1.1", "x" * 5000)):
            self.p.see(flow(self.p.t + 99 + i, dst))  # must not raise

    def test_a_clock_set_back_starts_the_watch_again(self) -> None:
        self.p.busy()
        self.p.see(*(flow(self.p.t + i * 4 * HOUR, src=PC) for i in range(4)))
        back = self.p.t - 30 * DAY
        self.assertIn("beacon", self.p.see(*(flow(back + i * 4 * HOUR, src=PC, dst="203.0.113.70") for i in range(1, 12))))


class TestTogether(unittest.TestCase):
    def test_detectors_report_it_once_and_it_cannot_block_alone(self) -> None:
        det, inc = HeuristicDetectors(), Incidents()
        t, told = 1_750_000_000.0, []
        rng = random.Random(4)
        def send(ts, dst, up=500, **kw):
            f = flow(ts, dst, **kw)
            for x in det.process_event({"event_type": "flow", "timestamp": ts, "src_ip": f["src_ip"], "dest_ip": dst, "dest_port": f["dst_port"],
                                        "proto": "TCP", "flow": {"pkts_toserver": 5, "pkts_toclient": 6, "bytes_toserver": up, "bytes_toclient": 2000, "age": 0}}):
                self.assertIn(x.detector, SOURCES)
                v = inc.judge(x)
                told.append((x.evidence["behaviour"], v.news, v.hold, x.evidence.get("watched")))
        for i in range(5 * 96):
            send(t + i * 900 + rng.uniform(0, 890), "93.184.216.34", up=int(rng.lognormvariate(7, 1)))
        for i in range(5 * 96, 8 * 96):
            send(t + i * 900 + rng.uniform(0, 890), "93.184.216.34", up=int(rng.lognormvariate(7, 1)))
            if i % 16 == 0:
                send(t + i * 900 + 895, "45.10.10.9")
        self.assertTrue(all(hold for _, _, hold, _ in told))
        slow = [x for x in told if x[3]]
        self.assertIn("beacon", {b for b, *_ in slow})
        self.assertEqual(sum(news == "incident" for _, news, *_ in slow), 1)

    def test_the_simulated_cases_are_repeatable_and_use_documentation_addresses(self) -> None:
        sim = FlowSim(seed=1)
        for kind, family in ((k, name) for k in (Case, QuietCase) for name in k.FAMILIES):
            one, again, other = (kind(sim, family, n) for n in (0, 0, 1))
            events = one.events()
            self.assertEqual(events, again.events(), family)
            self.assertNotEqual(one.params, other.params, family)
            for ev in events:
                for ip in (ev["src_ip"], ev.get("dest_ip", "192.0.2.1")):
                    self.assertTrue(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:")), ip)


if __name__ == "__main__":
    unittest.main()
