"""Rules that watch new contacts for days: slow, moving and spread-out behaviour.

Offline tests: no sockets, no services, no attack traffic. Public addresses are documentation ranges.
"""

from __future__ import annotations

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
from zero_day_sim import FAMILIES, Case  # noqa: E402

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
        for table in (s.users, s.callers, s.zones, s.spreads, *(t for w in s.devices.values() for t in (w.contacts, w.pools, w.zones))):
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
        for family in FAMILIES:
            one, again, other = (Case(sim, family, n) for n in (0, 0, 1))
            events = one.events()
            self.assertEqual(events, again.events(), family)
            self.assertNotEqual(one.params, other.params, family)
            for ev in events:
                for ip in (ev["src_ip"], ev.get("dest_ip", "192.0.2.1")):
                    self.assertTrue(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:")), ip)


if __name__ == "__main__":
    unittest.main()
