"""What is ordinary on a company network with zones, and what is not.

Offline tests: simulated flows only. Public addresses are documentation ranges.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
REPO_ROOT = Path(__file__).resolve().parent.parent

from test_rules_and_incidents import BAD, WEB, flow, names  # noqa: E402  (sets the import path)
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-ml"))
from detectors import HeuristicDetectors  # noqa: E402
from engine import _atomic_write_text  # noqa: E402
from flow_rules import DAY, FlowRules  # noqa: E402
from office_sim import ATTACKS, OfficeSim  # noqa: E402

MB = 1024 * 1024
OFFICE, GUEST, SERVER, CAMERA = "10.1.0.5", "10.2.0.5", "10.3.0.9", "10.4.0.7"


def zone(ip: str) -> str:
    return {"10.1.": "OFFICE", "10.2.": "GUEST", "10.3.": "SERVERS", "10.4.": "IOT"}.get(ip[:5], "")


def fresh(**kw) -> FlowRules:
    return FlowRules(lambda ip: ip.startswith("10."), zone_of=zone, **kw)


def two_days(r: FlowRules) -> float:
    """Office PCs use the file server every hour, and once a day some PC sends a large file out."""
    for hour in range(49):
        for n in range(6):
            ts = 1000.0 + hour * 3600 + n
            r.observe(flow(ts, src=f"10.1.0.{5 + n}"))
            r.observe(flow(ts + 10, src=f"10.1.0.{5 + n}", dst=SERVER, port=445))
        r.observe(flow(1000.0 + hour * 3600 + 20, src=GUEST))
    return 1000.0 + 48 * 3600


class TestZones(unittest.TestCase):
    def setUp(self) -> None:
        self.r = fresh()
        self.t = two_days(self.r)

    def see(self, *flows) -> set[str]:
        return names(x for f in flows for x in self.r.observe(f))

    def test_the_file_server_everybody_uses_is_ordinary(self) -> None:
        self.assertEqual(self.see(flow(self.t + 60, src="10.1.0.99", dst=SERVER, port=445)), set())

    def test_first_administration_contact_from_another_zone_is_told_once(self) -> None:
        self.assertEqual(self.see(flow(self.t + 60, src=GUEST, dst=SERVER, port=445)), {"zone_crossing"})
        self.assertEqual(self.see(flow(self.t + 90, src=GUEST, dst=SERVER, port=445)), set())

    def test_an_unanswered_attempt_is_told_and_does_not_become_ordinary(self) -> None:
        tries = [flow(self.t + 60 + i * 400, src=CAMERA, dst=SERVER, port=3389, down=0, pkts_in=0) for i in range(2)]
        self.assertIn("zone_crossing", self.see(tries[0]))
        self.assertIn("zone_crossing", self.see(tries[1]))

    def test_ordinary_ports_and_the_same_zone_are_not_crossings(self) -> None:
        self.assertEqual(self.see(flow(self.t + 60, src=GUEST, dst=SERVER, port=443),
                                  flow(self.t + 61, src=OFFICE, dst="10.1.0.6", port=445)), set())

    def test_what_is_ordinary_survives_a_restart_and_state_of_1_5_0_loads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flow-rules.json"
            self.r.state_path = path
            self.r.save(_atomic_write_text)
            again = fresh(state_path=path)
            self.assertEqual(names(again.observe(flow(self.t + 60, src=OFFICE, dst=SERVER, port=445))), set())
            self.assertEqual(names(again.observe(flow(self.t + 61, src=GUEST, dst=SERVER, port=445))), {"zone_crossing"})

            old = json.loads(path.read_text(encoding="utf-8"))
            self.assertTrue(old.pop("crossed"))
            old.pop("transfers")
            path.write_text(json.dumps(old), encoding="utf-8")
            upgraded = fresh(state_path=path)
            self.assertEqual(len(upgraded.devices), len(self.r.devices))
            self.assertEqual(upgraded.t, self.r.t)

    def test_damaged_new_fields_mean_relearning_not_a_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flow-rules.json"
            self.r.state_path = path
            self.r.save(_atomic_write_text)
            good = json.loads(path.read_text(encoding="utf-8"))
            for key, bad in (("crossed", [["OFFICE"]]), ("crossed", 7), ("transfers", [["x", 1, -5]]),
                             ("transfers", [["x", "y", 5]]), ("transfers", None),
                             ("uploads", [["x", 1, 1, -5, "a", "b"]]), ("uploads", [["x"]]),
                             ("reported", [["x", -1]]), ("reported", [["x"]])):
                path.write_text(json.dumps({**good, key: bad}), encoding="utf-8")
                with self.subTest(key=key, bad=bad):
                    self.assertEqual(len(fresh(state_path=path).devices), 0)


class TestLargeTransfers(unittest.TestCase):
    def upload(self, r: FlowRules, ts: float, src: str, dst: str, size: int) -> set[str]:
        return names(r.observe(flow(ts, src=src, dst=dst, up=size, down=9000)))

    def quiet(self, devices: int = 60) -> tuple[FlowRules, float]:
        r = fresh()
        t = two_days(r)
        for n in range(devices):
            r.observe(flow(t - 60, src=f"10.1.1.{n + 1}"))
        return r, t

    def busy(self, devices: int = 60) -> tuple[FlowRules, float]:
        r, t = self.quiet(devices)
        for n in range(12):  # several people send 60 MB to somewhere new every day
            self.upload(r, t + n * 600, f"10.1.0.{5 + n % 6}", f"203.0.113.{100 + n}", 60 * MB)
        return r, t + 7200

    def test_quiet_network_reports_every_large_upload_to_a_new_address(self) -> None:
        r, t = self.quiet()
        self.assertEqual(self.upload(r, t + 60, OFFICE, BAD, 60 * MB), {"upload"})

    def test_busy_network_reports_only_what_is_larger_than_usual(self) -> None:
        r, t = self.busy()
        self.assertEqual(self.upload(r, t, OFFICE, BAD, 40 * MB), set())
        self.assertEqual(self.upload(r, t + 60, "10.1.0.6", "203.0.113.77", 900 * MB), {"upload"})

    def test_a_home_network_keeps_the_fixed_limit(self) -> None:
        r, t = self.busy(devices=20)
        self.assertEqual(self.upload(r, t, OFFICE, BAD, 40 * MB), {"upload"})

    def test_one_device_cannot_raise_the_limit_for_itself(self) -> None:
        r, t = self.quiet()
        for n in range(20):
            self.assertEqual(self.upload(r, t + n * 700, OFFICE, f"203.0.113.{100 + n}", (n + 1) * 40 * MB), {"upload"}, n)

    def test_the_limit_never_passes_a_gigabyte(self) -> None:
        r, t = self.quiet()
        for n in range(30):
            self.upload(r, t + n * 60, f"10.1.0.{5 + n % 6}", f"203.0.113.{100 + n}", 5000 * MB)
        self.assertEqual(self.upload(r, t + 3600, OFFICE, BAD, 1100 * MB), {"upload"})

    def test_repeated_uploads_keep_the_strict_limit(self) -> None:
        r, t = self.busy()
        seen = set()
        for n in range(6):
            seen |= self.upload(r, t + n * 400, OFFICE, BAD, 12 * MB)
        self.assertEqual(seen, {"upload"})


    def told_before(self) -> tuple[FlowRules, float]:
        r, t = self.quiet()
        self.assertEqual(self.upload(r, t, OFFICE, "198.51.100.77", 60 * MB), {"upload"})
        for n in range(26):  # a day passes
            r.observe(flow(t + (n + 1) * 3600))
        return r, t + 26 * 3600

    def test_another_address_of_a_told_block_is_quiet_from_the_next_day(self) -> None:
        r, t = self.told_before()
        self.assertEqual(self.upload(r, t, OFFICE, "198.51.100.8", 100 * MB), set())
        self.assertEqual(self.upload(r, t + 60, OFFICE, "203.0.113.8", 100 * MB), {"upload"})  # another block

    def test_a_much_larger_upload_to_a_told_block_is_told(self) -> None:
        r, t = self.told_before()
        self.assertEqual(self.upload(r, t, OFFICE, "198.51.100.8", 130 * MB), {"upload"})

    def test_quiet_uploads_do_not_raise_the_level(self) -> None:
        r, t = self.told_before()
        for n in range(8):
            self.assertEqual(self.upload(r, t + n * 4000, OFFICE, f"198.51.100.{20 + n}", 110 * MB), set(), n)
        self.assertEqual(self.upload(r, t + 40000, OFFICE, "198.51.100.99", 200 * MB), {"upload"})

    def test_told_blocks_survive_a_restart(self) -> None:
        r, t = self.told_before()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flow-rules.json"
            r.state_path = path
            r.save(_atomic_write_text)
            again = fresh(state_path=path)
        self.assertEqual(self.upload(again, t, OFFICE, "198.51.100.8", 100 * MB), set())


class TestSweepsBesideNormalUse(unittest.TestCase):
    def sweep(self, answered: int) -> set[str]:
        r = fresh()
        t = two_days(r)
        for n in range(answered):
            r.observe(flow(t + n, dst=f"198.51.100.{n % 200 + 1}", src=OFFICE))
        return names(x for n in range(20) for x in r.observe(
            flow(t + answered + n * 2, src=OFFICE, dst=f"203.0.113.{n + 1}", down=0, pkts_in=0)))

    def test_a_busy_browser_with_some_dead_addresses_is_no_sweep(self) -> None:
        self.assertEqual(self.sweep(150), set())

    def test_mostly_failed_connections_are_a_sweep(self) -> None:
        self.assertEqual(self.sweep(3), {"host_sweep"})


class TestManyNewBeacons(unittest.TestCase):
    def test_a_moved_service_is_one_story_after_the_first_few(self) -> None:
        """Every PC's agent gets a new address of its own at once: five are told, the rest join one incident."""
        r = fresh()
        t = two_days(r)
        for n in range(20):
            r.observe(flow(t, src=f"10.1.0.{40 + n}"))
        alone, shared = set(), set()
        for i in range(30):
            for n in range(20):
                src = f"10.1.0.{40 + n}"
                for x in r.observe(flow(t + 60 + i * 300 + n, src=src, dst=f"203.0.113.{n + 1}")):
                    if x["evidence"]["behaviour"] == "beacon":
                        (shared if x["evidence"].get("widespread") else alone).add(src)
        self.assertEqual((len(alone), len(shared)), (5, 15))
        self.assertFalse(alone & shared, "a repeat must stay with the story it began in")

    def test_one_infected_device_stays_its_own_incident(self) -> None:
        r = fresh()
        t = two_days(r)
        seen = [x for i in range(200) for x in r.observe(flow(t + i * 300, src=OFFICE, dst=BAD))]
        self.assertTrue(seen)
        self.assertFalse(any(x["evidence"].get("widespread") for x in seen))


class TestLongNames(unittest.TestCase):
    def ask(self, d: HeuristicDetectors, ts: float, n: int) -> list:
        return [f for f in d.process_event({"event_type": "dns", "src_ip": OFFICE, "dest_ip": "10.1.0.1", "dest_port": 53,
                                            "timestamp": ts, "dns": {"rrname": f"{n:020x}.files.example.net", "rrtype": "A"}})
                if f.detector == "dga_dns_tunnel"]

    def test_three_names_within_minutes_but_not_over_days(self) -> None:
        d = HeuristicDetectors()
        self.assertEqual([x for n in range(6) for x in self.ask(d, 1e9 + n * DAY, n)], [])
        self.assertTrue([x for n in range(3) for x in self.ask(d, 2e9 + n * 10, n)])


class TestOfficeSimulation(unittest.TestCase):
    """The simulation itself: a benchmark is only as good as its traffic."""

    def test_same_seed_same_traffic_and_only_documentation_addresses(self) -> None:
        def sample(seed: int) -> list:
            sim = OfficeSim(seed=seed, hosts=60, start_ts=1_750_053_600.0)
            return [(e[0] if isinstance(e, tuple) else e) for e, _ in zip(sim.benign(1), range(3000))]

        one, two = sample(5), sample(5)
        self.assertEqual(repr(one), repr(two))
        self.assertNotEqual(repr(one), repr(sample(6)))
        text = repr(one)
        self.assertIn("2001:db8:", text)
        for word in ("8.8.8.8", "1.1.1.1", "192.168."):
            self.assertNotIn(word, text)

    def test_every_attack_is_marked(self) -> None:
        for attack in ATTACKS:
            sim = OfficeSim(seed=7, hosts=60, start_ts=1_750_053_600.0)
            labels = {e[-1] for e in sim.mix(3, [attack])}
            with self.subTest(attack=attack):
                self.assertTrue(labels - {"benign"}, labels)


if __name__ == "__main__":
    unittest.main()
