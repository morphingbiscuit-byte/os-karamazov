"""Own devices with public addresses, events that were read before, and names that say nothing about a port."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

HEURISTICS_DIR = Path(__file__).resolve().parent.parent / "daemon" / "karamazov-heuristics"
if str(HEURISTICS_DIR) not in sys.path:
    sys.path.insert(0, str(HEURISTICS_DIR))
sys.path.insert(0, str(HEURISTICS_DIR.parent / "karamazov-enforcer"))

from detectors import Finding, HeuristicDetectors  # noqa: E402
from engine import DualEveReader, HeuristicEngine  # noqa: E402
from karamazov_enforcer import KaramazovEnforcer  # noqa: E402
from responder import GraduatedResponder  # noqa: E402
from zones import ZoneMap  # noqa: E402

DMZ = {"zones": [{"name": "DMZ", "mode": "enforce", "networks": ["203.0.113.0/28", "2001:db8:1::/64"]}]}


def finding(src: str, dst: str) -> Finding:
    return Finding(detector="threat_intel", mitre_id="T1071", score=95, src_ip=src, dst_ip=dst, dst_port=443, proto="TCP",
                   vlan_zone="DMZ", sni="", ja4="", summary="test", ts=1000.0)


class OwnPublicAddresses(unittest.TestCase):
    def setUp(self) -> None:
        self.sent: list[dict] = []

        def enforcer(msg: dict) -> dict:
            self.sent.append(msg)
            return {"ok": True}

        self.engine = HeuristicEngine(
            detectors=HeuristicDetectors(zone_map=ZoneMap.from_config(DMZ)),
            responder=GraduatedResponder(default_mode="enforce", global_mode="enforce", enforcer_sender=enforcer,
                                         syslog_sender=lambda *_: None))

    def banned(self, src: str, dst: str) -> list[str]:
        self.sent.clear()
        self.engine.responder.handle_finding(finding(src, dst))
        return [m["ip"] for m in self.sent]

    def test_an_attack_from_outside_blocks_the_attacker_and_not_the_own_server(self) -> None:
        for own, other in (("203.0.113.5", "198.51.100.9"), ("2001:db8:1::5", "2001:db8:9::9")):
            self.assertEqual(self.banned(other, own), [other, other])
            self.assertEqual(self.banned(own, other), [other, other])
            self.assertEqual(self.engine.responder.ban_target(finding(other, own)), other)
        self.assertEqual(self.banned("198.51.100.9", "::ffff:203.0.113.5"), ["198.51.100.9"] * 2)

    def test_between_two_own_devices_nothing_is_blocked(self) -> None:
        self.assertEqual(self.banned("203.0.113.5", "203.0.113.6"), [])
        self.assertEqual(self.banned("192.168.1.5", "2001:db8:1::5"), [])

    def test_when_neither_side_is_known_as_ones_own_nothing_is_blocked(self) -> None:
        for allowed in (False, True):
            self.engine.responder.allow_internal_ban = allowed
            for src, dst in (("198.51.100.9", "198.51.100.10"), ("2001:db8:9::9", "2001:db8:8::8"), ("198.51.100.9", ""), ("", "198.51.100.9")):
                self.assertEqual(self.banned(src, dst), [], (src, dst))
                self.assertEqual(self.engine.responder.ban_target(finding(src, dst)), "")
        self.assertEqual(self.banned("192.168.1.5", "198.51.100.9"), ["198.51.100.9"] * 2)

    def test_networks_behind_the_router_need_no_zone(self) -> None:
        cfg = {"zones": [], "default_zone_mode": "monitor", "own_networks": ["2001:db8:1::/64", "203.0.113.5/32", "0.0.0.0/0", "x"]}
        zones = ZoneMap.from_config(cfg)
        self.assertEqual([zones.is_own(a) for a in ("2001:db8:1::5", "203.0.113.5", "203.0.113.6", "2001:db8:9::9")], [True, True, False, False])
        # They are no zone: nothing is watched or blocked because of them.
        self.assertEqual((zones.zone_for_ip("2001:db8:1::5"), zones.modes), ("", {}))
        self.engine.responder.is_inside = zones.is_own
        self.assertEqual(self.banned("2001:db8:9::9", "2001:db8:1::5"), ["2001:db8:9::9"] * 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "heuristics.json"
            path.write_text(json.dumps(cfg), encoding="utf-8")
            enforcer = KaramazovEnforcer(protected_nets_path=Path(tmp) / "none", zones_path=path, cmd_runner=lambda _argv: (True, ""))
            self.assertEqual(enforcer.ban("2001:db8:1::5")["status"], "blocked_internal_default")
            self.assertTrue(enforcer.ban("2001:db8:9::9")["ok"])

    def test_a_zone_that_covers_everything_does_not_switch_blocking_off(self) -> None:
        zones = ZoneMap.from_config({"zones": [{"name": "ALL", "mode": "enforce", "networks": ["0.0.0.0/0", "::/0"]}]})
        self.assertFalse(zones.is_own("198.51.100.9") or zones.is_own("2001:db8:9::9") or zones.is_own("nonsense"))

    def test_the_enforcer_refuses_own_addresses_whoever_asks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zones, runs = Path(tmp) / "heuristics.json", []
            zones.write_text(json.dumps(DMZ | {"zones": DMZ["zones"] + [{"name": "ALL", "networks": ["0.0.0.0/0"]}]}))
            enforcer = KaramazovEnforcer(protected_nets_path=Path(tmp) / "none", zones_path=zones,
                                         cmd_runner=lambda argv: runs.append(argv) or (True, ""))
            for own in ("203.0.113.5", "2001:db8:1::5"):  # the app rules of karamazov-dpid ask without going through zones
                self.assertEqual(enforcer.ban(own)["status"], "blocked_internal_default")
            self.assertEqual(runs, [])
            self.assertTrue(enforcer.ban("198.51.100.9")["ok"])
            for text in ("", "[]", '{"zones": [3]}', '{"zones": [{"networks": ["x"]}]}'):
                zones.write_text(text)
                self.assertTrue(KaramazovEnforcer(protected_nets_path=Path(tmp) / "none", zones_path=zones,
                                                  cmd_runner=lambda _argv: (True, "")).ban("203.0.113.5")["ok"])


class EventsOnce(unittest.TestCase):
    def test_old_lines_of_the_file_are_not_replayed(self) -> None:
        def line(n: int) -> str:
            return json.dumps({"timestamp": float(n), "event_type": "flow", "src_ip": "192.168.1.5"}) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "eve.json"
            path.write_text("".join(line(n) for n in range(50)), encoding="utf-8")
            reader = DualEveReader(sock_path=Path(tmp) / "no" / "eve.sock", eve_json_path=path)
            self.addCleanup(reader.close)
            self.assertEqual(reader.poll_events(), [])
            with path.open("a", encoding="utf-8") as fh:
                fh.write(line(50))
            self.assertEqual([e["timestamp"] for e in reader.poll_events()], [50.0])
            path.rename(path.with_suffix(".1"))
            path.write_text(line(51) + line(52), encoding="utf-8")  # a new file is read from its start
            self.assertEqual([e["timestamp"] for e in reader.poll_events()], [51.0, 52.0])

    def test_nothing_is_lost_when_the_file_is_rotated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path, lines = Path(tmp) / "eve.json", [f'{{"timestamp": {n}.0}}\n' for n in range(9000)]
            reader = DualEveReader(sock_path=Path(tmp) / "no" / "eve.sock", eve_json_path=path)
            self.addCleanup(reader.close)
            path.write_text(lines[0], encoding="utf-8")
            seen = reader.poll_events()
            with path.open("a", encoding="utf-8") as fh:
                fh.writelines(lines[1:8990])
            path.rename(path.with_suffix(".1"))
            seen += reader.poll_events()  # the new file is made a moment later
            path.write_text("".join(lines[8990:]), encoding="utf-8")
            for _ in range(60):
                seen += reader.poll_events()
            self.assertEqual([e["timestamp"] for e in seen], [float(n) for n in range(9000)])

    def test_a_file_that_appears_later_is_read_whole(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "eve.json"
            reader = DualEveReader(sock_path=Path(tmp) / "no" / "eve.sock", eve_json_path=path)
            self.addCleanup(reader.close)
            self.assertEqual(reader.poll_events(), [])
            path.write_text('{"timestamp": 1.0}\n', encoding="utf-8")
            self.assertEqual(len(reader.poll_events()), 1)


class PortNames(unittest.TestCase):
    def test_only_protocols_that_contradict_the_port_are_reported(self) -> None:
        detectors = HeuristicDetectors()
        for port, name, told in ((443, "failed", False), (443, "youtube", False), (443, "google", False), (80, "failed", False),
                                 (443, "ssh", True), (443, "smtp", True), (22, "tls", True), (53, "socks5", True)):
            found = detectors.process_event({"ts": 1000.0, "event_type": "flow", "src_ip": "192.168.1.5", "dst_ip": "198.51.100.9",
                                             "dst_port": port, "proto": "TCP", "app_proto": name})
            self.assertEqual(any(f.detector == "port_proto_mismatch" for f in found), told, (port, name))


if __name__ == "__main__":
    unittest.main()
