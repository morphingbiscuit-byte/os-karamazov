"""Own devices with public addresses, events that were read before, and names that say nothing about a port."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HEURISTICS_DIR = Path(__file__).resolve().parent.parent / "daemon" / "karamazov-heuristics"
if str(HEURISTICS_DIR) not in sys.path:
    sys.path.insert(0, str(HEURISTICS_DIR))
sys.path.insert(0, str(HEURISTICS_DIR.parent / "karamazov-enforcer"))

from detectors import Finding, HeuristicDetectors  # noqa: E402
from engine import DualEveReader, HeuristicEngine, build_detectors_from_config  # noqa: E402
from karamazov_enforcer import KaramazovEnforcer  # noqa: E402
import own_addresses  # noqa: E402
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

    def test_devices_with_public_addresses_are_judged_like_the_others(self) -> None:
        own = "2001:db8:1::/64"
        engine = build_detectors_from_config({"zones": [], "own_networks": [own, "203.0.113.5/32"]})
        self.assertEqual([engine.is_inside(a) for a in ("192.168.1.5", "2001:db8:1::5", "203.0.113.5", "2001:db8:9::9")],
                         [True, True, True, False])
        # Behind the router's own address are all devices at once: it has no habits to learn.
        self.assertEqual([engine.flow_rules.is_inside(a) for a in ("192.168.1.5", "2001:db8:1::5", "203.0.113.5", "2001:db8:9::9")],
                         [True, True, False, False])
        for device, server in (("192.168.1.5", "198.51.100.9"), ("2001:db8:1::5", "2001:db8:9::9")):
            for proto, category, mark in (("UDP", "A Network Trojan was detected", "unconfirmed"),
                                          ("TCP", "Web Application Attack", "victim")):
                found = [f for f in engine.process_event({
                    "event_type": "alert", "timestamp": 1000.0, "src_ip": device, "dest_ip": server, "src_port": 40000,
                    "dest_port": 5555, "proto": proto, "alert": {"severity": 1, "signature_id": 1, "signature": "x", "category": category}})
                    if f.detector == "ids_alert"]
                self.assertEqual([bool(f.evidence.get(mark)) for f in found], [mark == "victim"], (device, proto))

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


IFCONFIG = """igb0: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500
\tether 02:00:00:00:00:01
\tinet 198.51.100.7 netmask 0xffffff00 broadcast 198.51.100.255
\tinet6 fe80::1%igb0 prefixlen 64 scopeid 0x1
\tinet6 2001:db8:5::7 prefixlen 64
pppoe0: flags=10088d1<UP,POINTOPOINT> metric 0 mtu 1492
\tinet 203.0.113.99 --> 203.0.113.1 netmask 0xffffffff
gif0: flags=0
\tinet 0.0.0.0 netmask 0xff000000
"""
FIB = """Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 198.51.100.0
        /24 link UNICAST
     |-- 198.51.100.7
        /32 host LOCAL
     |-- 198.51.100.255
        /32 link BROADCAST
Local:
     |-- 0.0.0.0
        /0 host LOCAL
     |-- 198.51.100.7
        /32 host LOCAL
"""
ROUTES = """Routing tables

Internet:
Destination        Gateway            Flags     Netif Expire
default            198.51.100.1       UGS        igb0
192.0.2.0/24       link#1             U          igb0

Internet6:
default                           fe80::9%igb0                  UGS      igb0
"""


class AddressesInUse(unittest.TestCase):
    """What a provider gave out is in no setting, so it is read from the system."""

    def nets(self, *texts: str) -> frozenset:
        return frozenset(map(ipaddress.ip_network, texts))

    def test_freebsd(self) -> None:
        with mock.patch.object(sys, "platform", "freebsd14"), mock.patch.object(own_addresses, "_run", return_value=IFCONFIG):
            self.assertEqual(own_addresses._read(), self.nets("198.51.100.7", "fe80::1", "2001:db8:5::7", "203.0.113.99"))

    def test_linux(self) -> None:
        files = {"/proc/net/fib_trie": FIB, "/proc/net/if_inet6": "20010db8000500000000000000000007 02 40 00 80 eth0\n"}
        with mock.patch.object(sys, "platform", "linux"), \
                mock.patch.object(Path, "read_text", lambda path, **_kw: files[str(path)]):
            self.assertEqual(own_addresses._read(), self.nets("198.51.100.7", "2001:db8:5::7"))

    def test_the_last_known_ones_count_while_reading_fails(self) -> None:
        known = self.nets("198.51.100.7")
        with mock.patch.object(own_addresses, "_last", (float("-inf"), frozenset())):
            with mock.patch.object(own_addresses, "_read", return_value=known) as read:
                self.assertEqual([own_addresses.own_networks(), own_addresses.own_networks()], [known, known])
                read.assert_called_once()  # a flood of findings must not start a program for each of them
                self.assertTrue(own_addresses.is_own("::ffff:198.51.100.7"))
                self.assertFalse(own_addresses.is_own("198.51.100.8") or own_addresses.is_own("nonsense"))
            for error in (OSError("x"), subprocess.CalledProcessError(1, "ifconfig"), subprocess.TimeoutExpired("ifconfig", 5)):
                with mock.patch.object(own_addresses, "_read", side_effect=error), self.assertLogs(own_addresses.LOGGER):
                    self.assertEqual(own_addresses.own_networks(0), known)

    def test_gateways_and_name_servers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "resolv.conf").write_text("search example\nnameserver 198.51.100.53\nnameserver nonsense\n", encoding="utf-8")
            (root / "pppoe0_router").write_text("203.0.113.1\n", encoding="utf-8")
            (root / "igb1_routerv6").write_text("2001:db8:5::1\n", encoding="utf-8")
            (root / "secret").write_text("192.0.2.66\n", encoding="utf-8")
            (root / "igb2_router").symlink_to(root / "secret")
            os.mkfifo(root / "igb3_router")
            real = os.fstat
            for owner, found in ((0, ("203.0.113.1", "2001:db8:5::1")), (1000, ())):  # /tmp is open to every account
                def fstat(fd: int, uid: int = owner) -> os.stat_result:
                    info = list(real(fd))
                    info[4] = uid
                    return os.stat_result(info)

                with mock.patch.object(own_addresses, "ROUTER_FILES", root), mock.patch.object(own_addresses.os, "fstat", fstat), \
                        mock.patch.object(own_addresses, "_run", return_value=ROUTES):
                    self.assertEqual(own_addresses.upstream_networks(root / "resolv.conf"),
                                     self.nets("198.51.100.1", "198.51.100.53", *found))

    def test_networks_that_the_provider_gave_out_for_the_inside(self) -> None:
        ifconfig = """igb0: flags=1008843<UP,BROADCAST> metric 0 mtu 1500
\toptions=4e527bb<RXCSUM>
\tinet6 2a01:4f8:1::7 prefixlen 64
\tinet 198.51.100.7 netmask 0xffffff00 broadcast 198.51.100.255
igb1: flags=1008843<UP,BROADCAST> metric 0 mtu 1500
\tinet6 fe80::1%igb1 prefixlen 64 scopeid 0x2
\tinet6 2a01:4f8:2:1::1 prefixlen 64
\tinet6 fd00::1 prefixlen 64
igb0_vlan77: flags=1008843<UP,BROADCAST> metric 0 mtu 1500
\tinet6 2a02:8108:9::7 prefixlen 64
lo0: flags=1008049<UP,LOOPBACK> metric 0 mtu 16384
\tinet6 ::1 prefixlen 128
"""
        routes = "Destination        Gateway            Flags     Netif Expire\ndefault            fe80::2%igb0       UGS        igb0\n"
        wide = "default  fe80::2%igb0_vlan77  UGS  3  1500  igb0_vlan77\n" + routes
        for table, found in ((wide, self.nets("2a01:4f8:2:1::/64")), ("", frozenset())):
            with mock.patch.object(own_addresses, "_run", side_effect=lambda *a, t=table: t if "netstat" in a[0] else ifconfig):
                self.assertEqual(own_addresses.home_networks(), found)
        with mock.patch.object(own_addresses, "_run", side_effect=lambda *a: routes if "netstat" in a[0] else ifconfig):
            # A second way to the internet has no default route. The settings know it.
            self.assertEqual(own_addresses.home_networks(["igb0_vlan77"]), self.nets("2a01:4f8:2:1::/64"))

    def test_an_attack_seen_on_the_internet_side_blocks_the_attacker(self) -> None:
        sent: list[dict] = []
        responder = GraduatedResponder(default_mode="enforce", global_mode="enforce", allow_internal_ban=True,
                                       enforcer_sender=lambda msg: sent.append(msg) or {"ok": True}, syslog_sender=lambda *_: None)
        with mock.patch.object(own_addresses, "_last", (float("inf"), self.nets("198.51.100.7"))):
            for src, dst in (("203.0.113.5", "198.51.100.7"), ("198.51.100.7", "203.0.113.5")):
                self.assertEqual(responder.ban_target(finding(src, dst)), "203.0.113.5")
            self.assertFalse(responder.ban_target(finding("198.51.100.7", "192.168.1.5")))
            responder.handle_finding(finding("198.51.100.7", "192.168.1.5"))
        self.assertEqual([m for m in sent if m.get("ip") == "198.51.100.7"], [])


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
