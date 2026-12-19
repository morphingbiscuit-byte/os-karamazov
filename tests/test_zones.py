"""User-defined zones: events are placed by capture interface, then by subnet, else UNZONED.

Offline tests: no sockets, no services, no attack traffic.
"""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
HEURISTICS_DIR = REPO_ROOT / "daemon" / "karamazov-heuristics"
if str(HEURISTICS_DIR) not in sys.path:
    sys.path.insert(0, str(HEURISTICS_DIR))

from detectors import Finding, HeuristicDetectors  # noqa: E402
from engine import build_detectors_from_config, build_responder_from_config  # noqa: E402
from zones import UNZONED, ZoneMap  # noqa: E402

CFG = {
    "mode": "enforce",
    "default_zone_mode": "monitor",
    "zones": [
        {"name": "home", "mode": "monitor", "icap": False,
         "devices": ["igb1", ""], "networks": ["192.168.1.1/24", ""]},
        {"name": "IOT", "mode": "enforce", "icap": True,
         "devices": ["vlan0.20"], "networks": ["10.20.0.1/24", "fd00:20::1/64"]},
        {"name": "GUEST", "mode": "disabled", "icap": False,
         "devices": ["igb2"], "networks": []},
    ],
}


class TestZoneMap(unittest.TestCase):
    def setUp(self) -> None:
        self.zm = ZoneMap.from_config(CFG)

    def test_names_are_normalized_and_modes_kept(self) -> None:
        self.assertEqual(self.zm.modes, {"HOME": "monitor", "IOT": "enforce", "GUEST": "disabled"})
        self.assertEqual(self.zm.default_mode, "monitor")

    def test_resolve_by_capture_interface(self) -> None:
        self.assertEqual(self.zm.resolve({"in_iface": "vlan0.20", "src_ip": "8.8.8.8"}), "IOT")
        # Suricata netmap host-stack rings carry a trailing caret.
        self.assertEqual(self.zm.resolve({"in_iface": "igb1^", "src_ip": "8.8.8.8"}), "HOME")

    def test_resolve_by_subnet_when_interface_unknown(self) -> None:
        self.assertEqual(self.zm.resolve({"in_iface": "em9", "src_ip": "10.20.0.55"}), "IOT")
        self.assertEqual(self.zm.resolve({"src_ip": "fd00:20::99"}), "IOT")
        self.assertEqual(self.zm.resolve({"src_ip": "192.168.1.200"}), "HOME")

    def test_unmatched_is_unzoned_never_lab(self) -> None:
        self.assertEqual(self.zm.resolve({"in_iface": "em9", "src_ip": "203.0.113.5"}), UNZONED)
        self.assertEqual(self.zm.resolve({}), UNZONED)
        self.assertEqual(self.zm.resolve({"vlan": [40]}), UNZONED)

    def test_explicit_zone_wins_only_if_valid(self) -> None:
        self.assertEqual(self.zm.resolve({"vlan_zone": "iot", "in_iface": "igb1"}), "IOT")
        self.assertEqual(self.zm.resolve({"vlan_zone": "bad zone!", "in_iface": "igb1"}), "HOME")

    def test_destination_zone(self) -> None:
        self.assertEqual(self.zm.resolve_dst({"dst_ip": "10.20.0.9"}), "IOT")
        self.assertEqual(self.zm.resolve_dst({"dest_ip": "192.168.1.9"}), "HOME")
        self.assertEqual(self.zm.resolve_dst({"dst_ip": "203.0.113.9"}), "")

    def test_longest_prefix_wins(self) -> None:
        zm = ZoneMap.from_config({"zones": [
            {"name": "BIG", "mode": "monitor", "networks": ["10.0.0.1/8"]},
            {"name": "SMALL", "mode": "enforce", "networks": ["10.5.0.1/16"]},
        ]})
        self.assertEqual(zm.resolve({"src_ip": "10.5.1.1"}), "SMALL")
        self.assertEqual(zm.resolve({"src_ip": "10.6.1.1"}), "BIG")

    def test_bad_entries_are_dropped_not_fatal(self) -> None:
        zm = ZoneMap.from_config({"default_zone_mode": "bogus", "zones": [
            {"name": "", "mode": "monitor"},
            {"name": "OK", "mode": "nonsense", "networks": ["not-a-net", "10.9.0.1/24"]},
            "garbage",
            {"name": "DUP", "mode": "monitor"},
            {"name": "dup", "mode": "enforce"},
        ]})
        self.assertEqual(zm.default_mode, "monitor")
        self.assertEqual(zm.modes, {"OK": "monitor", "DUP": "monitor"})
        self.assertEqual(zm.resolve({"src_ip": "10.9.0.4"}), "OK")

    def test_legacy_dict_form_still_accepted(self) -> None:
        zm = ZoneMap.from_config({"zones": {"LAB": "enforce", "SERVERS": "monitor"}})
        self.assertEqual(zm.modes, {"LAB": "enforce", "SERVERS": "monitor"})

    def test_icap_networks(self) -> None:
        self.assertEqual([str(n) for n in self.zm.icap_networks], ["10.20.0.0/24", "fd00:20::/64"])

    def test_no_zones_means_everything_unzoned(self) -> None:
        zm = ZoneMap.from_config({})
        self.assertEqual(zm.modes, {})
        self.assertEqual(zm.resolve({"in_iface": "igb0", "src_ip": "10.0.0.1"}), UNZONED)


class TestDaemonsUseZones(unittest.TestCase):
    def test_detectors_place_suricata_events_by_interface(self) -> None:
        det = build_detectors_from_config(CFG)
        f = det._extract_fields({"event_type": "flow", "in_iface": "vlan0.20",
                                 "src_ip": "10.20.0.7", "dest_ip": "203.0.113.4", "dest_port": 443})
        self.assertEqual(f["vlan_zone"], "IOT")
        self.assertEqual(f["dst_vlan_zone"], "")

    def test_detectors_without_zone_map_default_to_unzoned(self) -> None:
        f = HeuristicDetectors()._extract_fields({"event_type": "flow", "src_ip": "10.0.0.1"})
        self.assertEqual(f["vlan_zone"], UNZONED)

    def _finding(self, zone: str) -> Finding:
        return Finding(detector="c2_beacon", mitre_id="T1071", score=95, src_ip="10.20.0.7",
                       dst_ip="203.0.113.4", dst_port=443, proto="TCP", vlan_zone=zone,
                       sni="", ja4="", summary="zone fixture", ts=1.0)

    def test_responder_uses_configured_modes_and_default(self) -> None:
        resp = build_responder_from_config(CFG)
        self.assertEqual(resp.get_zone_mode("IOT"), "enforce")
        self.assertEqual(resp.get_zone_mode("HOME"), "monitor")
        self.assertEqual(resp.get_zone_mode("GUEST"), "disabled")
        self.assertEqual(resp.get_zone_mode(UNZONED), "monitor")
        self.assertEqual(resp.get_zone_mode("LAB"), "monitor")

    def test_default_mode_can_be_enforce_but_global_mode_still_caps(self) -> None:
        cfg = dict(CFG, default_zone_mode="enforce")
        self.assertEqual(build_responder_from_config(cfg).get_zone_mode(UNZONED), "enforce")
        cfg["mode"] = "monitor"
        self.assertEqual(build_responder_from_config(cfg).get_zone_mode(UNZONED), "monitor")

    def test_unzoned_enforce_block_only_when_chosen(self) -> None:
        calls: list[dict] = []
        resp = build_responder_from_config(CFG)
        resp._enforcer_sender = calls.append
        out = resp.handle_finding(self._finding(UNZONED))
        self.assertFalse(out["enforced"])
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
