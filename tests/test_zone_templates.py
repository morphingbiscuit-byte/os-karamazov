"""Render the zone-related templates with Jinja2 the way OPNsense does, and check the output.

OPNsense renders each template with the config as context plus a `helpers` object. The stand-in
below implements the three helpers these templates use: exists, toList, physical_interface.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

try:
    import jinja2
except ImportError:  # pragma: no cover - CI installs jinja2
    jinja2 = None

REPO_ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_ROOT = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "service" / "templates"
HEURISTICS_DIR = REPO_ROOT / "daemon" / "karamazov-heuristics"
SCRIPTS_DIR = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
if str(HEURISTICS_DIR) not in sys.path:
    sys.path.insert(0, str(HEURISTICS_DIR))

sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-enforcer"))

from karamazov_enforcer import load_own_nets  # noqa: E402
from zones import UNZONED, ZoneMap  # noqa: E402


class FakeHelpers:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg

    def _get(self, path: str):
        node = self.cfg
        for part in path.split("."):
            if not isinstance(node, dict) or part not in node:
                return None
            node = node[part]
        return node

    def exists(self, path: str) -> bool:
        return self._get(path) is not None

    def toList(self, path: str) -> list:  # noqa: N802 - OPNsense name
        node = self._get(path)
        if node is None:
            return []
        return node if isinstance(node, list) else [node]

    def physical_interface(self, name: str) -> str:
        return self.cfg.get("interfaces", {}).get(name, {}).get("if", name)


def _config(zones: list[dict], **general) -> dict:
    gen = {"enabled": "1", "mode": "enforce"}
    gen.update(general)
    return {
        "interfaces": {
            "lan": {"if": "igb1", "ipaddr": "192.168.1.1", "subnet": "24",
                    "ipaddrv6": "fd00:1::1", "subnetv6": "64"},
            "opt1": {"if": "vlan0.20", "ipaddr": "10.20.0.1", "subnet": "24"},
            "opt2": {"if": "igb2", "ipaddr": "dhcp", "subnet": ""},
            "wan": {"if": "igb0", "ipaddr": "dhcp", "gateway": "WAN_DHCP"},
        },
        "OPNsense": {"Karamazov": {
            "general": gen,
            "zones": {"defaultMode": "monitor", "zone": zones},
            "inspection": {"enableIcap": "1", "icapFailOpen": "0"},
            "heuristics": {},
            "antivirus": {},
            "feeds": {},
        }},
    }


ZONES = [
    {"enabled": "1", "name": "home", "interfaces": "lan", "mode": "monitor", "icap": "0"},
    {"enabled": "1", "name": "IOT", "interfaces": "opt1,opt2", "mode": "enforce", "icap": "1"},
    {"enabled": "0", "name": "OFF", "interfaces": "wan", "mode": "enforce", "icap": "1"},
]


@unittest.skipIf(jinja2 is None, "jinja2 not installed")
class TestZoneTemplates(unittest.TestCase):
    def render(self, name: str, cfg: dict, folder: str = "Karamazov") -> str:
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATE_ROOT)), trim_blocks=True,
                                 extensions=["jinja2.ext.do", "jinja2.ext.loopcontrols"])
        tpl = env.get_template(f"OPNsense/{folder}/{name}")
        ctx = dict(cfg)
        ctx["helpers"] = FakeHelpers(cfg)
        return tpl.render(ctx)

    def test_lists_block_only_in_enforce(self) -> None:
        for mode in ("monitor", "enforce", None):
            cfg = _config(ZONES)
            general = cfg["OPNsense"]["Karamazov"].setdefault("general", {})
            general.pop("mode", None)
            if mode:
                general["mode"] = mode
            text = self.render("karamazov-pf.conf", cfg)
            for table in ("feed_ban", "custom_ban"):
                self.assertIn(f"table <karamazov_{table}> persist file", text)
                self.assertEqual(f"block drop in quick from <karamazov_{table}>" in text, mode == "enforce", mode)
            self.assertIn("block drop in quick from <karamazov_ban>", text)  # banned by hand

    def test_virtual_addresses_are_protected(self) -> None:
        cfg = _config(ZONES)
        cfg["virtualip"] = {"vip": [{"mode": "carp", "subnet": "203.0.113.9", "subnet_bits": "29"}, {"subnet": "2001:db8::9"},
                                    {"subnet": "name.example"}, {}]}
        lines = self.render("protected-nets.conf", cfg).splitlines()
        self.assertTrue({"203.0.113.9", "2001:db8::9"} <= set(lines))
        self.assertNotIn("name.example", lines)

    def test_packet_rules_come_in_order_and_fingerprints_in_their_column(self) -> None:
        cfg = _config(ZONES)
        ja4 = "t13d1516h2_8daaf6152771_b186095e22b6"
        rule = lambda pattern, **kw: {"enabled": "1", "action": "alert", "pattern": pattern, **kw}  # noqa: E731
        cfg["OPNsense"]["Karamazov"]["dpiRules"] = {"rule": [
            rule("*.late.example", priority="1000"), rule(ja4, priority="90"), rule("saved-first.example"),
            rule("*.first.example", priority="9", action="allow"), rule("saved-second.example", priority="100"),
            rule("off.example", priority="1", enabled="0")]}
        lines = [[c.strip() for c in line.split("|")] for line in self.render("karamazov-policy.rules", cfg).splitlines()
                 if line.strip() and not line.startswith("#")]
        self.assertEqual({len(line) for line in lines}, {7})
        self.assertEqual([(line[0], line[4], line[5]) for line in lines], [
            ("allow", "*.first.example", "*"), ("alert", "*", ja4), ("alert", "saved-first.example", "*"),
            ("alert", "saved-second.example", "*"), ("alert", "*.late.example", "*"), ("alert", "*", "*")])

    def test_heuristics_json_carries_user_zones(self) -> None:
        data = json.loads(self.render("karamazov-heuristics.json", _config(ZONES)))
        self.assertEqual(data["default_zone_mode"], "monitor")
        names = [z["name"] for z in data["zones"]]
        self.assertEqual(names, ["HOME", "IOT"])  # disabled zone left out
        iot = data["zones"][1]
        self.assertIn("vlan0.20", iot["devices"])
        self.assertIn("igb2", iot["devices"])
        self.assertIn("10.20.0.1/24", iot["networks"])
        self.assertTrue(iot["icap"])
        home = data["zones"][0]
        self.assertIn("fd00:1::1/64", home["networks"])

        for zone in data["zones"]:  # a blank one made the enforcer give up on all of them
            self.assertNotIn("", zone["networks"] + zone["devices"])
        self.assertEqual((home["dynamic"], iot["dynamic"]), ([], ["opt2 (IPv4)"]))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "heuristics.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual({str(n) for n in load_own_nets(path)}, {"192.168.1.0/24", "fd00:1::/64", "10.20.0.0/24"})

        zm = ZoneMap.from_config(data)
        self.assertEqual(zm.resolve({"in_iface": "igb2", "src_ip": "100.64.1.1"}), "IOT")
        self.assertEqual(zm.resolve({"src_ip": "192.168.1.50"}), "HOME")
        self.assertEqual(zm.resolve({"in_iface": "igb0", "src_ip": "203.0.113.1"}), UNZONED)

    def test_networks_without_a_zone_are_own_too_and_those_of_the_provider_are_not(self) -> None:
        cfg = _config([])
        cfg["interfaces"]["opt1"].update(ipaddr="203.0.113.1", subnet="28")
        cfg["interfaces"]["opt3"] = {"if": "igb3", "ipaddr": "198.51.100.2", "subnet": "24", "gateway": "WAN2"}
        cfg["interfaces"]["wan"].update(ipaddr="192.0.2.2", subnet="24")
        data = json.loads(self.render("karamazov-heuristics.json", cfg))
        self.assertEqual(data["own_networks"], ["192.168.1.1/24", "fd00:1::1/64", "203.0.113.1/28"])
        self.assertCountEqual(data["outside_devices"], [cfg["interfaces"]["wan"]["if"], "igb3"])
        zones = ZoneMap.from_config(data)
        self.assertEqual([zones.is_own(ip) for ip in ("203.0.113.5", "198.51.100.9", "192.0.2.9")], [True, False, False])

    def test_karamazov_json_parses_with_modules_and_no_zones(self) -> None:
        data = json.loads(self.render("karamazov.json", _config([], dpiEnabled="0")))
        self.assertEqual(data["zones"], [])
        self.assertEqual(data["general"]["modules"], {"dpi": False, "heuristics": True, "antivirus": True})
        self.assertTrue(data["inspection"]["enableIcap"])

    def test_squid_icap_limited_to_opted_in_zone_networks(self) -> None:
        out = self.render("karamazov-squid-icap.conf", _config(ZONES))
        self.assertIn("icap_enable on", out)
        acl = next(line for line in out.splitlines() if line.startswith("acl karamazov_icap_clients src"))
        self.assertEqual(acl.split()[3:], ["10.20.0.1/24"])
        self.assertIn("adaptation_access karamazov_resp deny all", out)
        self.assertNotIn("allow all", out)

    def test_squid_icap_off_without_opted_in_networks(self) -> None:
        zones = [dict(ZONES[0], icap="1", interfaces="opt2")]  # DHCP only: no static network
        out = self.render("karamazov-squid-icap.conf", _config(zones))
        self.assertIn("icap_enable off", out)
        self.assertNotIn("icap_enable on", out)

    def test_squid_icap_off_when_antivirus_module_off(self) -> None:
        out = self.render("karamazov-squid-icap.conf", _config(ZONES, antivirusEnabled="0"))
        self.assertIn("icap_enable off", out)

    def test_notification_settings_render(self) -> None:
        with patch.object(sys, "path", [str(SCRIPTS_DIR), *sys.path]):
            import notifier  # noqa: PLC0415

        cfg = _config([])
        old = json.loads(self.render("karamazov.json", cfg))["notify"]  # saved before there were notifications
        self.assertEqual(notifier.settings_from(old), {"url": "", "format": "text", "min_score": 70, "details": False})
        cfg["OPNsense"]["Karamazov"]["notify"] = {"url": "https://example.com/a?b=1&c=2", "format": "json", "minScore": "85", "details": "1"}
        self.assertEqual(notifier.settings_from(json.loads(self.render("karamazov.json", cfg))["notify"]),
                         {"url": "https://example.com/a?b=1&c=2", "format": "json", "min_score": 85, "details": True})

    def test_custom_feeds_and_lists_render(self) -> None:
        cfg = _config([])
        cfg["OPNsense"]["Karamazov"]["custom"] = {
            "ipBlocklist": "203.0.113.7\r\n# note\r\n",
            "feed": [
                {"enabled": "1", "name": "mine", "url": "https://lists.example/a.txt?x=1&y=2", "type": "ip"},
                {"enabled": "0", "name": "off", "url": "https://lists.example/b.txt", "type": "domain"},
            ],
        }
        data = json.loads(self.render("karamazov.json", cfg))
        self.assertEqual(data["feeds"]["custom"], [{"name": "mine", "url": "https://lists.example/a.txt?x=1&y=2", "type": "ip"}])
        self.assertEqual(json.loads(self.render("karamazov.json", _config([])))["feeds"]["custom"], [])
        ip_txt = self.render("karamazov-custom-ip.txt", cfg)
        self.assertIn("203.0.113.7\n# note", ip_txt)
        self.assertNotIn("\r", ip_txt)
        self.assertEqual(self.render("karamazov-custom-local.rules", cfg).strip(), "")

    def test_the_check_of_the_lists_is_rendered_apart(self) -> None:
        cfg = _config([])
        cfg["OPNsense"]["Karamazov"]["custom"] = {"ipBlocklist": "203.0.113.7\n10.0.0.9\n"}
        folder = TEMPLATE_ROOT / "OPNsense" / "KaramazovCheck"
        targets = dict(line.split(":") for line in (folder / "+TARGETS").read_text(encoding="utf-8").split())
        self.assertEqual(set(targets), {p.name for p in folder.iterdir()} - {"+TARGETS"})
        # Nothing that a service reads is written.
        self.assertEqual({t.rsplit("/", 1)[0] for t in targets.values()}, {"/usr/local/etc/karamazov/check"})
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "path", [str(SCRIPTS_DIR), *sys.path]):
            import custom_lists  # noqa: PLC0415
            for name in targets:
                (Path(tmp) / name).write_text(self.render(name, cfg, "KaramazovCheck"), encoding="utf-8")
            res = custom_lists.build_custom_lists(
                src_dir=Path(tmp), protected_nets_path=Path(tmp) / "protected-nets.conf", write=False,
                allow_internal=custom_lists.allow_internal_from_config(Path(tmp) / "settings.json"))
        self.assertEqual((res["lists"]["ip"]["count"], res["lists"]["ip"]["skipped"]), (1, 1))


@unittest.skipIf(jinja2 is None, "jinja2 not installed")
class TestProtectedNetsTemplate(unittest.TestCase):
    """The firewall's own upstreams can never be banned, and the file always parses."""

    def test_upstreams_are_protected_and_only_address_literals_are_written(self) -> None:
        enforcer_dir = REPO_ROOT / "daemon" / "karamazov-enforcer"
        if str(enforcer_dir) not in sys.path:
            sys.path.insert(0, str(enforcer_dir))
        import tempfile

        import karamazov_enforcer

        cfg = _config(ZONES)
        cfg["interfaces"]["opt3"] = {"if": "igb3", "ipaddr": "dhcp", "ipaddrv6": "track6"}
        cfg["system"] = {"dnsserver": ["198.51.100.53", "2001:db8::53", "dns.example.net"],
                         "timeservers": "0.opnsense.pool.ntp.org 192.0.2.123 time.example"}
        cfg["OPNsense"]["Gateways"] = {"gateway_item": [{"gateway": "203.0.113.1"}, {"gateway": "dynamic"},
                                                          {"gateway": "2001:db8::1"}]}
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATE_ROOT)), trim_blocks=True)
        ctx = dict(cfg)
        ctx["helpers"] = FakeHelpers(cfg)
        out = env.get_template("OPNsense/Karamazov/protected-nets.conf").render(ctx)
        for wanted in ("198.51.100.53", "2001:db8::53", "192.0.2.123", "203.0.113.1", "2001:db8::1",
                       "fd00:1::1/128", "192.168.1.1/32"):
            self.assertIn(wanted, out)
        for unwanted in ("dns.example.net", "pool.ntp.org", "time.example", "dynamic", "track6", "dhcp"):
            self.assertNotIn(unwanted, out)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "protected-nets.conf"
            path.write_text(out, encoding="utf-8")
            nets = karamazov_enforcer.load_protected_nets(path)  # raises on any bad line
        self.assertIn(karamazov_enforcer.ipaddress.ip_network("203.0.113.1/32"), nets)

    def test_public_resolvers_are_never_banned(self) -> None:
        enforcer_dir = REPO_ROOT / "daemon" / "karamazov-enforcer"
        if str(enforcer_dir) not in sys.path:
            sys.path.insert(0, str(enforcer_dir))
        import karamazov_enforcer as ke

        for ip in ("1.1.1.1/32", "8.8.8.8/32", "2620:fe::fe/128"):
            self.assertEqual(ke.classify_target_block(ke.ipaddress.ip_network(ip)), "blocked_protected", ip)
        self.assertIsNone(ke.classify_target_block(ke.ipaddress.ip_network("45.1.2.3/32")))


if __name__ == "__main__":
    unittest.main()
