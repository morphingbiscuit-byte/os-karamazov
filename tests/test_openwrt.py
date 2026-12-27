"""OpenWrt port: nftables backend, UCI renderers, dnsmasq blocking, log sources and package files.

Everything here runs without a router: commands are captured by fake runners, nft scripts are
checked for structure (and with `nft -c` where nft is installed), and the package files are
checked for the conventions the OpenWrt SDK and LuCI expect.
"""

from __future__ import annotations

import ast
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
OPENWRT = REPO_ROOT / "openwrt"
PKG = OPENWRT / "karamazov"
LUCI = OPENWRT / "luci-app-karamazov"
DPID_PKG = OPENWRT / "karamazov-dpid"
SCRIPTS = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
for _p in (REPO_ROOT / "daemon" / "karamazov-enforcer", REPO_ROOT / "daemon" / "karamazov-heuristics",
           PKG / "files" / "lib", SCRIPTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import dnsmasq_blocklist  # noqa: E402
import karamazov_enforcer as ke  # noqa: E402
import karamazov_openwrt as kow  # noqa: E402
import sources  # noqa: E402


class FakeResult:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


UCI_SHOW = """karamazov.main=karamazov
karamazov.main.enabled='1'
karamazov.main.mode='enforce'
karamazov.main.dns_blocking='all'
karamazov.main.alert_threshold='50'
karamazov.main.ban_short_threshold='30'
karamazov.main.ban_long_threshold='95'
karamazov.main.ml_self_learning='1'
karamazov.main.protected_net='203.0.113.10/32' '2001:db8:1::/48'
karamazov.main.block_ip='198.51.100.0/24' '203.0.113.0/24' '10.0.0.0/8' 'nonsense'
karamazov.main.block_domain='Bad.Example.' 'evil..example' 'nodot' 'ok-host.example'
karamazov.main.dns_allowlist='good.example'
karamazov.main.disabled_feed='spamhaus_drop_edrop'
karamazov.@zone[0]=zone
karamazov.@zone[0].name='guests'
karamazov.@zone[0].mode='enforce'
karamazov.@zone[0].network='192.168.2.0/24'
karamazov.@feed[0]=feed
karamazov.@feed[0].name='mine'
karamazov.@feed[0].url='https://example.com/list.txt'
karamazov.@feed[0].type='ip'
karamazov.@feed[1]=feed
karamazov.@feed[1].name='off'
karamazov.@feed[1].url='https://example.com/off.txt'
karamazov.@feed[1].enabled='0'
"""

IFACE_DUMP = {
    "interface": [
        {
            "interface": "lan",
            "ipv4-address": [{"address": "192.168.1.1", "mask": 24}],
            "ipv6-prefix-assignment": [{"address": "2001:db8:5::", "mask": 64,
                                        "local-address": {"address": "2001:db8:5::1", "mask": 64}}],
            "route": [],
            "dns-server": [],
        },
        {
            "interface": "wan",
            "ipv4-address": [{"address": "198.51.100.20", "mask": 24}],
            "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "198.51.100.1"}],
            "dns-server": ["198.51.100.53"],
        },
        {
            "interface": "wan6",
            "ipv6-address": [{"address": "2001:db8:ffff::2", "mask": 64}],
            "route": [{"target": "::", "mask": 0, "nexthop": "fe80::1%eth1"}],
            "dns-server": ["2001:db8:ffff::53"],
        },
    ]
}


class TestNftBackend(unittest.TestCase):
    def setUp(self) -> None:
        self.b = ke.NftBackend()

    def test_add_uses_family_set(self) -> None:
        self.assertEqual(self.b.add_cmds("198.51.100.7"),
                         [["nft", "add element inet karamazov ban4 { 198.51.100.7/32 }"]])
        self.assertEqual(self.b.add_cmds("2001:db8::/64"),
                         [["nft", "add element inet karamazov ban6 { 2001:db8::/64 }"]])

    def test_delete_never_fails_on_missing_element(self) -> None:
        cmd = self.b.delete_cmds("198.51.100.7")[0][1]
        self.assertTrue(cmd.startswith("add element inet karamazov ban4"))
        self.assertIn("; delete element inet karamazov ban4 { 198.51.100.7/32 }", cmd)

    def test_kill_states_both_directions_with_mask(self) -> None:
        cmds = self.b.kill_cmds(ipaddress.ip_network("198.51.100.0/24"))
        self.assertEqual(cmds[0], ["conntrack", "-D", "-f", "ipv4", "-s", "198.51.100.0",
                                   "--mask-src", "255.255.255.0"])
        self.assertEqual(cmds[1][4:6], ["-d", "198.51.100.0"])
        single = self.b.kill_cmds(ipaddress.ip_network("2001:db8::1/128"))
        self.assertEqual(single[0], ["conntrack", "-D", "-f", "ipv6", "-s", "2001:db8::1"])

    def test_every_argument_is_a_list_no_shell(self) -> None:
        for cmds in (self.b.add_cmds("192.0.2.1"), self.b.delete_cmds("192.0.2.1"),
                     self.b.replace_cmds("feed", "/tmp/x.nft")):
            for argv in cmds:
                self.assertIsInstance(argv, list)
                self.assertTrue(all(isinstance(a, str) for a in argv))

    def test_render_replace_splits_families_chunks_and_drops_junk(self) -> None:
        entries = [f"10.{i // 256}.{i % 256}.0/24" for i in range(2500)] + ["2001:db8::/32", "junk", ""]
        script = "".join(self.b.render_parts("feed", entries))
        lines = script.splitlines()
        self.assertEqual(lines[:4], [f"flush set inet karamazov {n}" for n in ("feed4", "feed6", "feedip4", "feedip6")])
        v4_lines = [ln for ln in lines if ln.startswith("add element inet karamazov feed4")]
        self.assertEqual(len(v4_lines), 3)  # 1000 + 1000 + 500
        self.assertIn("add element inet karamazov feed6 { 2001:db8::/32 }", lines)
        self.assertNotIn("junk", script)

    def test_single_feed_addresses_go_into_the_hash_sets(self) -> None:
        script = "".join(self.b.render_parts(
            "feed", ["198.51.100.7", "198.51.100.8/32", "203.0.113.0/24", "2001:db8::1"]))
        self.assertIn("add element inet karamazov feedip4 { 198.51.100.7, 198.51.100.8 }\n", script)
        self.assertIn("add element inet karamazov feed4 { 203.0.113.0/24 }\n", script)
        self.assertIn("add element inet karamazov feedip6 { 2001:db8::1 }\n", script)

    def test_a_long_list_is_loaded_in_parts_and_a_short_one_in_one_step(self) -> None:
        hosts = [f"45.{i // 65536}.{i // 256 % 256}.{i % 256}" for i in range(20500)]
        parts = list(self.b.render_parts("feed", iter(["198.51.100.0/24"] + hosts)))
        self.assertEqual([p.count("add element") for p in parts], [8, 8, 6])
        self.assertEqual([p.count("flush set") for p in parts], [4, 0, 0])
        loaded = [a for p in parts for ln in p.splitlines() if " feedip4 {" in ln
                  for a in ln.split("{ ")[1].rstrip(" }").split(", ")]
        self.assertEqual(loaded, hosts)
        self.assertEqual(len(list(self.b.render_parts("ban", hosts[:7000]))), 1)

    def test_a_refused_part_does_not_stop_the_others(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str]) -> FakeResult:
            calls.append(list(argv))
            return FakeResult(returncode=1 if len(calls) == 2 else 0, stderr="no memory")

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "list.txt"
            path.write_text("".join(f"45.{i // 65536}.{i // 256 % 256}.{i % 256}\n" for i in range(20000)))
            enf = ke.KaramazovEnforcer(protected_nets_path=Path(tmp) / "none", cmd_runner=runner,
                                       backend=ke.NftBackend())
            ok, err = enf._replace_from_file("feed", str(path))
        self.assertEqual((ok, err, len(calls)), (False, "exit 1: no memory", 3))

    def test_the_quick_address_test_agrees_with_ipaddress(self) -> None:
        for text in ("0.0.0.0", "255.255.255.255", "198.51.100.7", "249.250.199.99", "256.1.1.1", "1.2.3", "1.2.3.4.5",
                     "01.2.3.4", "1.2.3.4.", ".1.2.3.4", "1..2.3", "1.2.3.4\n", "1.2.3.4 }", "1.2.3.\u0664", "", "1234"):
            try:
                valid = str(ipaddress.IPv4Address(text)) == text
            except ValueError:
                valid = False
            self.assertEqual(ke._IPV4_RE.fullmatch(text) is not None, valid, repr(text))

    def test_listed_addresses(self) -> None:
        want = {"198.51.100.77": True, "203.0.113.9": True, "203.0.113.8": False, "2001:db8:5::1": True,
                "2001:db9::1": False, "0.0.0.0": False}
        found = ke.listed_addresses([ipaddress.ip_address(a) for a in want],
                                    ["198.51.100.0/24", "203.0.113.9", "2001:db8::/32", "junk"])
        self.assertEqual({str(a) for a in found}, {a for a, listed in want.items() if listed})

    def _reload(self, backend: Any, states: str, listed: str) -> tuple[dict, list[list[str]]]:
        calls: list[list[str]] = []

        def runner(argv: list[str]) -> FakeResult:
            calls.append(list(argv))
            res = FakeResult()
            if "-L" in argv or "-ss" in argv:
                res.stdout = states
            return res

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "list.txt"
            path.write_text(listed, encoding="utf-8")
            enf = ke.KaramazovEnforcer(protected_nets_path=Path(tmp) / "none", cmd_runner=runner, backend=backend)
            old, ke.FEED_BLOCKLIST_PATH = ke.FEED_BLOCKLIST_PATH, str(path)
            try:
                return enf.reload_feed_table(), calls
            finally:
                ke.FEED_BLOCKLIST_PATH = old

    def test_list_change_cuts_open_connections_on_openwrt(self) -> None:
        states = ("tcp 6 431999 ESTABLISHED src=192.168.1.10 dst=45.10.10.1 sport=1 dport=443 packets=5 bytes=9 "
                  "src=45.10.10.1 dst=91.20.20.20 sport=443 dport=1 [OFFLOAD] mark=0 use=2\n"
                  "udp 17 30 src=192.168.1.10 dst=45.99.0.1 sport=5 dport=53 src=45.99.0.1 dst=91.20.20.20 sport=53\n")
        res, calls = self._reload(ke.NftBackend(), states, "# feed\n45.10.10.0/24\n192.168.1.0/24\n")
        self.assertEqual((res["ok"], res["connections_cut"]), (True, 1))
        deleted = [c for c in calls if "-D" in c]
        self.assertEqual(deleted, [["conntrack", "-D", "-f", "ipv4", f, "45.10.10.1"] for f in ("-s", "-d")])
        # The list is loaded before any connection is cut, or a client could reconnect in between.
        self.assertLess(next(i for i, c in enumerate(calls) if "-f" in c and c[0] == "nft"), calls.index(deleted[0]))

    def test_list_change_cuts_open_connections_on_pf(self) -> None:
        states = ("all tcp 91.20.20.20:61234 (192.168.1.10:50000) -> 45.10.10.1:443       ESTABLISHED:ESTABLISHED\n"
                  "all tcp 2a01:4f8::9[50000] -> 2a02:6b8::5[443]       ESTABLISHED:ESTABLISHED\n")
        res, calls = self._reload(ke.PfBackend(), states, "45.10.10.1\n2a02:6b8::/32\n")
        self.assertEqual(res["connections_cut"], 2)
        self.assertIn(["pfctl", "-k", "0.0.0.0/0", "-k", "45.10.10.1"], calls)
        self.assertIn(["pfctl", "-k", "::/0", "-k", "2a02:6b8::5"], calls)

    def test_long_lists_get_more_time_than_a_ban(self) -> None:
        self.assertEqual(ke.command_timeout(["nft", "-f", "/tmp/x"]), ke.LIST_TIMEOUT_SEC)
        self.assertEqual(ke.command_timeout(["conntrack", "-L", "-f", "ipv4"]), ke.LIST_TIMEOUT_SEC)
        self.assertEqual(ke.command_timeout(["conntrack", "-D", "-f", "ipv4", "-s", "198.51.100.1"]),
                         ke.COMMAND_TIMEOUT_SEC)

    def test_render_replace_empty_only_flushes(self) -> None:
        self.assertEqual(list(self.b.render_parts("custom", [])),
                         ["flush set inet karamazov custom4\nflush set inet karamazov custom6\n"])

    def test_bad_table_name_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ke.NftBackend(table="karamazov; flush ruleset")

    def test_enforcer_with_nft_backend_bans_and_unbans(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str]) -> FakeResult:
            calls.append(list(argv))
            return FakeResult()

        with tempfile.TemporaryDirectory() as tmp:
            prot = Path(tmp) / "protected-nets.conf"
            prot.write_text("192.0.2.0/30\n", encoding="utf-8")
            enf = ke.KaramazovEnforcer(protected_nets_path=prot, cmd_runner=runner,
                                       time_fn=lambda: 1000.0, backend=ke.NftBackend())
            res = enf.handle_line(json.dumps({"action": "ban", "ip": "198.51.100.9", "ttl": 900,
                                              "reason": "test"}), now=1000.0)
            self.assertTrue(res["ok"], res)
            self.assertIn(["nft", "add element inet karamazov ban4 { 198.51.100.9/32 }"], calls)
            # A protected address is refused before any command runs.
            n = len(calls)
            res = enf.handle_line(json.dumps({"action": "ban", "ip": "192.0.2.1", "ttl": 900,
                                              "reason": "test"}), now=1000.0)
            self.assertFalse(res["ok"])
            self.assertEqual(len(calls), n)
            res = enf.handle_line(json.dumps({"action": "unban", "ip": "198.51.100.9"}), now=1001.0)
            self.assertTrue(res["ok"], res)
            self.assertTrue(any("delete element inet karamazov ban4" in " ".join(c) for c in calls))
            self.assertEqual(enf.backend_name, "nft")

    def test_detect_backend_env_override(self) -> None:
        import os
        old = os.environ.get("KARAMAZOV_FIREWALL")
        try:
            os.environ["KARAMAZOV_FIREWALL"] = "nft"
            self.assertEqual(ke.detect_backend(), "nft")
            os.environ["KARAMAZOV_FIREWALL"] = "pf"
            self.assertEqual(ke.detect_backend(), "pf")
        finally:
            if old is None:
                os.environ.pop("KARAMAZOV_FIREWALL", None)
            else:
                os.environ["KARAMAZOV_FIREWALL"] = old


class TestUciAndRenderers(unittest.TestCase):
    def setUp(self) -> None:
        self.uci = kow.parse_uci_show(UCI_SHOW)
        ifaces = IFACE_DUMP["interface"]
        self.facts = {
            "addresses": kow.router_addresses(ifaces),
            "dns": kow.interface_dns(ifaces),
            "gateways": kow.default_gateways(ifaces),
        }

    def test_parse_lists_and_anonymous_sections(self) -> None:
        main = self.uci["named"]["main"]
        self.assertEqual(main["protected_net"], ["203.0.113.10/32", "2001:db8:1::/48"])
        self.assertEqual(main["mode"], "enforce")
        self.assertEqual(len(self.uci["typed"]["feed"]), 2)
        self.assertEqual(self.uci["typed"]["zone"][0]["name"], "guests")

    def test_parse_ignores_other_packages_and_bad_quotes(self) -> None:
        uci = kow.parse_uci_show("network.lan=interface\nkaramazov.main=karamazov\n"
                                 "karamazov.main.mode='unterminated\n")
        self.assertEqual(uci["named"]["main"], {})
        self.assertEqual(kow.main_options(uci)["mode"], "monitor")

    def test_bad_values_fall_back_to_safe_defaults(self) -> None:
        uci = kow.parse_uci_show("karamazov.main=karamazov\nkaramazov.main.mode='destroy'\n"
                                 "karamazov.main.dns_blocking='everything'\n")
        opts = kow.main_options(uci)
        self.assertEqual(opts["mode"], "monitor")
        self.assertEqual(opts["dns_blocking"], "off")
        self.assertFalse(kow._bool(opts, "enabled"))

    def test_facts_from_netifd(self) -> None:
        self.assertIn("192.168.1.1", self.facts["addresses"])
        self.assertIn("2001:db8:5::1", self.facts["addresses"])
        self.assertNotIn("2001:db8:5::", self.facts["addresses"])
        self.assertEqual(self.facts["gateways"], ["198.51.100.1", "fe80::1"])
        self.assertEqual(self.facts["dns"], ["198.51.100.53", "2001:db8:ffff::53"])
        self.assertEqual(kow.lan_dns_ip(self.facts["addresses"]), "192.168.1.1")

    def test_protected_includes_router_dns_gateways_and_list(self) -> None:
        prot = kow.protected_networks(kow.main_options(self.uci), self.facts)
        for net in ("192.168.1.1/32", "198.51.100.1/32", "198.51.100.53/32", "203.0.113.10/32",
                    "2001:db8:1::/48", "fe80::1/128"):
            self.assertIn(net, prot)
        # IPv4 sorts before IPv6.
        versions = [ipaddress.ip_network(n).version for n in prot]
        self.assertEqual(versions, sorted(versions))

    def test_custom_lists_skip_private_protected_and_junk(self) -> None:
        opts = kow.main_options(self.uci)
        prot = kow.protected_networks(opts, self.facts)
        nets, domains = kow.custom_lists(opts, prot)
        # Python counts the RFC 5737 documentation ranges as private, so none of these survive.
        self.assertEqual(nets, [])
        # 203.0.113.0/24 overlaps the protected 203.0.113.10; 10/8 is private; nonsense is dropped.
        self.assertNotIn("203.0.113.0/24", nets)
        self.assertNotIn("10.0.0.0/8", nets)
        self.assertIn("bad.example", domains)
        self.assertIn("ok-host.example", domains)
        self.assertNotIn("nodot", domains)

    def test_custom_list_public_ranges_and_protection(self) -> None:
        opts = {"block_ip": ["11.22.33.0/24", "11.22.34.0/24", "192.168.0.0/16", "100.64.0.0/10"]}
        nets, _ = kow.custom_lists(opts, ["11.22.34.1/32"])
        # Public and not protected: kept. Overlapping a protected address, private or CGNAT: dropped.
        self.assertEqual(nets, ["11.22.33.0/24"])

    def test_heuristics_config(self) -> None:
        cfg = kow.render_heuristics(self.uci, self.facts)
        self.assertEqual(cfg["mode"], "enforce")
        # Thresholds are forced into order: alert <= short <= long.
        self.assertEqual(cfg["thresholds"], {"alert": 50, "ban_short": 50, "ban_long": 95})
        self.assertFalse(cfg["crowdsec_push"])
        self.assertIs(cfg["block_behaviour"], False)  # settings of an older version do not have it
        for value, on in (("1", True), ("0", False), ("perhaps", False)):
            uci = kow.parse_uci_show(UCI_SHOW + f"\nkaramazov.main.block_behaviour='{value}'\n")
            self.assertIs(kow.render_heuristics(uci, self.facts)["block_behaviour"], on)
        self.assertEqual(cfg["dns_resolver_ip"], "192.168.1.1")
        self.assertTrue(cfg["ml"]["self_learning"])
        self.assertEqual(cfg["ml"]["reservoir_save_sec"], 3600)
        self.assertIs(cfg["ml"]["adaptive"], True)
        self.assertIn(cfg["ml"]["adaptive_max_hosts"], (64, 128, 256, 512, 1024))
        off = kow.parse_uci_show(UCI_SHOW + "\nkaramazov.main.ml_adaptive='0'\n")
        self.assertIs(kow.render_heuristics(off, self.facts)["ml"]["adaptive"], False)
        self.assertEqual(cfg["zones"][0]["networks"], ["192.168.2.0/24"])
        self.assertEqual(cfg["dpi_sock"], "/var/run/karamazov/dpi.sock")
        self.assertLessEqual(cfg["max_db_bytes"], 256 * 1024 * 1024)

    def test_adapters_for_packet_inspection(self) -> None:
        def chosen(*lines: str) -> list[str]:
            uci = kow.parse_uci_show("\n".join(("karamazov.main=karamazov", *lines)) + "\n")
            return kow.dpi_interfaces(kow.main_options(uci))

        self.assertEqual(chosen(), ["br-lan"])
        # One option, as earlier versions wrote it, keeps its meaning.
        self.assertEqual(chosen("karamazov.main.dpi_interface='eth1.20'"), ["eth1.20"])
        self.assertEqual(chosen("karamazov.main.dpi_interface='br-lan' 'pppoe-wan' 'phy0-ap0' 'br-lan'"),
                         ["br-lan", "pppoe-wan", "phy0-ap0"])
        self.assertEqual(chosen("karamazov.main.dpi_interface='-u' '$(id)' 'a;b' '*' '../x' 'sixteen-letters-' 'wg0'"), ["wg0"])
        self.assertEqual(len(kow.device_names([f"eth{i}" for i in range(40)])), 16)

    def test_zone_by_interface(self) -> None:
        dump = [{"interface": "guest", "l3_device": "br-guest", "device": "br-guest",
                 "ipv4-address": [{"address": "192.168.9.1", "mask": 24}],
                 "ipv6-prefix-assignment": [{"address": "2001:db8:9::", "mask": 64}]},
                {"interface": "wan", "l3_device": "pppoe-wan", "device": "eth1",
                 "ipv4-address": [{"address": "203.0.113.7", "mask": 24}], "route": [{"target": "0.0.0.0", "mask": 0}]},
                {"interface": "behind", "l3_device": "eth2", "ipv4-address": [{"address": "192.168.178.2", "mask": 24}],
                 "route": [{"target": "0.0.0.0", "mask": 0}]},
                {"interface": "off"}, {"interface": "odd", "ipv4-address": [{"address": "x", "mask": "y"}, None]}]
        known = kow.interface_networks(dump)
        self.assertEqual(known["guest"], {"devices": ["br-guest"], "networks": ["192.168.9.0/24", "2001:db8:9::/64"]})
        self.assertEqual(known["wan"], {"devices": ["pppoe-wan"], "networks": []})  # the provider's network is not yours
        self.assertEqual(known["behind"]["networks"], ["192.168.178.0/24"])
        self.assertEqual(known["off"], {"devices": [], "networks": []})
        uci = kow.parse_uci_show(UCI_SHOW + "karamazov.@zone[0].interface='guest' 'gone'\n")
        zone = kow.render_heuristics(uci, {**self.facts, "interfaces": known})["zones"][0]
        self.assertEqual(zone["networks"], ["192.168.2.0/24", "192.168.9.0/24", "2001:db8:9::/64"])
        self.assertEqual(zone["devices"], ["br-guest"])

    def test_own_public_networks_without_a_zone(self) -> None:
        dump = [{"interface": "lan", "ipv4-address": [{"address": "192.168.1.1", "mask": 24}], "ipv6-prefix-assignment": [
                    {"address": "2001:db8:5::", "mask": 64, "local-address": {"address": "2001:db8:5::1", "mask": 64}},
                    {"address": "fd00:5::", "mask": 64}]},
                {"interface": "wan", "ipv4-address": [{"address": "203.0.113.7", "mask": 24}],
                 "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "203.0.113.1"}]}]
        uci = kow.parse_uci_show("karamazov.main=karamazov\nkaramazov.main.enabled='1'\nkaramazov.main.mode='enforce'\n")
        cfg = kow.render_heuristics(uci, {**self.facts, "home": kow.home_networks(dump)})
        self.assertEqual((cfg["zones"], cfg["own_networks"]), ([], ["203.0.113.7/32", "2001:db8:5::/64"]))

    def test_a_zone_with_a_name_that_the_engine_cannot_take(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-heuristics"))
        self.addCleanup(sys.path.remove, str(REPO_ROOT / "daemon" / "karamazov-heuristics"))
        from zones import ZoneMap  # noqa: PLC0415
        text = "karamazov.main=karamazov\nkaramazov.main.enabled='1'\nkaramazov.main.mode='enforce'\n"
        names = ("guest-wifi", "IoT", "iot", "", "zone_1", "unzoned", "seventeen_letters")
        for i, name in enumerate(names):
            text += (f"karamazov.@zone[{i}]=zone\nkaramazov.@zone[{i}].name='{name}'\nkaramazov.@zone[{i}].mode='monitor'\n"
                     f"karamazov.@zone[{i}].network='10.0.{i}.0/24'\n")
        zones = ZoneMap.from_config(kow.render_heuristics(kow.parse_uci_show(text), self.facts))
        got = [zones.zone_for_ip(f"10.0.{i}.5") for i in range(len(names))]
        self.assertEqual(got, ["ZONE_1_", "IOT", "ZONE_3", "ZONE_4", "ZONE_1", "ZONE_6", "ZONE_7"])
        self.assertEqual({zones.modes[z] for z in got}, {"monitor"})  # and not the mode at the top
        self.assertEqual(self.notes(text)["zone_names"], ["guest-wifi -> ZONE_1_", "iot -> ZONE_3", "(no name) -> ZONE_4",
                                                          "unzoned -> ZONE_6", "seventeen_letters -> ZONE_7"])

    def test_what_packet_inspection_reads_now(self) -> None:
        opts = {"dpi_interface": ["br-lan", "wg0", "eth9"]}
        sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-ml"))  # where the package has live_model.py beside it
        self.addCleanup(sys.path.remove, str(REPO_ROOT / "daemon" / "karamazov-ml"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dpi-stats.json"

            def states(running: bool = True) -> list[str]:
                return [r["state"] for r in kow.capture_status(opts, running, path)]

            self.assertEqual(states(), ["starting"] * 3)
            path.write_text(json.dumps({"interfaces": [
                {"name": "br-lan", "state": "watching", "packets": 7, "dropped": 2}, {"name": "wg0", "state": "missing"},
                {"name": "eth9", "state": "<b>", "packets": "x"}, {"name": ["x"]}, 5]}), encoding="utf-8")
            self.assertEqual(states(), ["watching", "missing", "starting"])
            self.assertEqual(states(False), ["stopped"] * 3)
            self.assertEqual(kow.capture_status(opts, True, path)[0], {"name": "br-lan", "state": "watching", "packets": 7, "dropped": 2})
            for bad in ("[" * 9000, "[]", '{"interfaces": 5}', '{"packets_total": 1}'):
                path.write_text(bad, encoding="utf-8")
                self.assertEqual(states(), ["starting"] * 3)

    def test_dpi_rules_that_are_left_out(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-ml"))
        self.addCleanup(sys.path.remove, str(REPO_ROOT / "daemon" / "karamazov-ml"))
        uci = kow.parse_uci_show("karamazov.main=karamazov\nkaramazov.main.enabled='1'\nkaramazov.main.dpi='1'\n")

        def note() -> list[str]:
            status = {"services": {"enforcer": True, "heuristics": True}, "dpi_rules_left_out": kow.dpi_rules_left_out(path)}
            return [i for n in kow.setup_notes(uci, [], status, True) if n["id"] == "dpi_rules_left_out" for i in n["items"]]

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dpi-stats.json"
            self.assertEqual(note(), [])
            path.write_text('{"rules":3,"rules_left_out":2,"first_left_out":7}', encoding="utf-8")
            self.assertEqual(note(), ["2", "7"])
            for fine in ('{"rules_left_out":0,"first_left_out":0}', "[]", '{"rules_left_out":"<b>"}', "{"):
                path.write_text(fine, encoding="utf-8")
                self.assertEqual(note(), [])

    def test_disabled_means_monitor(self) -> None:
        uci = kow.parse_uci_show(UCI_SHOW.replace("enabled='1'", "enabled='0'"))
        self.assertEqual(kow.render_heuristics(uci, self.facts)["mode"], "monitor")
        self.assertFalse(kow.render_karamazov_json(uci)["general"]["enabled"])

    def test_karamazov_json_feeds(self) -> None:
        cfg = kow.render_karamazov_json(self.uci)
        self.assertEqual(cfg["dns"]["blocking"], "all")
        self.assertEqual(cfg["feeds"]["disabledFeeds"], ["spamhaus_drop_edrop"])
        self.assertEqual([f["name"] for f in cfg["feeds"]["custom"]], ["mine"])

    def test_nft_table_structure(self) -> None:
        prot = kow.protected_networks(kow.main_options(self.uci), self.facts)
        text = kow.render_nft(prot)
        self.assertIn("table inet karamazov {", text)
        self.assertEqual(text.count("priority -100;"), 3)
        for s in ("protect4", "protect6", "ban4", "ban6", "feed4", "feed6", "feedip4", "feedip6", "custom4", "custom6"):
            self.assertIn(f"set {s} {{", text)
        # Bans must not auto-merge (single deletes would fail on merged neighbours).
        ban4 = text.split("set ban4 {", 1)[1].split("}", 1)[0]
        self.assertNotIn("auto-merge", ban4)
        # In every chain the protected skip comes before the first drop or reject.
        for chain in ("input", "forward", "output"):
            body = text.split(f"chain {chain} {{\n", 1)[1].split("\n\t}", 1)[0]
            first_block = min(i for i in (body.find("drop"), body.find("reject")) if i >= 0)
            self.assertLess(body.find("@protect"), first_block, chain)
        self.assertNotIn("policy drop", text)

    def test_nft_table_loads_with_nft_check(self) -> None:
        nft = shutil.which("nft")
        prot = kow.protected_networks(kow.main_options(self.uci), self.facts)
        if nft is None:
            # No nft in this environment: check the grammar we rely on instead.
            text = kow.render_nft(prot)
            self.assertRegex(text, r"ip saddr @ban4 counter drop")
            self.assertRegex(text, r"reject with icmpx type admin-prohibited")
            return
        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as fh:
            fh.write(kow.render_nft(prot))
            path = fh.name
        try:
            proc = subprocess.run([nft, "-c", "-f", path], capture_output=True, text=True, check=False)
            if proc.returncode != 0 and "Operation not permitted" in proc.stderr:
                self.assertIn("table inet karamazov", Path(path).read_text(encoding="utf-8"))
            else:
                self.assertEqual(proc.returncode, 0, proc.stderr)
        finally:
            Path(path).unlink()

    def test_early_drop_only_without_exempt_devices(self) -> None:
        self.assertFalse(kow.early_drop({"protected_net": ["192.168.1.5"]}, self.facts))
        self.assertTrue(kow.early_drop({}, {"addresses": ["192.168.1.1"], "gateways": ["192.168.0.1"],
                                            "dns": ["192.168.0.1", "1.1.1.1"]}))
        # The router asks a DNS server inside the network: that server is exempt from the lists.
        self.assertFalse(kow.early_drop({}, {"addresses": ["192.168.1.1"], "gateways": [], "dns": ["192.168.1.9"]}))

    def test_early_drop_runs_before_connection_tracking(self) -> None:
        text = kow.render_nft(["192.0.2.1/32"], early=True)
        self.assertIn("type filter hook prerouting priority -300;", text)
        body = text.split("chain prerouting {\n", 1)[1].split("\n\t}", 1)[0]
        self.assertLess(body.find("@protect4"), body.find("drop"))
        for name in ("ban", "custom", "feed", "feedip"):
            self.assertIn(f"ip saddr @{name}4 counter drop", body)
            self.assertIn(f"ip6 saddr @{name}6 counter drop", body)
        forward = text.split("chain forward {\n", 1)[1].split("\n\t}", 1)[0]
        self.assertNotIn("drop", forward)
        self.assertIn("ip daddr @feedip4 counter reject", forward)
        late = kow.render_nft(["192.0.2.1/32"])
        self.assertNotIn("chain prerouting {\n", late)
        self.assertIn("ip saddr @feedip4 counter drop", late.split("chain forward {\n", 1)[1])

    def test_a_listed_address_cannot_call_a_protected_device(self) -> None:
        text = kow.render_nft(["192.168.1.10/32"])
        forward = text.split("chain forward {\n", 1)[1].split("\n\t}", 1)[0]
        steps = ["ip saddr @protect4 return", "ip daddr @protect4 goto to_protected", "ip saddr @ban4 counter drop", "ip daddr @ban4 counter reject"]
        self.assertEqual(sorted(steps, key=forward.index), steps)
        self.assertNotIn("daddr @protect4 return", forward)
        guard = text.split("chain to_protected {\n", 1)[1].split("\n\t}", 1)[0].splitlines()
        # What the device asked for comes back in the direction of the reply, and passes.
        self.assertTrue(all(ln.strip().startswith("ct direction original ip") and ln.endswith(" counter drop") for ln in guard), guard)
        self.assertEqual(len(guard), 8)
        self.assertEqual(kow.render_nft([], enforce=False).split("chain to_protected {\n", 1)[1].split("}", 1)[0].count("drop"), 2)
        self.assertNotIn("goto", kow.render_nft([], early=True))  # there nothing from a listed address comes this far
        self.assertIn("flush chain inet karamazov to_protected\n", kow.render_protect_update([]))

    def test_protect_update_keeps_bans_and_lists(self) -> None:
        for early in (False, True):
            text = kow.render_protect_update(["192.0.2.1/32", "2001:db8::1/128"], early)
            self.assertNotIn("delete table", text)
            flushed = {ln.split()[-1] for ln in text.splitlines() if ln.startswith("flush set")}
            self.assertEqual(flushed, {"protect4", "protect6"})
            # Every chain is emptied before its rules are written again, so none is doubled.
            for chain in ("prerouting", "input", "forward", "output"):
                self.assertIn(f"flush chain inet karamazov {chain}\n", text)

    def test_render_writes_files_with_modes(self) -> None:
        def run(argv: list[str]) -> str:
            if argv[:2] == ["uci", "-q"]:
                return UCI_SHOW
            if argv[:3] == ["ubus", "call", "network.interface"]:
                return json.dumps(IFACE_DUMP)
            return ""

        with tempfile.TemporaryDirectory() as tmp:
            out, custom = Path(tmp) / "etc", Path(tmp) / "custom"
            res = kow.cmd_render(run=run, out_dir=out, custom_dir=custom)
            self.assertTrue(res["ok"])
            for name, mode in (("heuristics.json", 0o644), ("karamazov.json", 0o644),
                               ("protected-nets.conf", 0o644), ("karamazov.nft", 0o600), ("dpi-interfaces", 0o644),
                               ("protect-update.nft", 0o600)):
                self.assertEqual((out / name).stat().st_mode & 0o777, mode, name)
            json.loads((out / "heuristics.json").read_text(encoding="utf-8"))
            self.assertEqual((out / "dpi-interfaces").read_text(encoding="utf-8"), "br-lan\n")
            self.assertIn("bad.example", (custom / "domains.txt").read_text(encoding="utf-8"))
            self.assertEqual(json.loads((out / "feeds-wanted").read_text(encoding="utf-8")),
                             json.loads((out / "karamazov.json").read_text(encoding="utf-8"))["feeds"])
            # A running enforcer reads your own list again when it changed, and only then.
            asked: list[dict] = []

            def reload(payload: dict, timeout: float) -> dict:
                asked.append(payload)
                return {"ok": True}

            kow.cmd_render(run=run, out_dir=out, custom_dir=custom, reload=reload)
            self.assertEqual(asked, [])
            (custom / "blocklist.txt").write_text("45.66.77.0/24\n", encoding="utf-8")
            kow.cmd_render(run=run, out_dir=out, custom_dir=custom, reload=reload)
            self.assertEqual(asked, [{"action": "reload_custom_table"}])

    def test_monitor_applies_only_the_ban_list(self) -> None:
        for early in (False, True):
            for render in (kow.render_nft, kow.render_protect_update):
                watching = render(["192.0.2.1/32"], early, enforce=False)
                blocking = render(["192.0.2.1/32"], early, enforce=True)
                verdicts = [ln for ln in watching.splitlines() if " drop" in ln or " reject" in ln]
                self.assertTrue(verdicts)
                self.assertTrue(all("@ban" in ln for ln in verdicts), verdicts)
                for name in ("custom", "feed", "feedip"):
                    self.assertIn(f"@{name}4 counter drop", blocking)
                    self.assertIn(f"set {name}4 {{", watching)  # kept, so that a change to Enforce needs no download

        with tempfile.TemporaryDirectory() as tmp:
            for mode in ("monitor", "enforce"):
                uci = re.sub(r"(main\.mode=)'\w+'", rf"\1'{mode}'", UCI_SHOW)
                self.assertIn(f"main.mode='{mode}'", uci)
                kow.cmd_render(run=lambda argv, uci=uci: uci if argv[0] == "uci" else "", out_dir=Path(tmp), custom_dir=Path(tmp))
                for name in ("karamazov.nft", "protect-update.nft"):
                    text = (Path(tmp) / name).read_text(encoding="utf-8")
                    self.assertEqual("@feedip4 counter drop" in text, mode == "enforce", (mode, name))

    def test_overview_shows_the_rest_when_one_part_fails(self) -> None:
        with patch.object(kow, "cmd_status", side_effect=OSError("no ubus")), \
                patch.object(kow, "cmd_threats", return_value={"ok": True, "items": []}), \
                patch.object(kow, "cmd_silenced", return_value={"ok": True, "items": []}), \
                patch.object(kow, "enforcer_call", return_value={"ok": True, "bans": []}):
            res = kow.cmd_overview()
            self.assertEqual(set(res), {"ok", "status", "threats", "bans", "names"})
            self.assertEqual(res["status"], {"ok": False, "error": "no ubus"})
            self.assertTrue(res["threats"]["ok"] and res["bans"]["ok"])
            self.assertIn("silenced", kow.cmd_overview(with_silenced=True))

    def test_status_reports_services_and_learning_switch(self) -> None:
        svc = {"karamazov": {"instances": {"enforcer": {"running": True}, "heuristics": {"running": False}}}}

        calls: list[list[str]] = []

        def run(argv: list[str]) -> str:
            calls.append(argv)
            if argv[:2] == ["uci", "-q"]:
                return UCI_SHOW
            if argv[:3] == ["ubus", "call", "service"]:
                return json.dumps(svc)
            if argv[:1] == ["nft"]:
                # The page asks every ten seconds, and the feeds can hold tens of thousands of addresses.
                self.assertIn("chain", argv)
                return "table inet karamazov {\n}\n"
            return ""

        with patch.object(kow, "enforcer_call", return_value={"ok": True, "active_bans": 3}):
            self.assertEqual(kow.cmd_status(run=run)["active_bans"], 3)
        calls.clear()
        st = kow.cmd_status(run=run)
        self.assertEqual(sum(c[:4] == ["ubus", "call", "service", "list"] for c in calls), 1)
        self.assertTrue(st["services"]["enforcer"])
        self.assertFalse(st["services"]["heuristics"])
        self.assertTrue(st["firewall_table_loaded"])
        self.assertEqual(st["mode"], "enforce")
        self.assertIsNone(st["active_bans"])  # no enforcer socket here
        # The feeds are sent once, and only those that a router uses.
        self.assertNotIn("feeds", st["summary"])
        self.assertTrue(st["feeds"]["catalog"])
        self.assertTrue(all(set(f["target"].split(",")) & set(kow.OPENWRT_FEED_TARGETS.split(","))
                            for f in st["feeds"]["catalog"]), st["feeds"]["catalog"])

    @staticmethod
    def notes(uci: str, logqueries: str = "", feeds: dict | None = None, running: bool = True) -> dict[str, list[str]]:
        parsed = kow.parse_uci_show(uci)
        status = {"services": {"enforcer": running, "heuristics": running}, "feeds": feeds or {}}
        got = kow.setup_notes(parsed, ["203.0.113.10/32"], status, names_logged=logqueries.strip() == "1")
        return {n["id"]: n["items"] for n in got}

    def test_the_servers_that_dnsmasq_asks_are_protected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            more = Path(tmp) / "servers"
            more.write_text("# mine\nserver=9.9.9.10\nnameserver 9.9.9.11\nserver=/x.example/#\n", encoding="utf-8")
            dhcp = kow.parse_uci_show(
                "dhcp.@dnsmasq[0]=dnsmasq\ndhcp.@dnsmasq[0].server='45.66.77.88' '/corp.example/lan/10.9.8.7#5353' "
                "'2001:db8::53@wan' '127.0.0.1#5053' '/ads.example/'\n"
                f"dhcp.@dnsmasq[0].serversfile='{more}'\ndhcp.guest=dnsmasq\ndhcp.guest.server='45.66.77.89#53'\n", "dhcp")
            self.assertEqual(kow.dnsmasq_forwards(dhcp), ["10.9.8.7", "2001:db8::53", "45.66.77.88", "45.66.77.89",
                                                          "9.9.9.10", "9.9.9.11"])

    def test_setup_notes(self) -> None:
        good = "karamazov.main=karamazov\nkaramazov.main.enabled='1'\n"
        fed = {"updated_at_utc": "2026-01-01T00:00:00+00:00", "catalog": [{"id": "a", "name": "A", "status": "updated"}]}
        self.assertEqual(self.notes(good, feeds=fed), {})
        self.assertEqual(self.notes(good.replace("'1'", "'0'"), running=False), {})  # off: the page says only that
        self.assertEqual(set(self.notes(good, running=False)), {"enforcer_stopped", "engine_stopped", "feeds_never"})
        bad = good + "".join(f"karamazov.main.{k}='{v}'\n" for k, v in (
            ("dpi", 1), ("ips", "prevent"), ("dns_events", 1), ("dns_blocking", "all"), ("ban_short_threshold", 30),
            ("block_ip", "' '".join(("192.168.1.5", "198.51.100.7", "8.8.8.8", "203.0.113.10"))),
            ("block_domain", "' '".join(("nodot", "ok.example", "m\u00fcller.example", "my_host.example"))),
            ("protected_net", "' '".join(("192.168.1.10-192.168.1.20", "10.0.0.0/8")))))
        bad += "karamazov.@zone[0]=zone\nkaramazov.@zone[0].name='g'\nkaramazov.@zone[0].mode='enforce'\n"
        fed["catalog"][0]["status"] = "failed"
        with patch.object(kow, "DPI_PROGRAM", Path("/nonexistent")), patch.object(kow, "IPS_PROGRAM", Path("/nonexistent")):
            notes = self.notes(bad, feeds=fed)
        self.assertEqual(set(notes), {"dpi_missing", "ips_missing", "ips_monitor", "dns_log_off", "dns_monitor", "zone_monitor",
                                      "scores_order", "lists_left_out", "protected_left_out", "feeds_failed"})
        self.assertEqual(notes["protected_left_out"], ["192.168.1.10-192.168.1.20"])
        self.assertIn("my_host.example", notes["lists_left_out"])
        self.assertEqual(notes["feeds_failed"], ["A"])
        self.assertIn("192.168.1.5", notes["lists_left_out"])
        self.assertIn("nodot", notes["lists_left_out"])
        self.assertNotIn("8.8.8.8", notes["lists_left_out"])
        self.assertNotIn("dns_log_off", self.notes(bad, logqueries="1\n"))
        self.assertIn("nothing_watched", self.notes(good + "karamazov.main.flow_events='0'\n"))
        # The page has a text for each of them.
        source = (PKG / "files" / "lib" / "karamazov_openwrt.py").read_text(encoding="utf-8")
        page = (LUCI / "htdocs/luci-static/resources/view/karamazov/overview.js").read_text(encoding="utf-8")
        ids = set(re.findall(r'^    note\(.*?"([a-z_]+)"(?:, [^"]+)?\)$', source, re.M))
        self.assertGreaterEqual(ids, set(notes))
        texts = page.split("var NOTES = {", 1)[1].split("};", 1)[0]
        self.assertEqual(set(re.findall(r"^\t(\w+):", texts, re.M)), ids)

    def test_ban_by_hand(self) -> None:
        with patch.object(kow, "enforcer_call", return_value={"ok": True}) as call:
            kow.cmd_ban("198.51.100.7", 5)
            kow.cmd_ban("198.51.100.7", 10**7)
        self.assertEqual([c.args[0]["ttl"] for c in call.call_args_list], [60, 2592000])
        self.assertNotIn("allow_internal", call.call_args.args[0])

    def test_names_of_devices(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            leases = Path(tmp) / "leases"
            leases.write_text("1 aa:bb 192.168.1.20 tv 01:aa\n1 aa:bc 192.168.1.21 * *\n1 x 192.168.1.22 <b>x</b> *\n"
                              "1 x nonsense name *\nshort\n", encoding="utf-8")
            self.assertEqual(kow.lease_names(leases), {"192.168.1.20": "tv"})
            self.assertEqual(kow.lease_names(Path(tmp) / "none"), {})

    def test_notify_gives_up_root_before_it_sends(self) -> None:
        order: list[str] = []
        uci = "karamazov.main=karamazov\nkaramazov.main.enabled='1'\nkaramazov.main.notify_url='https://example.com/x'\n"

        class Fakes:
            @staticmethod
            def drop_root(user: str) -> bool:
                order.append(user)
                return True

            @staticmethod
            def run(settings: dict, *_a: object, **_k: object) -> dict:
                order.append(settings["url"])
                return {"ok": True}

            @staticmethod
            def test(*_a: object) -> dict:
                order.append("test")
                return {"ok": True}

        with patch.object(kow, "_import", return_value=Fakes):
            self.assertTrue(kow.cmd_notify(run=lambda argv: uci)["ok"])
            self.assertTrue(kow.cmd_notify(test=True, run=lambda argv: uci)["ok"])
            self.assertEqual(order, ["karamazov", "https://example.com/x", "karamazov", "test"])
            self.assertEqual(kow.cmd_notify(run=lambda argv: uci.replace("'1'", "'0'"))["status"], "off")
            order.clear()
            own = "karamazov_notify.main=notify\nkaramazov_notify.main.notify_url='https://example.com/new'\n"
            kow.cmd_notify(run=lambda argv: own if argv[-1] == "karamazov_notify" else uci)
            self.assertEqual(order[1], "https://example.com/new")
        with patch.object(kow, "_import", return_value=Fakes), patch.object(Fakes, "drop_root", return_value=False), \
                patch.object(kow.os, "geteuid", return_value=0):
            self.assertFalse(kow.cmd_notify(run=lambda argv: uci)["ok"])

    def page(self, answer: dict) -> dict:
        node = shutil.which("node")
        self.assertIsNotNone(node, "Node.js is needed to render the LuCI page")
        proc = subprocess.run([node, str(REPO_ROOT / "tests" / "luci_overview.js"),
                               str(LUCI / "htdocs/luci-static/resources/view/karamazov/overview.js")],
                              input=json.dumps(answer), capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_overview_page_shows_what_the_router_answers(self) -> None:
        def run(argv: list[str]) -> str:
            if argv[:2] == ["uci", "-q"]:
                return UCI_SHOW
            return json.dumps({"karamazov": {"instances": {"enforcer": {"running": True}, "heuristics": {"running": True}}}}) \
                if argv[0] == "ubus" else ""

        finding = {"id": 1, "ts": 1.0, "detector": "c2_beacon", "score": 80, "src_ip": "192.168.1.20", "dst_ip": "9.9.9.10",
                   "dst_port": 443, "sni": "", "summary": "<b>x</b>", "action": "alert", "repeats": 1}
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "feeds_metadata.json").write_text(json.dumps(
                {"active_feed_count": 7, "updated_at_utc": "2026-01-01T00:00:00+00:00", "feeds": {}}), encoding="utf-8")
            with patch.object(kow, "FEEDS_DIR", Path(tmp)), patch.object(kow, "_run", run), \
                    patch.object(kow, "cmd_threats", return_value={"ok": True, "items": [finding]}), \
                    patch.object(kow, "lease_names", return_value={"192.168.1.20": "tv", "192.168.1.9": "other"}), \
                    patch.object(kow, "enforcer_call", return_value={"ok": True, "bans": []}):
                status = kow.cmd_status(run=run)
                with patch.object(kow, "cmd_status", return_value=status):
                    answer = kow.cmd_overview(with_silenced=True)
        self.assertEqual(answer["names"], {"192.168.1.20": "tv"})
        got = self.page(answer)
        self.assertIn("Feeds 7 active, updated", got["k-status"])
        self.assertIn("Enforce", got["k-status"])
        self.assertIn("Regular contact with one server 192.168.1.20 (tv) 9.9.9.10:443 <b>x</b>", got["k-threats-wrap"])
        self.assertEqual(got["offered"], ["Block 9.9.9.10"])
        self.assertEqual(got["field"], "9.9.9.10")
        self.assertEqual(got["calls"], [["ban", "9.9.9.10", 86400], ["update_feeds"]])
        self.assertIn("This address is protected", got["notices"][0])

        self.assertEqual((got["kept"], got["replaced"], got["hidden_asks"]), (True, True, 0))
        self.assertIn("The firewall table is not loaded, so nothing is blocked", got["k-status"])

        unread = {**answer, "status": {**answer["status"], "firewall_table_loaded": True}}
        unread["status"].pop("summary", None)
        got = self.page(unread)
        self.assertIn("The findings could not be read, so the numbers below are missing", got["k-status"])
        self.assertIn("Findings - High severity -", got["k-status"])
        self.assertNotIn("nothing is blocked", got["k-status"])

        answer["status"].update(enabled=False, notes=[])
        got = self.page(answer)
        self.assertIn("Karamazov is off", got["k-status"])
        self.assertEqual(got["links"], ["/cgi-bin/luci/admin/services/karamazov/settings"])
        self.assertNotIn(["update_feeds"], got["calls"])

        got = self.page({})  # no answer is not the same as "off" and "nothing found"
        self.assertIn("could not be read", got["k-status"])
        self.assertIn("could not be read", got["k-threats-wrap"])
        self.assertNotIn("Nothing", got["k-threats-wrap"] + got["k-silenced-wrap"])

    def test_block_button_is_for_the_attacker(self) -> None:
        import query_db  # noqa: PLC0415
        own4, own6, bad4, bad6 = "203.0.113.77", "2001:db8:42:7::20", "198.51.100.9", "2001:db8:9::9"
        with tempfile.TemporaryDirectory() as tmp:
            none, etc = Path(tmp) / "none", Path(tmp)
            (etc / "protected-nets.conf").write_text(f"# x\n{own4}/32\n1.1.1.1\n", encoding="utf-8")
            (etc / "ips.home").write_text("192.168.1.0/24,2001:db8:42::/48\n", encoding="utf-8")
            zones = Path(tmp) / "zones"
            zones.mkdir()
            (zones / "heuristics.json").write_text(json.dumps(
                {"zones": [{"networks": ["2001:db8:42::/48", "0.0.0.0/0"]}], "allow_internal_ban": True}), encoding="utf-8")
            target = query_db.block_target
            with patch.object(query_db, "interface_networks", return_value=frozenset()):
                for src, dst, behaviour, folder, want in (
                        (bad4, own4, "outside_scan", etc, bad4), (bad6, own6, "outside_scan", etc, bad6),
                        (bad6, own6, "", etc, bad6), (own6, bad6, "beacon", etc, bad6), (bad6, own6, "", zones, bad6),
                        # Nothing is known about whose address it is: the rule says who attacks, or nobody is named.
                        (bad6, own6, "outside_scan", none, bad6), (bad6, own6, "", none, ""),
                        ("192.168.1.5", bad4, "", none, bad4), (bad4, "192.168.1.5", "", none, bad4),
                        ("::ffff:" + bad4, "192.168.1.5", "", none, bad4),
                        ("192.168.1.5", "1.1.1.1", "", etc, ""), ("192.168.1.5", "192.168.1.6", "", etc, ""),
                        ("192.168.1.5", "192.168.1.6", "", zones, "192.168.1.5"), ("fe80::1", "fd00::1", "", etc, ""), ("<b>", None, "", etc, "")):
                    self.assertEqual(target(src, dst, behaviour, folder), want, (src, dst, behaviour, folder.name))
            # A firewall with a changing address knows it from its adapters.
            text = f"re0: flags=1\n\tinet {own4} netmask 0xffffff00 broadcast 203.0.113.255\n\tinet6 2001:db8:42:7::1 prefixlen 64\n"
            query_db.interface_networks.cache_clear()
            self.addCleanup(query_db.interface_networks.cache_clear)
            with patch.object(query_db.subprocess, "run", return_value=FakeResult(stdout=text)):
                self.assertEqual([target(bad4, own4, "", none), target(own6, bad6, "", none), target("192.168.1.5", own4, "", none)],
                                 [bad4, bad6, ""])
        row = {"id": 1, "ts": 1.0, "detector": "lateral_recon", "score": 80, "src_ip": bad4, "dst_ip": own4, "summary": "x", "action": "alert"}
        for told, offered in ((bad4, ["Block " + bad4]), ("", []), (None, ["Block " + own4])):
            shown = {**row, **({} if told is None else {"block_target": told})}
            self.assertEqual(self.page({"ok": True, "status": {"enabled": True}, "threats": {"ok": True, "items": [shown]}})["offered"], offered)

    def test_small_findings_do_not_push_out_a_serious_one(self) -> None:
        from engine import Finding, TelemetryDB  # noqa: PLC0415
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "k.db"
            store = TelemetryDB(db)
            for i in range(120):
                store.insert_finding(Finding(detector="c2_beacon", mitre_id="T1071", score=95 if i in (3, 4) else 45, src_ip="192.168.1.5",
                                             dst_ip="198.51.100.9", dst_port=443, proto="TCP", vlan_zone="", sni="", ja4="", summary="x",
                                             ts=1000.0 + i), "alert")
            store.close()
            with patch.object(kow, "DB_PATH", db), patch.object(kow, "_as_service"):
                got = kow.recent_findings()
        self.assertEqual(([r["id"] for r in got["items"]][49:], got["total"]), ([71, 5, 4], 120))
        shown = self.page({"ok": True, "status": {"enabled": True}, "threats": got})["k-threats-wrap"]
        self.assertIn("Shown are 52 of 120 findings", shown)

    def test_a_deletion_that_takes_long_gets_an_answer(self) -> None:
        text = (LUCI / "root" / "usr" / "libexec" / "rpcd" / "luci.karamazov").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            jshn, kz = Path(tmp) / "jshn.sh", Path(tmp) / "karamazov"
            jshn.write_text("json_init() { :; }\njson_add_boolean() { :; }\njson_add_string() { echo \"$1=$2\"; }\njson_dump() { :; }\n")
            text = text.replace("/usr/share/libubox/jshn.sh", str(jshn)).replace("KZ=/usr/sbin/karamazov", f"KZ={kz}")
            for work, want in (("echo '{\"ok\": true}'", '{"ok": true}'), ("exit 1", "error=karamazov command failed"),
                               ("sleep 6; echo '{}'", "status=working")):
                kz.write_text(f"#!/bin/sh\n{work}\n")
                kz.chmod(0o755)
                done = subprocess.run(["sh", "-c", text.replace('-lt 15 ]', '-lt 2 ]'), "x", "call", "training_delete"], input="{}\n",
                                      capture_output=True, text=True, timeout=5, env={**os.environ, "TMPDIR": tmp}, check=False)
                self.assertEqual(done.stdout.strip(), want)

    def test_update_feeds_argv_targets_router_lists_only(self) -> None:
        seen: list[list[str]] = []

        def run_cmd(argv: list[str], **_kw: object) -> FakeResult:
            seen.append(argv)
            return FakeResult(stdout='{"ok": true}\n')

        def reload(payload: dict, timeout: float) -> dict:
            seen.append([payload["action"]])
            return {"ok": True}

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name)

        def running(_argv: list[str]) -> str:
            return '{"karamazov": {"instances": {"enforcer": {"running": true}}}}'
        (out / "feeds-wanted").write_text("chosen\n", encoding="utf-8")
        with patch.object(dnsmasq_blocklist, "apply", return_value={"ok": True}):
            self.assertEqual(kow.cmd_update_feeds(run_cmd=run_cmd, reload=reload, out_dir=out, run=running),
                             {"ok": True, "dns": {"ok": True}})
        self.assertEqual((out / "feeds-used").read_text(encoding="utf-8"), "chosen\n")
        # The enforcer loads the list only once the updater, and its memory, is gone.
        self.assertEqual(seen[1:], [["reload_feed_table"]])
        self.assertIn("--leave-table", seen[0])
        failed = kow.cmd_update_feeds(run_cmd=run_cmd, reload=lambda *_a, **_k: {"ok": False, "error": "x"},
                                      out_dir=out)
        self.assertEqual(failed, {"ok": True, "firewall_error": "x", "dns": {"ok": True, "status": "stopped"}})
        argv = seen[0]
        seen.clear()
        (out / "feeds-used").unlink()
        kow.cmd_update_feeds(run_cmd=lambda *_a, **_k: FakeResult(stdout='{"ok": false}\n'), reload=reload, out_dir=out)
        self.assertEqual(seen, [])
        self.assertFalse((out / "feeds-used").exists())  # so the service tries again
        self.assertEqual(argv[argv.index("--firewall") + 1], "nft")
        self.assertEqual(argv[argv.index("--dns-backend") + 1], "none")  # only the end of the download shows whether it still runs
        self.assertEqual(argv[argv.index("--targets") + 1], "pf_blocklist,domain_list")

    def test_a_stop_during_a_feed_update_keeps_the_names_out_of_dnsmasq(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out, asked = Path(tmp), []
            (out / "karamazov.json").write_text('{"general": {"enabled": true}}', encoding="utf-8")
            on = True

            def ubus(_argv: list[str]) -> str:
                return json.dumps({"karamazov": {"instances": {"enforcer": {"running": on}}}})

            def go(when: str) -> list[dict]:
                (out / "stopped").unlink(missing_ok=True)
                asked.clear()

                def download(*_a: object, **_k: object) -> FakeResult:
                    if when == "download":
                        (out / "stopped").touch()
                    return FakeResult(stdout='{"ok": true}\n')

                def apply(cfg: dict) -> dict:
                    asked.append(cfg)
                    if when == "write" and cfg:
                        (out / "stopped").touch()
                    return {"ok": True}
                with patch.object(dnsmasq_blocklist, "apply", apply):
                    kow.cmd_update_feeds(run_cmd=download, reload=lambda *_a, **_k: {"ok": True}, out_dir=out, run=ubus)
                return list(asked)
            cfg = {"general": {"enabled": True}}
            self.assertEqual((go("never"), go("download"), go("write")), ([cfg], [], [cfg, {}]))  # {} takes the list away
            on = False
            self.assertEqual(go("never"), [])
        init = (PKG / "files/etc/init.d/karamazov").read_text(encoding="utf-8")
        # Marked before the list is taken away, both by a stop and when the service is switched off.
        for name in ("stop_service", "start_service"):
            self.assertIn("mark_stopped\n", init.split(f"\n{name}() {{\n", 1)[1].split("\n}\n", 1)[0].split("remove_dns", 1)[0])


class TestDnsmasqBlocklist(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.custom = self.dir / "custom.txt"
        self.feed = self.dir / "feed.txt"
        self.out = self.dir / "dnsmasq.d" / dnsmasq_blocklist.FILE_NAME
        self.custom.write_text("mine.example\n", encoding="utf-8")
        self.feed.write_text("".join(f"host{i}.bad.example\n" for i in range(300)) +
                             "bad.example\nads.good.example\ngood.example\n", encoding="utf-8")
        self.cfg = {"general": {"enabled": True, "mode": "enforce"},
                    "dns": {"blocking": "all", "allowlist": "ads.good.example", "maxDomains": 100000}}
        self.calls: list[list[str]] = []

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def runner(self, argv: list[str]) -> FakeResult:
        self.calls.append(argv)
        return FakeResult()

    def _apply(self, cfg: dict | None = None, runner=None) -> dict:
        return dnsmasq_blocklist.apply(cfg or self.cfg, feed_path=self.feed, custom_path=self.custom,
                                       out_path=self.out, runner=runner or self.runner)

    def test_writes_tests_and_restarts_once(self) -> None:
        res = self._apply()
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["changed"])
        text = self.out.read_text(encoding="utf-8")
        self.assertIn("/mine.example/", text)
        self.assertIn("/bad.example/", text)
        # Children of a blocked parent are collapsed into it.
        self.assertNotIn("host7.bad.example", text)
        self.assertEqual(self.calls[0][:2], ["dnsmasq", "--test"])
        self.assertEqual(self.calls[-1], dnsmasq_blocklist.RESTART_CMD)
        for line in text.splitlines():
            self.assertLessEqual(len(line), dnsmasq_blocklist.MAX_LINE + 254)

    def test_unchanged_list_does_not_restart(self) -> None:
        self._apply()
        self.calls.clear()
        res = self._apply()
        self.assertFalse(res["changed"])
        self.assertEqual(self.calls, [])

    def test_failed_check_keeps_previous_file(self) -> None:
        self._apply()
        before = self.out.read_text(encoding="utf-8")
        self.custom.write_text("other.example\n", encoding="utf-8")
        res = self._apply(runner=lambda argv: FakeResult(returncode=1, stderr="bad option"))
        self.assertFalse(res["ok"])
        self.assertEqual(self.out.read_text(encoding="utf-8"), before)

    def test_a_failed_restart_is_tried_again(self) -> None:
        self._apply()
        before = self.out.read_text(encoding="utf-8")
        self.custom.write_text("other.example\n", encoding="utf-8")
        res = self._apply(runner=lambda argv: FakeResult(returncode=int(argv == dnsmasq_blocklist.RESTART_CMD)))
        self.assertEqual((res["ok"], self.out.read_text(encoding="utf-8")), (False, before))
        self.calls.clear()
        self.assertTrue(self._apply()["changed"])
        self.assertEqual(self.calls[-1], dnsmasq_blocklist.RESTART_CMD)
        self.assertIn("/other.example/", self.out.read_text(encoding="utf-8"))

    def test_monitor_mode_removes_the_file(self) -> None:
        self._apply()
        res = self._apply(cfg={**self.cfg, "general": {"enabled": True, "mode": "monitor"}})
        self.assertEqual(res["mode"], "off")
        self.assertFalse(self.out.exists())

    def test_refuses_symlink(self) -> None:
        self.out.parent.mkdir(parents=True)
        self.out.symlink_to(self.dir / "elsewhere")
        self.assertFalse(self._apply()["ok"])

    def test_packing_and_allowlist_render(self) -> None:
        from dns_blocklist import BuildResult
        names = [f"n{i:04d}.example" for i in range(500)]
        text = dnsmasq_blocklist.render(BuildResult(blocked=names, transparent=["ok.example"]))
        lines = [ln for ln in text.splitlines() if ln.startswith("local=/")]
        self.assertGreater(len(lines), 1)
        self.assertTrue(all(len(ln) <= dnsmasq_blocklist.MAX_LINE for ln in lines))
        self.assertEqual(sum(ln.count("/") - 1 for ln in lines), 500)
        self.assertIn("server=/ok.example/#", text)

    def test_find_confdir_reads_generated_config(self) -> None:
        var_etc = self.dir / "var_etc"
        var_etc.mkdir()
        (var_etc / "dnsmasq.conf.cfg01411c").write_text("domain=lan\nconf-dir=/tmp/dnsmasq.cfg01411c.d\n",
                                                        encoding="utf-8")
        self.assertEqual(dnsmasq_blocklist.find_confdirs(str(var_etc)), [Path("/tmp/dnsmasq.cfg01411c.d")])
        self.assertEqual(dnsmasq_blocklist.find_confdirs(str(self.dir / "missing")), [Path("/tmp/dnsmasq.d")])

    def test_every_dnsmasq_gets_the_list_and_the_cut_is_told(self) -> None:
        dirs = [self.dir / "main.d", self.dir / "guest.d"]
        self.cfg["dns"]["maxDomains"] = 2
        self.feed.write_text("a.example\nb.example\nc.example\n", encoding="utf-8")

        def go(cfg: dict) -> dict:
            with patch.object(dnsmasq_blocklist, "find_confdirs", return_value=dirs):
                return dnsmasq_blocklist.apply(cfg, feed_path=self.feed, custom_path=self.custom, runner=self.runner)
        res = go(self.cfg)
        texts = {(d / dnsmasq_blocklist.FILE_NAME).read_text(encoding="utf-8") for d in dirs}
        self.assertEqual((res["truncated"], len(texts), self.calls.count(dnsmasq_blocklist.RESTART_CMD)), (2, 1, 1))
        self.assertEqual(dnsmasq_blocklist.left_out(dirs[0] / dnsmasq_blocklist.FILE_NAME), 2)
        self.assertEqual(dnsmasq_blocklist.left_out(self.dir / "none"), 0)
        self.assertFalse(go(self.cfg)["changed"])
        (dirs[1] / dnsmasq_blocklist.FILE_NAME).unlink()
        self.assertTrue(go(self.cfg)["changed"])  # a dnsmasq that came later
        go({"general": {"enabled": False}})
        self.assertEqual([list(d.iterdir()) for d in dirs], [[], []])


class TestCollectorGivesUpRoot(unittest.TestCase):
    def test_the_reader_ends_with_the_collector(self) -> None:
        for how in ("close", "kill"):
            with self.subTest(how), tempfile.TemporaryDirectory() as tmp:
                pid_file = Path(tmp) / "pid"
                code = ("import sys, time; sys.path.insert(0, sys.argv[1]); import sources\n"
                        "src = sources.CommandLineSource(['sh', '-c', 'echo $$ > ' + sys.argv[2] + '; echo one; exec sleep 60'],"
                        " lambda line: {'line': line})\n"
                        "src.keep_running_as_root()\n"
                        "while not (got := src.poll_events()): time.sleep(0.05)\n"
                        "print(got, flush=True); sys.stdin.read(1); src.close(); print('closed', flush=True)\n")
                with subprocess.Popen([sys.executable, "-B", "-c", code, str(Path(sources.__file__).parent), str(pid_file)],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
                    self.assertEqual(proc.stdout.readline().strip(), "[{'line': 'one'}]")
                    child = int(pid_file.read_text())
                    os.kill(child, 0)
                    if how == "kill":
                        proc.kill()
                    else:
                        proc.stdin.close()
                        self.assertEqual(proc.stdout.readline().strip(), "closed")
                        proc.stdin = None
                    end = time.monotonic() + 10
                    while time.monotonic() < end and Path(f"/proc/{child}").exists() and \
                            ") Z " not in Path(f"/proc/{child}/stat").read_text():
                        time.sleep(0.05)
                    self.assertLess(time.monotonic(), end)

    def test_every_confined_service_has_its_list_of_rights(self) -> None:
        text = (PKG / "files" / "etc/init.d/karamazov").read_text()
        names = re.findall(r"^\s+confine (\S+)$", text, re.M)
        self.assertEqual(sorted(names), ["karamazov-collect", "karamazov-enforcer", "karamazov-engine", "karamazov-ips"])
        for name in names:
            rights = json.loads((PKG / "files" / f"etc/capabilities/{name}.json").read_text())
            # Only karamazov-ips never runs as root, so it has to be given its one right in this way.
            self.assertEqual(rights["ambient"], ["CAP_NET_ADMIN"] if name == "karamazov-ips" else [])
            self.assertLessEqual(set(rights["bounding"]), {"CAP_NET_ADMIN", "CAP_CHOWN", "CAP_SETUID", "CAP_SETGID"})


    def test_the_filter_names_system_calls_that_no_service_makes(self) -> None:
        rules = json.loads((PKG / "files/etc/seccomp/karamazov.json").read_text())
        self.assertEqual(rules["defaultAction"], "SCMP_ACT_ALLOW")
        denied, clone = rules["syscalls"]
        self.assertTrue({"unshare", "setns", "bpf", "io_uring_setup", "ptrace", "mount", "userfaultfd"} <= set(denied["names"]))
        # ujail starts under the filter too: it needs these to start the service and to give up its rights.
        self.assertFalse({"execve", "clone", "fork", "vfork", "capset", "prctl", "setuid", "setgid", "setgroups",
                          "socket"} & set(denied["names"]))
        # A rule without a name that the router's procd knows would refuse everything, so clone stands alone.
        self.assertEqual(clone["names"], ["clone"])
        self.assertEqual(clone["args"][0]["value"], 0x10000000)  # CLONE_NEWUSER
        self.assertIn("/etc/seccomp", (PKG / "Makefile").read_text())


class TestJobsGiveUpRoot(unittest.TestCase):
    """What opens files of the service user does so as that user; what needs root is done before."""

    def setUp(self) -> None:
        self.calls: list[str] = []
        test = self

        class Module:
            def __init__(self, name: str) -> None:
                self.name = name

            def __getattr__(self, attr: str) -> Any:
                def call(*_a: Any, **_k: Any) -> dict[str, Any]:
                    test.calls.append(attr)
                    return {"ok": True, "feeds": {"catalog": []}}
                return call

        for name, value in (("_import", Module), ("enforcer_call", lambda *_a, **_k: {"ok": True})):
            p = patch.object(kow, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_before_the_first_file(self) -> None:
        for job in (lambda: kow.cmd_threats(5), kow.cmd_silenced, lambda: kow.cmd_unsilence("0" * 16),
                    lambda: kow.cmd_false_alarm(1, True), lambda: kow.cmd_confirm_attack(1, True), kow.cmd_learn):
            self.calls.clear()
            job()
            self.assertEqual(self.calls[0], "drop_root")
            self.assertEqual(len(self.calls), 2)

    def test_status_asks_the_system_first(self) -> None:
        def run(argv: list[str], *_a: Any, **_k: Any) -> str:
            self.assertNotIn("drop_root", self.calls, argv)
            return ""

        kow.cmd_status(run)
        after = self.calls[self.calls.index("drop_root"):]
        self.assertEqual(after, ["drop_root", "query_summary", "self_learning_status", "adaptive_status"])

    def test_old_files_of_root_are_handed_over(self) -> None:
        if os.geteuid() != 0:  # another user runs it through sudo
            if shutil.which("sudo") is None or subprocess.run(["sudo", "-n", "true"], capture_output=True, check=False).returncode:
                self.skipTest("needs root, or sudo without a password")
            run = subprocess.run(["sudo", "-n", sys.executable, "-B", "-m", "unittest", self.id().replace("__main__", "test_openwrt")],
                                 cwd=Path(__file__).parent, capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)
            return
        init = (PKG / "files/etc/init.d/karamazov").read_text()
        code = init[init.index("hand_over_models() {"):init.index("prepare_dirs() {")]
        with tempfile.TemporaryDirectory() as tmp:
            models = Path(tmp) / "models"
            models.mkdir()
            for name in ("active.karamazovml", "factory-default.karamazovml", "false-alarms.json", "own.json", "one"):
                (models / name).write_text("x")
            os.chown(models / "own.json", 65534, 65534)
            os.link(models / "one", models / "two")
            (Path(tmp) / "secret").write_text("x")
            (models / "link").symlink_to(Path(tmp) / "secret")
            subprocess.run(["sh", "-c", f"STATE={tmp}; SVC_USER=65534\n{code}\nhand_over_models"], check=True)
            self.assertEqual({p.name for p in models.iterdir() if p.lstat().st_uid},
                             {"active.karamazovml", "false-alarms.json", "own.json"})
            self.assertEqual((Path(tmp) / "secret").stat().st_uid, 0)
            self.assertEqual(models.stat().st_mode & 0o777, 0o700)  # until prepare_dirs opens it again


class TestSources(unittest.TestCase):
    def test_conntrack_destroy_line(self) -> None:
        line = ("[1766220000.123456]\t[DESTROY] tcp      6 src=192.168.1.20 dst=203.0.113.5 sport=51000 "
                "dport=443 packets=12 bytes=3400 src=203.0.113.5 dst=198.51.100.20 sport=443 dport=51000 "
                "packets=10 bytes=88000 [ASSURED] mark=0 delta-time=42 use=1")
        ev = sources.parse_conntrack_line(line)
        self.assertEqual(ev["event_type"], "flow")
        self.assertEqual(ev["timestamp"], 1766220000.123456)
        self.assertEqual((ev["src_ip"], ev["dest_ip"], ev["dest_port"]), ("192.168.1.20", "203.0.113.5", 443))
        self.assertEqual(ev["flow"]["bytes_toserver"], 3400)
        self.assertEqual(ev["flow"]["bytes_toclient"], 88000)
        self.assertEqual(ev["flow"]["age"], 42)

    def test_conntrack_ignores_other_events_and_loopback(self) -> None:
        self.assertIsNone(sources.parse_conntrack_line("[NEW] tcp 6 src=1.2.3.4 dst=5.6.7.8"))
        self.assertIsNone(sources.parse_conntrack_line(
            "[DESTROY] udp 17 src=127.0.0.1 dst=127.0.0.1 sport=1 dport=2 src=127.0.0.1 dst=127.0.0.1"))
        self.assertIsNone(sources.parse_conntrack_line("[DESTROY] gre 47 garbage"))
        self.assertIsNone(sources.parse_conntrack_line(""))

    def test_dnsmasq_query_and_nxdomain(self) -> None:
        clock = [1000.0]
        p = sources.DnsmasqLogParser(now=lambda: clock[0])
        q = p.parse("Sun Dec 20 10:00:00 2026 daemon.info dnsmasq[1234]: 17 192.168.1.30/41000 "
                    "query[A] Xk3j9q.Example.com from 192.168.1.30")
        self.assertEqual(q["dns"]["rrname"], "xk3j9q.example.com")
        self.assertEqual(q["src_ip"], "192.168.1.30")
        a = p.parse("daemon.info dnsmasq[1234]: reply xk3j9q.example.com is NXDOMAIN")
        self.assertEqual(a["dns"]["rcode"], "NXDOMAIN")
        self.assertEqual(a["src_ip"], "192.168.1.30")
        # An answer nobody asked about, or one too late, is dropped.
        self.assertIsNone(p.parse("dnsmasq[1]: reply other.example is NXDOMAIN"))
        p.parse("dnsmasq[1]: query[AAAA] late.example from 192.168.1.31")
        clock[0] += 60
        self.assertIsNone(p.parse("dnsmasq[1]: reply late.example is NXDOMAIN"))

    def test_dnsmasq_names_with_unusual_characters_are_read(self) -> None:
        """Tunnels ask for such names. The lines are those of dnsmasq 2.91, which writes a name as the client sent it."""
        p = sources.DnsmasqLogParser()
        for name in ("a+b/c=.tunnel.example", "a:b.tunnel.example", "a b.tunnel.example", 'q"<;.tunnel.example', "<name unprintable>",
                     "a from 192.0.2.9", "a from 192.0.2.9 is nxdomain"):
            with self.subTest(name):
                ev = p.parse(f"dnsmasq[12445]: query[TXT] {name} from 192.168.1.2")
                self.assertEqual((ev["src_ip"], ev["dns"]["rrname"]), ("192.168.1.2", name))
                self.assertIsNone(p.parse(f"dnsmasq[12445]: config {name} is 192.0.2.9"))
                answer = p.parse(f"dnsmasq[12445]: reply {name} is NXDOMAIN (EDE: DNSSEC bogus)")
                self.assertEqual((answer["src_ip"], answer["dns"]["rrname"]), ("192.168.1.2", name))

    def test_dnsmasq_rejects_odd_names_and_clients(self) -> None:
        p = sources.DnsmasqLogParser()
        self.assertIsNone(p.parse("dnsmasq[1]: query[A] bad\x07name from 192.168.1.2"))
        self.assertIsNone(p.parse(f"dnsmasq[1]: query[A] {'a' * 300} from 192.168.1.2"))
        self.assertIsNone(p.parse("dnsmasq[1]: query[A] ok.example from not-an-ip"))
        self.assertIsNone(p.parse("kernel: something else"))

    def test_dpid_event_normalised(self) -> None:
        ev = sources.normalize_dpid_event({"src_ip": "192.168.1.5", "dst_ip": "203.0.113.9", "proto": 6,
                                           "src_port": 50000, "dst_port": 443, "app": "TLS",
                                           "risk_score": 5000, "sni": "x.example", "ja4": "t13d1516h2_x",
                                           "vlan": 10, "rule_id": 3})
        self.assertEqual(ev["proto"], "TCP")
        self.assertEqual(ev["ndpi_risk_score"], 1000.0)
        self.assertEqual(ev["tls"]["sni"], "x.example")
        self.assertEqual(ev["vlan"], [10])
        self.assertNotIn("in_iface", ev)
        seen = sources.normalize_dpid_event({"src_ip": "192.168.1.5", "dst_ip": "203.0.113.9", "in_iface": "wg0"})
        self.assertEqual(seen["in_iface"], "wg0")  # places it in the zone of that adapter
        self.assertIsNone(sources.normalize_dpid_event({"src_ip": "nope", "dst_ip": "203.0.113.9"}))
        self.assertIsNone(sources.normalize_dpid_event(["not", "a", "dict"]))


class TestEngineReader(unittest.TestCase):
    def test_build_reader_adds_dpi_socket_unless_disabled(self) -> None:
        import engine
        with tempfile.TemporaryDirectory() as tmp:
            base = {"eve_sock": str(Path(tmp) / "eve.sock"), "eve_json": str(Path(tmp) / "eve.json")}
            reader = engine.build_reader({**base, "dpi_sock": str(Path(tmp) / "dpi.sock")})
            try:
                self.assertIsInstance(reader, engine.CombinedReader)
                self.assertTrue((Path(tmp) / "dpi.sock").exists())
            finally:
                close = getattr(reader, "close", None)
                if callable(close):
                    close()
            plain = engine.build_reader({**base, "eve_sock": str(Path(tmp) / "eve2.sock"), "dpi_sock": ""})
            try:
                self.assertNotIsInstance(plain, engine.CombinedReader)
            finally:
                close = getattr(plain, "close", None)
                if callable(close):
                    close()


def _make_var(text: str, name: str) -> str:
    m = re.search(rf"^{re.escape(name)}\s*:?=\s*(.+)$", text, re.M)
    return m.group(1).strip() if m else ""


class TestPackageFiles(unittest.TestCase):
    def _init(self, first: str, last: str) -> str:
        """Functions of the init script, from the first one named to the end of the last."""
        text = (PKG / "files" / "etc" / "init.d" / "karamazov").read_text(encoding="utf-8")
        start = text.index(f"\n{first}() {{") + 1
        return text[start:text.index("\n}\n", text.index(f"\n{last}() {{")) + 3]

    def test_saved_bans_survive_a_copy_that_fails(self) -> None:
        body = self._init("load_bans", "save_state")
        with tempfile.TemporaryDirectory() as tmp:
            flash, ram = Path(tmp) / "bans.json", Path(tmp) / "ram.json"

            def run(call: str) -> str:
                proc = subprocess.run(["sh", "-c", f'STATE={tmp}; RUNTIME_BANS={ram}; BANS_NOT_READ={tmp}/not-read\n'
                                       f'log() {{ echo "$@"; }}; running() {{ return 1; }}\n{body}\n{call}'], capture_output=True, text=True, check=True)
                return proc.stdout
            flash.write_text('{"bans":[1]}', encoding="utf-8")
            half = 'cp() { echo "{\\"ba" > "$2"; return 1; }; '
            self.assertIn("no room in memory", run(half + "load_bans"))
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ["bans.json", "not-read"])  # no half file for the enforcer
            ram.write_text('{"bans":[]}', encoding="utf-8")  # so it began without bans
            run("save_state")
            self.assertEqual(flash.read_text(encoding="utf-8"), '{"bans":[1]}')
            run("running() { return 0; }; load_bans")  # never under a running enforcer
            self.assertEqual(ram.read_text(encoding="utf-8"), '{"bans":[]}')
            run("load_bans")
            self.assertEqual(ram.read_text(encoding="utf-8"), '{"bans":[1]}')
            for text, saved in (('{"bans":[2', '{"bans":[1]}'), ("", '{"bans":[1]}'), ('{"bans":[2]}', '{"bans":[2]}')):
                ram.write_text(text, encoding="utf-8")
                run("save_state")
                self.assertEqual(flash.read_text(encoding="utf-8"), saved)

    def test_a_new_ipv6_network_reaches_the_services(self) -> None:
        body = self._init("network_state", "network_state") + self._init("check", "check")
        with tempfile.TemporaryDirectory() as tmp:
            dump = Path(tmp) / "dump"

            def run(call: str, prefix: str, uptime: int) -> str:
                dump.write_text(json.dumps({"interface": [{"interface": "lan", "uptime": uptime, "dns-server": ["192.0.2.53"], "ipv6-prefix-assignment": [
                    {"address": prefix, "mask": 64, "valid": uptime}]}]}, indent="\t"), encoding="utf-8")
                return subprocess.run(["sh", "-c", f"RUN_ETC={tmp}\nubus() {{ cat {dump}; }}; running() {{ :; }}; nft() {{ :; }}; ips_loaded() {{ return 1; }}\n"
                                       f"log() {{ :; }}; reload() {{ echo reload; }}\n{body}\n{call}"], capture_output=True, text=True, check=True).stdout
            state = run("network_state", "2001:db8:5::", 5)
            self.assertIn("2001:db8:5::", state)
            self.assertIn("192.0.2.53", state)
            self.assertEqual(run("check", "2001:db8:5::", 6), "")  # nothing to compare with yet
            run(f"network_state > {tmp}/network", "2001:db8:5::", 7)
            self.assertEqual(run("check", "2001:db8:5::", 99), "")  # only the times changed
            self.assertEqual(run("check", "2001:db8:6::", 99), "reload\n")

    def test_other_scheduled_jobs_survive(self) -> None:
        text = (PKG / "files" / "etc" / "init.d" / "karamazov").read_text(encoding="utf-8")
        body = text[text.index("update_cron() {"):text.index("# dnsmasq block list: written by")]
        with tempfile.TemporaryDirectory() as tmp:
            tab = Path(tmp) / "root"
            body = body.replace("/etc/crontabs/", f"{tmp}/").replace("/etc/init.d/cron", "true")

            def run(call: str) -> list[str]:
                subprocess.run(["sh", "-c", f'NICE=19; CRON_TAG="# karamazov"\n{body}\n{call}'], check=True)
                self.assertEqual([p.name for p in Path(tmp).iterdir()], ["root"])
                return tab.read_text(encoding="utf-8").splitlines()
            mine = ["5 5 * * * echo mine", "* * * * * date '+%H\\%M'"]
            tab.write_text("\n".join(mine) + "\n", encoding="utf-8")
            jobs = run('update_cron 12 ""')
            self.assertEqual((jobs[:2], len(jobs)), (mine, 6))
            self.assertNotIn(" notify ", "".join(jobs))  # nothing runs for notices that nobody asked for
            self.assertEqual(len(run("update_cron 12 https://ntfy.example/x")), 7)
            # A full disk: what was written is not what was wanted.
            self.assertEqual(len(run('cat() { command cat "$@" | head -n 1; }; update_cron 3 "" || true')), 7)
            self.assertEqual(run('update_cron ""'), mine)

    def test_the_notification_address_moves_to_its_own_file(self) -> None:
        text = (PKG / "files" / "etc" / "init.d" / "karamazov").read_text(encoding="utf-8")
        body = text[text.index("move_notify_address() {"):text.index("prepare_dirs() {")]
        self.assertIn("move_notify_address\n\tconfig_load karamazov", text)
        self.assertIn('procd_add_reload_trigger "karamazov" "karamazov_notify"', text)
        # A stand-in for uci: one file for each value, and commit writes the settings file.
        uci = """uci() {
            [ "$1" = -q ] && shift
            case "$1" in
                get) cat "$T/$2" 2>/dev/null ;;
                changes) cat "$T/pending" 2>/dev/null ;;
                set) case "$2" in *notify_url=*) printf %s "${2#*=}" > "$T/${2%%=*}" ;; esac ;;
                delete) rm "$T/$2" ;;
                commit) [ "$2" != "$FAIL" ] || return 1
                        [ "$2" = karamazov ] || cat "$T/karamazov_notify.main.notify_url" > "$T/karamazov_notify" ;;
            esac; }"""
        url = "https://ntfy.example/x?a=b"
        for fail, pending, moved in (("", "", True), ("karamazov_notify", "", False), ("", "karamazov.main.mode='enforce'", False)):
            with tempfile.TemporaryDirectory() as tmp:
                old, new = Path(tmp) / "karamazov.main.notify_url", Path(tmp) / "karamazov_notify.main.notify_url"
                old.write_text(url)
                (Path(tmp) / "pending").write_text(pending)
                script = f"T={tmp}; FAIL={fail}\n{uci}\n{body.replace('/etc/config/', tmp + '/')}\nmove_notify_address; move_notify_address"
                subprocess.run(["sh", "-c", script], check=True)
                self.assertEqual(old.exists(), not moved, (fail, pending))
                if moved:
                    self.assertEqual(new.read_text(), url)
                self.assertEqual((Path(tmp) / "karamazov_notify").stat().st_mode & 0o77, 0)

    def test_makefiles_follow_sdk_conventions(self) -> None:
        versions = set()
        for mk in (PKG / "Makefile", DPID_PKG / "Makefile", LUCI / "Makefile"):
            text = mk.read_text(encoding="utf-8")
            self.assertIn("include $(TOPDIR)/rules.mk", text, mk)
            version = _make_var(text, "PKG_VERSION")
            self.assertRegex(version, r"^\d+\.\d+\.\d+$", mk)  # apk (25.12+) needs a plain version
            self.assertRegex(_make_var(text, "PKG_RELEASE"), r"^\d+$", mk)
            self.assertEqual(_make_var(text, "PKG_LICENSE"), "BSD-2-Clause", mk)
            self.assertIn("BuildPackage", text, mk)  # the feed scanner looks for it
            versions.add(version)
        self.assertEqual(versions, {kow.VERSION})
        core = (PKG / "Makefile").read_text(encoding="utf-8")
        self.assertIn("PKGARCH:=all", core)
        for dep in ("python3-light", "python3-sqlite3", "python3-openssl", "firewall4", "conntrack"):
            self.assertIn(f"+{dep}", core)
        self.assertIn("/etc/config/karamazov\n/etc/config/karamazov_notify\n", core.split("conffiles", 1)[1])
        self.assertIn("./files/etc/config/karamazov_notify $(1)/etc/config/", core)
        self.assertIn("LUCI_PKGARCH:=all", (LUCI / "Makefile").read_text(encoding="utf-8"))
        self.assertIn("+libndpi", (DPID_PKG / "Makefile").read_text(encoding="utf-8"))

    def test_installed_sources_exist(self) -> None:
        core = (PKG / "Makefile").read_text(encoding="utf-8")
        groups = {
            "HEURISTICS_MODULES": REPO_ROOT / "daemon" / "karamazov-heuristics",
            "ML_MODULES": REPO_ROOT / "daemon" / "karamazov-ml",
            "SCRIPT_MODULES": SCRIPTS,
            "SCRIPT_DATA": SCRIPTS,
        }
        for var, base in groups.items():
            names = _make_var(core, var).split()
            self.assertTrue(names, var)
            for name in names:
                self.assertTrue((base / name).is_file(), f"{var}: {name}")
        # Every module the heuristics engine imports from its own directory is packaged.
        local = {p.stem for p in (REPO_ROOT / "daemon" / "karamazov-heuristics").glob("*.py")}
        tree = ast.parse((REPO_ROOT / "daemon" / "karamazov-heuristics" / "engine.py").read_text(encoding="utf-8"))
        imported = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        imported |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        packaged = {Path(n).stem for n in _make_var(core, "HEURISTICS_MODULES").split()}
        self.assertEqual((imported & local) - packaged, set())

    def test_shell_scripts_parse(self) -> None:
        sh = shutil.which("sh")
        self.assertIsNotNone(sh)
        scripts = [PKG / "files" / "etc" / "init.d" / "karamazov", PKG / "files" / "usr" / "sbin" / "karamazov",
                   PKG / "files" / "etc" / "uci-defaults" / "90-karamazov",
                   LUCI / "root" / "usr" / "libexec" / "rpcd" / "luci.karamazov",
                   LUCI / "root" / "etc" / "uci-defaults" / "95-luci-app-karamazov"]
        for script in scripts:
            proc = subprocess.run([sh, "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"{script}: {proc.stderr}")
            self.assertTrue(script.read_text(encoding="utf-8").startswith("#!/bin/sh"), script)

    def test_init_script_is_procd_and_drops_privileges(self) -> None:
        text = (PKG / "files" / "etc" / "init.d" / "karamazov").read_text(encoding="utf-8")
        self.assertIn("USE_PROCD=1", text)
        heur = text.split("procd_open_instance heuristics", 1)[1].split("procd_close_instance", 1)[0]
        self.assertIn('procd_set_param user "$SVC_USER"', heur)
        # Without this procd keeps the old process when only the settings file changed.
        self.assertIn('procd_set_param file "$RUN_ETC/heuristics.json" "$RUN_ETC/protected-nets.conf"', heur)
        self.assertIn("SVC_USER=karamazov", text)
        self.assertIn("no_new_privs", text)
        # A service that crashed several times is still started again.
        respawn = re.findall(r"procd_set_param respawn (.+)", text)
        self.assertEqual(len(respawn), text.count("procd_open_instance") - 1)  # the feed update ends by itself
        self.assertTrue(all(r.split()[2] == "0" for r in respawn), respawn)
        # A download that failed is repeated, and a new choice of feeds starts one.
        feeds = text.split("procd_open_instance feeds", 1)[1].split("procd_close_instance", 1)[0]
        self.assertIn("update-feeds && exit", feeds)
        self.assertIn('procd_set_param file "$RUN_ETC/feeds-wanted"', feeds)
        # A table that is made anew is empty: the enforcer has to start again and fill it.
        enforcer = text.split("procd_open_instance enforcer", 1)[1].split("procd_close_instance", 1)[0]
        self.assertIn('"$RUN_ETC/table-made"', enforcer)
        self.assertIn('> "$RUN_ETC/table-made"', text.split("load_table() {", 1)[1].split("\n}", 1)[0])
        check = text.split("\ncheck() {", 1)[1].split("\n}", 1)[0]
        self.assertIn("if ! running; then", check)
        self.assertIn("/etc/init.d/karamazov check $CRON_TAG", text)
        # Stopped or switched off means not blocking: firewall table and DNS list both go.
        stopped = text.split("service_stopped() {", 1)[1].split("\n}", 1)[0]
        self.assertIn("nft delete table inet karamazov", stopped)
        self.assertIn("remove_dns", stopped)
        self.assertIn("apply_dns", text.split("start_service() {", 1)[1])
        prerm = (PKG / "Makefile").read_text(encoding="utf-8").split("define Package/karamazov/prerm", 1)[1]
        self.assertIn("karamazov-dnsbl.conf", prerm)
        self.assertIn("nft delete table inet karamazov", prerm)

    def test_rpcd_plugin_validates_inputs(self) -> None:
        text = (LUCI / "root" / "usr" / "libexec" / "rpcd" / "luci.karamazov").read_text(encoding="utf-8")
        self.assertIn("*[!0-9A-Fa-f.:/]*", text)  # unban target
        self.assertNotIn("eval ", text)
        # Each method the ACL grants exists in the plugin, and nothing more is exposed.
        acl = json.loads((LUCI / "root" / "usr" / "share" / "rpcd" / "acl.d" /
                          "luci-app-karamazov.json").read_text(encoding="utf-8"))["luci-app-karamazov"]
        read = set(acl["read"]["ubus"]["luci.karamazov"])
        write = set(acl["write"]["ubus"]["luci.karamazov"])
        self.assertEqual(read, {"overview", "feeds", "training_preview"})
        self.assertEqual(write, {"ban", "unban", "false_alarm", "confirm_attack", "unsilence", "update_feeds", "test_notify", "training_delete",
                                 "training_join"})
        self.assertIn("*[!0-9]*) fail \"invalid id\"", text)
        # Whoever may only look cannot read the address for notifications.
        self.assertEqual(acl["read"]["uci"], ["karamazov"])
        self.assertEqual(acl["write"]["uci"], {"karamazov": ["write"], "karamazov_notify": ["read", "write"]})
        page = (LUCI / "htdocs/luci-static/resources/view/karamazov/settings.js").read_text(encoding="utf-8")
        option = page.split("'notify_url'", 1)[1].split("s.taboption", 1)[0]
        self.assertIn("o.uciconfig = 'karamazov_notify';", option)
        self.assertIn("m.chain('karamazov_notify');", page)
        self.assertNotIn("file", acl["read"])
        self.assertNotIn("file", acl["write"])
        for method in read | write:
            self.assertRegex(text, rf"\n\t\t\t(\w+\|)*{method}(\|\w+)*\)")

    def test_luci_views_and_menu(self) -> None:
        menu = json.loads((LUCI / "root" / "usr" / "share" / "luci" / "menu.d" /
                           "luci-app-karamazov.json").read_text(encoding="utf-8"))
        views = LUCI / "htdocs" / "luci-static" / "resources" / "view"
        for entry in menu.values():
            action = entry["action"]
            if action["type"] == "view":
                self.assertTrue((views / f"{action['path']}.js").is_file(), action["path"])
        for js in views.rglob("*.js"):
            text = js.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("'use strict';"), js)
            for bad in ("innerHTML", "eval(", "document.write"):
                self.assertNotIn(bad, text, js)

    def test_luci_js_syntax(self) -> None:
        node = shutil.which("node")
        self.assertIsNotNone(node, "Node.js is needed to check the LuCI views")
        views = LUCI / "htdocs" / "luci-static" / "resources" / "view"
        for js in views.rglob("*.js"):
            # LuCI views are function bodies ending in `return view.extend(...)`: wrap to check them.
            src = "(function(){\n" + js.read_text(encoding="utf-8") + "\n});\n"
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
                fh.write(src)
                path = fh.name
            try:
                proc = subprocess.run([node, "--check", path], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, f"{js}: {proc.stderr}")
            finally:
                Path(path).unlink()

    def test_uci_defaults_config_parses(self) -> None:
        text = (PKG / "files" / "etc" / "config" / "karamazov").read_text(encoding="utf-8")
        self.assertIn("config karamazov 'main'", text)
        self.assertRegex(text, r"option enabled '0'")
        self.assertRegex(text, r"option mode 'monitor'")
        self.assertRegex(text, r"option ml_self_learning '0'")
        self.assertRegex(text, r"option ml_adaptive '1'")

    def test_python_sources_parse_as_python_310(self) -> None:
        files = list((PKG / "files" / "lib").glob("*.py")) + [
            REPO_ROOT / "daemon" / "karamazov-heuristics" / "sources.py",
            REPO_ROOT / "daemon" / "karamazov-heuristics" / "engine.py",
            REPO_ROOT / "daemon" / "karamazov-enforcer" / "karamazov_enforcer.py",
            REPO_ROOT / "daemon" / "karamazov-enforcer" / "root_helper.py",
            REPO_ROOT / "daemon" / "karamazov-enforcer" / "own_addresses.py",
            SCRIPTS / "notifier.py", SCRIPTS / "drop_root.py",
        ]
        for f in files:
            ast.parse(f.read_text(encoding="utf-8"), filename=str(f), feature_version=(3, 10))

    def test_workflow_builds_every_release_line(self) -> None:
        wf = (REPO_ROOT / ".github" / "workflows" / "openwrt.yml").read_text(encoding="utf-8")
        for rel in ("22.03", "23.05", "24.10", "25.12"):
            self.assertIn(f"'{rel}.", wf)
        for line in wf.splitlines():
            if "uses:" in line and "./" not in line:
                self.assertRegex(line, r"@[0-9a-f]{40}\b", line)

    def test_release_expects_the_compiled_packages_that_are_built(self) -> None:
        flows = REPO_ROOT / ".github" / "workflows"
        wf = (flows / "openwrt.yml").read_text(encoding="utf-8")
        built = re.findall(r"release: \[ '([\d.]+)' \]\n(?: +#.*\n)* +arch: \[ (\S+) \]\n", wf)
        self.assertEqual(len(built), 2, "karamazov-dpid and karamazov-ips, one processor each")
        self.assertEqual(wf.count(" arch: "), 2)
        self.assertEqual(len(set(built)), 1)
        release, cpu = built[0]
        text = (flows / "release.yml").read_text(encoding="utf-8")
        self.assertIn(f"cpu={cpu}\n", text)
        for package in ("karamazov-dpid", "karamazov-ips"):
            self.assertIn(f'"{release.rsplit(".", 1)[0]}_${{cpu}}_{package}-', text)


if __name__ == "__main__":
    unittest.main()
