#!/usr/bin/env python3
"""Intrusion prevention on OpenWrt: its rules, firewall chains, settings, and how findings use its alerts."""

from __future__ import annotations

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
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
PKG = REPO_ROOT / "openwrt" / "karamazov"
IPS = REPO_ROOT / "openwrt" / "karamazov-ips"
sys.path.insert(0, str(PKG / "files" / "lib"))
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-heuristics"))
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-ml"))
import karamazov_openwrt as kow  # noqa: E402
from detectors import Finding, HeuristicDetectors  # noqa: E402
from incidents import Incidents  # noqa: E402

FW4 = """table inet fw4 {
	chain forward { # handle 2
		type filter hook forward priority filter; policy drop;
		meta l4proto { tcp, udp } %sflow add @ft # handle 90
		ct state established,related accept comment "!fw4: Allow forwarded established and related flows" # handle 91
	}
}
"""


def iface(name: str, net: str, mask: int, routes: tuple[tuple[str, int], ...] = (), **more: object) -> dict[str, object]:
    return {"interface": name, "l3_device": more.pop("device", name), "ipv4-address": [{"address": net, "mask": mask}],
            "route": [{"target": t, "mask": m} for t, m in routes], **more}


LAN = iface("lan", "192.168.1.1", 24, device="br-lan",
            **{"ipv6-prefix-assignment": [{"address": "2001:db8:5::", "mask": 60, "local-address": {"address": "2001:db8:5::1"}}]})
WAN = iface("wan", "192.168.0.2", 24, (("0.0.0.0", 0),), device="eth1")
VPN = iface("office", "10.8.0.1", 24, (("172.16.4.0", 22),), device="wg0")


class TestRules(unittest.TestCase):
    def test_the_rules_file_is_what_the_generator_writes(self) -> None:
        out = subprocess.run([sys.executable, "-B", str(IPS / "make_rules.py")], capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout, (IPS / "files" / "ips.rules").read_text(encoding="utf-8"),
                         "run openwrt/karamazov-ips/make_rules.py > openwrt/karamazov-ips/files/ips.rules")

    def test_numbers_are_unique_and_our_own(self) -> None:
        text = (IPS / "files" / "ips.rules").read_text(encoding="utf-8")
        rules = [line for line in text.splitlines() if line and not line.startswith("#")]
        sids = [int(m) for m in re.findall(r"; sid:(\d+);", text)]
        self.assertEqual(len(rules), len(sids))
        self.assertEqual(len(sids), len(set(sids)))
        self.assertTrue(all(4466000 <= s < 4566000 for s in sids))

    def test_the_user_file_starts_without_rules(self) -> None:
        self.assertFalse(kow.has_local_rules(IPS / "files" / "ips-local.rules"))
        with tempfile.TemporaryDirectory() as tmp:
            own = Path(tmp) / "r"
            own.write_text("# note\n\nalert tcp any any -> any any (sid:1;)\n", encoding="utf-8")
            self.assertTrue(kow.has_local_rules(own))
            self.assertFalse(kow.has_local_rules(Path(tmp) / "missing"))


class TestFirewall(unittest.TestCase):
    def test_detect_copies_and_prevent_holds(self) -> None:
        detect, prevent = (kow.render_ips_nft(m, ["eth1"]) for m in ("detect", "prevent"))
        self.assertNotIn("queue num", detect)
        self.assertIn("log group 77 ", detect)
        self.assertNotIn("log group", prevent)
        # A held packet passes when the program is not there.
        self.assertTrue(all(r.endswith(" bypass") for r in re.findall(r"queue num .*", prevent)))
        for text in (detect, prevent):
            # Only a flood of first packets with data is stopped here: the program would not see all of them.
            stops = [line for line in text.splitlines() if re.search(r"\b(drop|reject)\b", line)]
            self.assertTrue(all("tcp option fastopen exists drop" in line for line in stops), stops)
            self.assertEqual(bool(stops), text is prevent)

    def test_only_the_beginning_of_a_connection_is_read(self) -> None:
        for extra in (False, True):
            for line in kow.render_ips_nft("prevent", ["eth1"], extra).splitlines():
                if "queue num" in line:
                    # Not "packets < n": without packet counters that would be every packet.
                    self.assertRegex(line, r"packets 1-\d+ queue|limit rate 500/second|ct state new .* tcp option fastopen exists limit rate 200/second burst 200 packets queue", line)

    def test_off_takes_the_chains_away_and_works_when_there_are_none(self) -> None:
        text = kow.render_ips_nft("off", ["eth1"])
        for name, _hook in kow.IPS_CHAINS:
            self.assertLess(text.index(f"chain {name} {{"), text.index(f"delete chain inet karamazov {name}"))
        self.assertNotIn("queue", text)

    def test_without_an_internet_side_only_forwarded_calls_are_read(self) -> None:
        text = kow.render_ips_nft("detect", [])
        self.assertNotIn("{  }", text)
        self.assertEqual(text.count("log group"), 1)

    def test_the_urgent_mark_is_cleared_before_a_packet_is_read(self) -> None:
        for extra in (False, True):
            lines = kow.render_ips_nft("prevent", ["eth1"], extra).splitlines()
            for i, line in enumerate(lines):
                if "ct original packets" in line and "queue num" in line and "udp" not in line:
                    start = line.split("queue num")[0]
                    self.assertEqual(lines[i - 1], start + "tcp flags & urg == urg @th,104,8 set @th,104,8 & 0xdf")
            self.assertNotIn("urg", kow.render_ips_nft("detect", ["eth1"], extra))

    def test_nft_accepts_the_chains(self) -> None:
        nft = shutil.which("nft")
        if nft is None:
            return  # test_only_the_beginning_of_a_connection_is_read covers what can be checked without it
        root = [] if os.geteuid() == 0 else ["sudo", "-n"]
        for mode in ("off", "detect", "prevent"):
            text = kow.render_ips_nft(mode, ["eth1", "pppoe-wan"], mode == "detect")
            proc = subprocess.run([*root, nft, "-c", "-f", "-"], input=text, capture_output=True, text=True, check=False)
            errors = [e for e in proc.stderr.splitlines() if "Error" in e]
            # A test computer's kernel may lack the queue; the syntax is checked before that.
            self.assertFalse([e for e in errors if "No such file or directory" not in e and "Operation not supported" not in e], proc.stderr)

    def test_offloading_waits_while_packets_are_read(self) -> None:
        change = kow.offload_changes(FW4 % "", True)
        self.assertEqual(change, ["replace rule inet fw4 forward handle 90 meta l4proto { tcp, udp } ct packets > 60 flow add @ft"])
        waiting = FW4 % "ct packets > 60 "
        self.assertEqual(kow.offload_changes(waiting, True), [])
        self.assertEqual(kow.offload_changes(waiting, False), ["replace rule inet fw4 forward handle 90 meta l4proto { tcp, udp } flow add @ft"])
        self.assertEqual(kow.offload_changes(FW4 % "", False), [])
        self.assertEqual(kow.offload_changes("", True), [])


    def test_offloading_can_be_put_back_whatever_the_settings_say(self) -> None:
        calls: list[list[str]] = []

        def run(cmd: list[str]) -> str:
            calls.append(cmd)
            return FW4 % "ct packets > 60 " if "-a" in cmd else ""

        self.assertEqual(kow.cmd_ips_offload(False, run)["changed"], 1)
        self.assertNotIn("ct packets", calls[-1][1])
        self.assertFalse([c for c in calls if c[0] == "uci"])
        init = (PKG / "files" / "etc" / "init.d" / "karamazov").read_text(encoding="utf-8")
        self.assertIn("offload_at_once", init.split("service_stopped() {", 1)[1].split("\n}", 1)[0])

    def test_numbers_of_a_stopped_program_are_not_shown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stats = Path(tmp) / "s"
            for age, shown in ((5, True), (600, False)):
                stats.write_text(json.dumps({"packets": 7, "time": int(time.time()) - age}), encoding="utf-8")
                with mock.patch.object(kow, "IPS_STATS", stats):
                    self.assertEqual("packets" in kow.ips_status({"ips": "detect"}, lambda cmd: ""), shown)


class TestSettings(unittest.TestCase):
    def options(self, **values: str) -> dict[str, object]:
        lines = ["karamazov.main=karamazov"] + [f"karamazov.main.{k}='{v}'" for k, v in values.items()]
        return kow.main_options(kow.parse_uci_show("\n".join(lines) + "\n"))

    def test_off_unless_asked_for(self) -> None:
        self.assertEqual(self.options()["ips"], "off")
        self.assertEqual(self.options(ips="maximum", mode="enforce")["ips"], "off")
        self.assertRegex((PKG / "files" / "etc" / "config" / "karamazov").read_text(encoding="utf-8"), r"option ips 'off'")

    def test_monitor_never_holds_packets(self) -> None:
        self.assertEqual(self.options(ips="prevent")["ips"], "detect")
        self.assertEqual(self.options(ips="prevent", mode="enforce")["ips"], "prevent")

    def test_exceptions_and_disabled_rules_are_numbers_and_networks_only(self) -> None:
        opts = {"ips_exception": ["192.168.1.20", "2001:db8::/64", "192.168.1.20/32", "0.0.0.0/0", "::/0", "x; reboot", "10.1.2.3/8"],
                "ips_disabled_rule": ["4551529", "4551529", "1 02", "-3", "7;id", "", "99999999999"]}
        self.assertEqual(kow.ips_exceptions(opts), ["192.168.1.20/32", "2001:db8::/64", "10.0.0.0/8"])
        self.assertEqual(kow.ips_disabled_rules(opts), ["4551529", "1", "2"])
        self.assertEqual((kow.ips_exceptions({}), kow.ips_disabled_rules({})), ([], []))
        self.assertEqual(len(kow.ips_exceptions({"ips_exception": [f"192.0.2.{i}" for i in range(200)]})), kow.MAX_IPS_EXCEPTIONS)

    def test_render_writes_what_the_start_script_reads(self) -> None:
        uci = ("karamazov.main=karamazov\nkaramazov.main.ips_exception='192.168.1.20' '10.9.0.0/16'\n"
               "karamazov.main.ips_disabled_rule='4551529'\n")
        with tempfile.TemporaryDirectory() as tmp:
            kow.cmd_render(lambda cmd: uci if cmd[0] == "uci" else "", Path(tmp) / "run", Path(tmp) / "custom")
            self.assertEqual((Path(tmp) / "run" / "ips.spare").read_text(encoding="utf-8"), "192.168.1.20/32,10.9.0.0/16\n")
            self.assertEqual((Path(tmp) / "run" / "ips.without").read_text(encoding="utf-8"), "4551529\n")
        init = (PKG / "files" / "etc" / "init.d" / "karamazov").read_text(encoding="utf-8")
        for name, option in (("ips.spare", "--spare"), ("ips.without", "--without")):
            self.assertRegex(init, rf'cat "\$RUN_ETC/{name}"[^\n]*\n[^\n]*{option} \$i"')

    def test_nothing_is_read_without_the_program(self) -> None:
        opts = self.options(ips="detect", enabled="1")
        with mock.patch.object(kow, "IPS_PROGRAM", Path("/nonexistent")):
            self.assertEqual(kow.ips_mode(opts), "off")
        with mock.patch.object(kow, "IPS_PROGRAM", Path("/")):
            self.assertEqual(kow.ips_mode(opts), "detect")
            self.assertEqual(kow.ips_mode(self.options(ips="detect")), "off")

    def test_the_network_in_front_of_the_router_is_not_home(self) -> None:
        self.assertEqual(kow.wan_devices([LAN, WAN, VPN]), ["eth1"])
        home = kow.home_networks([LAN, WAN, VPN])
        for net in ("192.168.1.0/24", "2001:db8:5::/60", "10.8.0.0/24", "172.16.4.0/22", "192.168.0.2"):
            self.assertIn(net, home)
        self.assertNotIn("192.168.0.0/24", home)
        self.assertNotIn("0.0.0.0/0", home)

    def test_a_device_name_cannot_carry_rules(self) -> None:
        bad = iface("wan", "192.0.2.2", 24, (("0.0.0.0", 0),), device='eth1" } accept #')
        self.assertEqual(kow.wan_devices([bad]), [])
        alias = iface("wan", "192.0.2.2", 24, (("0.0.0.0", 0),), device="eth0:1")
        self.assertEqual(kow.wan_devices([alias]), ["eth0:1"])

    def test_the_program_starts_with_one_right(self) -> None:
        caps = json.loads((PKG / "files" / "etc" / "capabilities" / "karamazov-ips.json").read_text(encoding="utf-8"))
        for kind in ("bounding", "effective", "permitted", "inheritable", "ambient"):
            self.assertEqual(caps[kind], ["CAP_NET_ADMIN"], kind)
        init = (PKG / "files" / "etc" / "init.d" / "karamazov").read_text(encoding="utf-8")
        block = init.split("procd_open_instance ips", 1)[1].split("procd_close_instance", 1)[0]
        self.assertIn("confine karamazov-ips", block)
        self.assertIn('procd_set_param user "$SVC_USER"', block)
        self.assertIn('--user "$SVC_USER"', block)

    def test_package_version_and_files(self) -> None:
        mk = (IPS / "Makefile").read_text(encoding="utf-8")
        self.assertIn(f"PKG_VERSION:={kow.VERSION}\n", mk)
        self.assertIn("/etc/karamazov/ips-local.rules", mk.split("conffiles", 1)[1].split("endef", 1)[0])
        script = REPO_ROOT / "deploy" / "build_rust_ips.sh"
        self.assertEqual(subprocess.run(["bash", "-n", str(script)], check=False).returncode, 0)
        workflow = (REPO_ROOT / ".github" / "workflows" / "openwrt.yml").read_text(encoding="utf-8")
        self.assertIn("deploy/build_rust_ips.sh", workflow)


class TestFindings(unittest.TestCase):
    """An alert about a sender that never proved its address must not count as evidence against that address."""

    def finding(self, turned: bool = False, proto: str = "UDP", **alert: object) -> Finding:
        event = {"event_type": "alert", "timestamp": "2026-12-23T12:00:00.000000+0000", "src_ip": "203.0.113.7", "src_port": 4000,
                 "dest_ip": "192.168.1.20", "dest_port": 53413, "proto": proto,
                 "alert": {"action": "blocked", "signature_id": 4466001, "signature": "KARAMAZOV test", "severity": 1, **alert}}
        if turned:
            event.update(src_ip=event["dest_ip"], dest_ip=event["src_ip"])
        found = [f for f in HeuristicDetectors().process_event(event) if f.detector == "ids_alert"]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_who_is_attacked_from_here_is_not_blocked(self) -> None:
        for category in ("web-application-attack", "attempted-admin", "Attempted Administrator Privilege Gain", "Web Application Attack"):
            attack = self.finding(turned=True, category=category)
            self.assertIs(attack.evidence.get("victim"), True, category)
            other = self.finding(turned=True, category="trojan-activity")
            other.detector, other.evidence = "dpi_verdict", {"behaviour": "risk", "about": "x"}
            i = Incidents()
            i.judge(other, "203.0.113.7", True)
            self.assertIn("attacked", i.judge(attack, "203.0.113.7", True).hold)
            self.assertIn("attacked", i.judge(attack, "203.0.113.7", True).hold)  # nor when it goes on
            self.assertTrue(i.judge(other, "203.0.113.7", True).hold)             # nor does it confirm another finding
            # The other way round it is the attacker, and a call home is no attack on the other end.
            self.assertNotIn("victim", self.finding(category=category).evidence)
        self.assertNotIn("victim", self.finding(turned=True, category="trojan-activity").evidence)
        self.assertNotIn("victim", self.finding(turned=True, category="successful-admin").evidence)

    def test_a_finding_shows_the_number_that_switches_the_rule_off(self) -> None:
        self.assertTrue(self.finding(signature_id=4551529).summary.endswith(" (rule 4551529)"))

    def test_a_made_up_sender_is_marked(self) -> None:
        self.assertIs(self.finding(proven=False).evidence.get("unconfirmed"), True)
        self.assertNotIn("unconfirmed", self.finding(proven=True).evidence)
        self.assertIn("stopped", self.finding().summary)
        self.assertNotIn("stopped", self.finding(action="allowed").summary)
        # Suricata does not say. Its alerts on TCP come from connections; a lone UDP packet can carry any sender.
        self.assertNotIn("unconfirmed", self.finding(proto="TCP").evidence)
        self.assertIs(self.finding().evidence.get("unconfirmed"), True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
