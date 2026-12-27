"""Behaviour that may block without a second kind of evidence, and harmless behaviour that must not.

Offline tests: no sockets, no services, no attack traffic. Public addresses are documentation ranges.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-heuristics"))
sys.path.insert(0, str(REPO_ROOT / "tests"))

import inbound_sim  # noqa: E402
from detectors import Finding, HeuristicDetectors  # noqa: E402
from engine import HeuristicEngine  # noqa: E402
from flow_rules import Capped, FlowRules  # noqa: E402
from incidents import Incidents  # noqa: E402
from login_rules import LoginRules, OpenTunnels  # noqa: E402
from responder import GraduatedResponder  # noqa: E402
from sources import parse_conntrack_line  # noqa: E402

PC, NAS, TV, USUAL, BAD, OTHER = "10.9.0.5", "10.9.0.9", "10.9.0.11", "198.51.100.7", "203.0.113.66", "203.0.113.90"
NEEDS = "needs a second kind of evidence"
DAY = 86400.0


def flow(ts, src=PC, dst=USUAL, port=443, up=500, down=5000, pkts_in=6, proto="TCP", age=2):
    return {"src_ip": src, "dst_ip": dst, "dst_port": port, "ts": ts, "event_type": "flow", "proto": proto, "app_proto": "",
            "bytes_out": up, "bytes_in": down, "pkts_in": pkts_in, "age": age, "dns_query": "", "kernel": True}


class Net:
    """The rules, incidents and the responder, after two ordinary days."""

    def __init__(self, days=2, own=False, protected=(), allowed=True):
        self.rules = FlowRules(lambda ip: ip.startswith("10."))
        self.inc = Incidents(lambda ip: ip in protected, self.rules.known_destination, self.rules.is_inside, allowed)
        self.sent = []
        self.responder = GraduatedResponder(zone_modes={"LAN": "enforce"}, allow_internal_ban=own,
                                            enforcer_sender=lambda p: self.sent.append(p) or {"ok": True})
        self.responder.is_inside = self.rules.is_inside
        self.t = 1000.0
        for i in range(int(days * 96)):
            self.t += 900
            for src in (PC, NAS, TV):
                self.see(flow(self.t, src))

    def see(self, f):
        """[(behaviour, why not blocked)] of one record."""
        out = []
        for x in self.rules.observe(f):
            g = Finding(x["detector"], x["mitre_id"], x["score"], f["src_ip"], f["dst_ip"], f["dst_port"], f["proto"], "LAN", "", "",
                        x["summary"], f["ts"], {**x["evidence"], "about": x["about"], **({"by_kernel": True} if f["kernel"] else {})})
            v = self.inc.judge(g, self.responder.ban_target(g), not self.rules.is_inside(g.src_ip))
            self.responder.handle_finding(g, hold=v.hold)
            out.append((g.evidence["behaviour"], v.hold))
            self.last = g, v
        return out

    def banned(self):
        return {p["ip"] for p in self.sent if p["action"] == "ban"}

    def guess(self, n=40, src=BAD, dst=NAS, port=22, size=3500, every=5, answers=7, **kw):
        out = []
        for _ in range(n):
            self.t += every
            out += self.see(flow(self.t, src, dst, port, size * .4, size * .6, answers) | kw)
        return out


class TestSetting(unittest.TestCase):
    def test_off_by_default_and_then_nothing_is_blocked(self):
        self.assertFalse(Incidents().block_behaviour)
        self.assertFalse(Incidents(block_behaviour="1").block_behaviour)
        self.assertFalse(HeuristicEngine().incidents.block_behaviour)
        self.assertTrue(HeuristicEngine(block_behaviour=True).incidents.block_behaviour)
        for allowed in (False, True):
            net = Net(allowed=allowed)
            seen = net.guess()
            net.t += 60
            seen += net.see(flow(net.t, BAD, NAS, 22, 90_000, 400_000, 300))
            for _ in range(1100):
                net.t += .05
                seen += net.see({**flow(net.t + 30, TV, OTHER, 80, 60, 0, 0, age=0), "begun": net.t, "timed": True})
            self.assertLessEqual({"outside_logins", "guessed_login", "flood"}, {b for b, _ in seen})  # reported in both cases
            self.assertEqual(net.banned(), {BAD, OTHER} if allowed else set())
            if not allowed:
                self.assertEqual({why for _, why in seen}, {NEEDS})


class TestGuessingFromOutside(unittest.TestCase):
    def test_guessing_blocks_the_address_that_guesses(self):
        net = Net()
        found = net.guess()
        self.assertEqual(set(found), {("outside_logins", "")})
        self.assertEqual(net.banned(), {BAD})
        ban = next(p for p in net.sent if p["action"] == "ban")
        self.assertEqual((ban["ttl"], ban["crowdsec_sync"]), (900, False))
        self.assertEqual(net.last[0].evidence["block_reason"], "guesses passwords here")

    def test_a_made_up_address_cannot_be_blocked(self):
        """Without a complete connection the source may be anybody."""
        net = Net()
        for i in range(400):
            net.t += 1
            net.see(flow(net.t, OTHER, NAS, 22, 60, 60, i % 3))
        self.assertEqual(net.banned(), set())

    # A server that was called with a made-up address, as recorded with OpenSSH 9.6 on Linux 6.18 (bytes out, bytes in,
    # answers): its first answer repeated; made larger by IP options; answers to wrong acknowledgements.
    FORGED = ((1640, 360, 6), (860, 360, 6), (900, 600, 6), (2644, 714, 11), (2560, 7000, 60))

    def test_a_made_up_address_with_many_answers_is_only_reported(self):
        for up, down, answers in self.FORGED:
            for hosts in ([NAS], [f"10.9.1.{i}" for i in range(8)]):  # many tries, and five local addresses
                with self.subTest(up=up, down=down, hosts=len(hosts)):
                    net, holds = Net(), set()
                    for i in range(48):
                        net.t += 5 if len(hosts) == 1 else 60
                        for port in (21, 22, 23, 3389, 5900):
                            out = net.see(flow(net.t, OTHER, hosts[i % len(hosts)], port, up, down, answers))
                            holds |= {h for b, h in out if b == "outside_logins"}
                    self.assertEqual(holds, {"the address may be made up"})
                    out = net.see(flow(net.t + 5, OTHER, NAS, 22, 5e6, 9000, 90))  # as if it got in
                    self.assertLessEqual(set(out), {("guessed_login", "the address may be made up")})
                    self.assertEqual(net.banned(), set())
                    self.assertFalse(net.inc.pointing.get(OTHER))  # nor does it count towards a block with a second sign

    def test_a_real_guesser_is_blocked_after_made_up_records(self):
        net = Net()
        self.assertEqual({h for _, h in net.guess(size=2000, answers=20)}, {"the address may be made up"})
        self.assertIn(("outside_logins", ""), net.guess(size=3500, answers=7))
        self.assertEqual(net.banned(), {BAD})

    # (bytes out, bytes in, answers) as recorded by Suricata with OpenSSH 9.6 and Paramiko
    REFUSED, HONEST, ZEROS = (4123, 3921, 13), (3603, 3997, 17), (82830, 1923, 28)

    def ssh(self, net, record, n, every, src=BAD, hosts=(NAS,)):
        out = []
        for i in range(n):
            net.t += every
            who = src(i) if callable(src) else src
            out += net.see(flow(net.t, who, hosts[i % len(hosts)], 22, *record))
        return out

    def test_a_look_at_each_server_is_not_blocked(self):
        hosts = [f"10.9.0.{i}" for i in range(20, 25)]
        net = Net()
        self.assertEqual(self.ssh(net, self.HONEST, 5, 3, hosts=hosts), [])
        self.assertEqual({h for _, h in self.ssh(net, self.HONEST, 20, 60, hosts=hosts)}, {NEEDS})
        self.assertEqual(self.ssh(net, (50000, 4000000, 900), 1, 60), [])  # nor is the next session a break-in
        self.assertEqual(net.banned(), set())

    def test_the_refused_logins_of_a_plain_client_count(self):
        net = Net()
        self.ssh(net, self.REFUSED, 40, 5)
        self.assertEqual(net.banned(), {BAD})

    def test_much_data_from_outside_excuses_nobody(self):
        net = Net()
        self.ssh(net, self.ZEROS, 1, 5)
        self.ssh(net, self.REFUSED, 40, 5)
        self.assertEqual(net.banned(), {BAD})
        net = Net()
        self.ssh(net, (9000, 40000, 60), 1, 5)
        self.assertEqual(self.ssh(net, self.REFUSED, 40, 5), [])

    def test_the_addresses_of_one_line_count_together(self):
        net = Net()
        self.assertEqual({h for _, h in self.ssh(net, self.REFUSED, 100, 5, lambda i: f"2001:db8:1:2::{i + 1:x}")}, {NEEDS})
        self.assertEqual(self.ssh(net, (50000, 4000000, 900), 1, 5, "2001:db8:1:2::ffff"), [("guessed_login", NEEDS)])
        self.assertEqual(net.banned(), set())  # each was used once
        self.ssh(net, self.REFUSED, 40, 5, "2001:db8:1:2::1")
        self.assertEqual(net.banned(), {"2001:db8:1:2::1"})
        net = Net()
        self.assertEqual(self.ssh(net, self.REFUSED, 40, 5, lambda i: f"2001:db8:1:{i + 1:x}::1"), [])

    def test_only_the_kernel_can_prove_a_connection(self):
        """Records of Suricata lead to notices only."""
        rules = HeuristicDetectors()
        read, rules._open_tunnels = rules._extract_fields, lambda: False
        self.assertTrue(read(parse_conntrack_line("[DESTROY] tcp 6 src=8.8.4.4 dst=10.9.0.9 sport=4000 dport=22 packets=9 bytes=1500 "
                                                  "src=10.9.0.9 dst=8.8.4.4 sport=22 dport=4000 packets=9 bytes=2000"))["kernel"])
        for source in (None, "", {"ip": "8.8.4.4"}, "suricata"):
            self.assertFalse(read({"event_type": "flow", "source": source})["kernel"])
        net = Net()
        self.assertEqual({h for _, h in net.guess(kernel=False)}, {"the address may be made up"})
        for _ in range(1500):
            net.t += .02
            net.see({**flow(net.t, TV, OTHER, 81, 60, 0, 0, age=0), "begun": net.t, "timed": True, "kernel": False})
        net.see({**flow(net.t, TV, OTHER, 81, 60, 0, 0, age=0), "begun": net.t, "timed": True})
        self.assertEqual(net.banned(), set())

    def test_no_block_where_the_router_ends_an_open_tunnel(self):
        with tempfile.TemporaryDirectory() as tmp:
            def device(name, kind, flags="0x1003", more=""):
                (Path(tmp) / name).mkdir()
                for file, text in (("type", kind), ("flags", flags), ("uevent", f"{more}INTERFACE={name}\n")):
                    (Path(tmp) / name / file).write_text(f"{text}\n")
            device("eth0", 1)
            device("wg0", 65534, more="DEVTYPE=wireguard\n")
            device("sit0", 776, "0x80")
            (Path(tmp) / "bonding_masters").write_text("bond0\n")
            self.assertFalse(OpenTunnels(tmp)())
            for name, kind, more in (("6in4-wan6", 776, ""), ("gre4-x", 778, ""), ("vx0", 1, "DEVTYPE=vxlan\n"), ("ds-wan", 769, ""),
                                     ("l2tpeth0", 1, "DEVTYPE=l2tpeth\n"), ("bareudp0", 65534, "DEVTYPE=bareudp\n")):
                device(name, kind, more=more)
                self.assertTrue(OpenTunnels(tmp)(), name)
                shutil.rmtree(Path(tmp) / name)
        self.assertTrue(OpenTunnels(tmp)())  # cannot be read
        rules = HeuristicDetectors()
        rules._open_tunnels = lambda: True
        self.assertFalse(rules._extract_fields({"event_type": "flow", "source": "conntrack"})["kernel"])

    def test_not_on_the_learning_day_nor_what_began_there(self):
        net = Net(days=.2)
        self.assertEqual(net.guess()[0], ("outside_logins", "still learning this network"))
        self.assertEqual(net.banned(), set())
        net.t += 86400
        for i in range(100):
            net.t += 900
            net.see(flow(net.t))
        self.assertNotIn("", {h for _, h in net.guess()})
        self.assertIs(net.last[0].evidence["since_start"], True)
        self.assertEqual(net.banned(), set())

    def test_a_forwarded_port_on_openwrt(self):
        """conntrack names the router's outside address first, and the device behind it in the answer."""
        line = ("[1750000000.1] [DESTROY] tcp 6 src={} dst=9.9.9.9 sport=4000 dport=2222 packets=9 bytes=1500 "
                "src=192.168.1.20 dst=8.8.4.4 sport=22 dport=4000 packets=9 bytes=2000 [ASSURED]")
        ev = parse_conntrack_line(line.format("8.8.4.4"))
        self.assertEqual((ev["src_ip"], ev["dest_ip"], ev["dest_port"]), ("8.8.4.4", "192.168.1.20", 22))
        ev = parse_conntrack_line(line.format("192.168.1.7"))  # a local lookup that the router sends elsewhere
        self.assertEqual((ev["dest_ip"], ev["dest_port"]), ("9.9.9.9", 2222))

    def test_connections_between_outside_addresses_say_nothing(self):
        self.assertEqual(Net().guess(dst=OTHER), [])

    def test_a_restart_makes_no_stranger_of_who_worked_here(self):
        admin, script, guesser = "203.0.113.70", "203.0.113.71", "2001:db8:7::9"

        def reload(net, tmp, change=None):
            net.rules.state_path = Path(tmp) / "state.json"
            net.rules.save(lambda path, text: path.write_text(text))
            text = net.rules.state_path.read_text()
            self.assertFalse([ip for ip in (admin, script, guesser, NAS, "2001:db8:7:") if ip in text])
            if change:
                net.rules.state_path.write_text(json.dumps(change(json.loads(text))))
            net.rules = FlowRules(lambda ip: ip.startswith("10."), state_path=net.rules.state_path)
            net.inc = Incidents(known_destination=net.rules.known_destination, is_own=net.rules.is_inside, block_behaviour=True)

        for change in (None, lambda st: {k: v for k, v in st.items() if k != "logins"}):  # and the state of 2.7.0
            net = Net(days=.2)
            net.guess(src=script)
            net.t += DAY
            for _ in range(100):
                net.t += 900
                net.see(flow(net.t))
            net.see(flow(net.t, admin, NAS, 22, 5e4, 4e6, 900))
            net.guess(src=guesser)
            net.sent.clear()
            with tempfile.TemporaryDirectory() as tmp:
                reload(net, tmp, change)
            self.assertFalse(net.rules.learning)
            later = net.see(flow(net.t + 60, guesser, NAS, 22, 5e4, 4e6, 900))
            net.t += 3600
            net.guess(src=admin)
            net.guess(src=script)
            self.assertEqual(net.banned() & {admin, script}, set() if change is None else {admin, script})
            self.assertEqual(later, [("guessed_login", "")] if change is None else [])

    def test_the_saved_state_is_small_and_damage_is_noticed(self):
        rules = LoginRules(Capped)
        rules.load({"workers": [[f"{i}", 9e9] for i in range(5000)], "served": [[f"{i}", "a", "ssh", 1] for i in range(5000)]}, 1000.0)
        self.assertLessEqual(len(rules.workers) + len(rules.served), 2048)
        self.assertEqual(set(rules.workers.values()), {1000.0})  # not in the future
        for bad in (7, {"workers": [["x"]]}, {"workers": [["x", float("nan")]]}, {"workers": [["x", "1"]]}, {"guessed": [[1, 2]]}):
            with self.assertRaises((ValueError, TypeError, AttributeError)):
                rules.load(bad, 1000.0)

    def test_only_ftp_that_moves_files_excuses_short_visits(self):
        ftp = {"port": 21, "size": 1700, "answers": 7}
        net = Net()
        net.guess(3, **ftp)
        net.see(flow(net.t, BAD, TV, 8443, 300, 300, 4))  # another device
        self.assertIn("outside_logins", {b for b, _ in net.guess(60, **ftp)})
        net = Net()
        net.guess(3, **ftp)
        net.see(flow(net.t, BAD, NAS, 8443, 300, 300, 4))  # one look at a port does not excuse a night of guessing
        self.assertIn("outside_logins", {b for b, _ in net.guess(60, **ftp)})
        net = Net()
        net.guess(3, **ftp)
        net.t += 3 * 86400
        net.see(flow(net.t, BAD, NAS, 40000, 3000, 200, 5))  # no file of a visit three days ago
        self.assertEqual(len(net.rules.logins.files), 0)
        net = Net()
        for _ in range(100):
            self.assertEqual(net.guess(2, **ftp), [])
            net.see(flow(net.t, BAD, NAS, 40000, 3000, 200, 5))

    def test_what_one_service_sent_excuses_no_other(self):
        net = Net()
        net.see(flow(net.t, BAD, NAS, 21, 900, 4000, 20))  # many wrong commands, each answered
        for dst, port, size in ((NAS, 3389, 60_000), (TV, 22, 3500)):
            self.assertIn("slow_outside_logins", {b for b, _ in net.guess(45, dst=dst, port=port, size=size, every=900)}, port)

    def test_protected_addresses_stay_open(self):
        net = Net(protected={BAD})
        net.guess()
        self.assertEqual(net.banned(), set())

    def test_a_session_after_guessing_is_told_about_the_device(self):
        net = Net()
        net.guess()
        found = net.see(flow(net.t + 60, BAD, NAS, 22, 5e4, 4e6, 900))
        self.assertEqual(found, [("guessed_login", "")])
        self.assertEqual(net.last[1].news, "incident")
        self.assertEqual(net.see(flow(net.t + 90, OTHER, NAS, 22, 5e4, 4e6, 900)), [])

    def test_kinds(self):
        for kind in inbound_sim.ATTACKS:
            suricata, kernel = ({inbound_sim.told(kind, f"t{i}", flags) for i in range(20)} for flags in (False, True))
            self.assertEqual(suricata, {"outside_logins?"}, kind)
            if kind == "guess_many_hosts":  # some are too slow for a block
                self.assertEqual(kernel, {"outside_logins", "outside_logins?"})
                continue
            sure = kind in ("guess_ssh", "guess_rdp")  # the others answer in packets too small to prove it
            self.assertEqual(kernel, {"outside_logins" + "?" * (not sure)}, kind)
        for kind in inbound_sim.HONEST:
            self.assertEqual({inbound_sim.told(kind, f"t{i}", flags) for i in range(20) for flags in (False, True)}, {""}, kind)

    def test_slow_kinds_are_reported_and_cannot_block(self):
        for kind, behaviour in zip(inbound_sim.SLOW_ATTACKS, ("slow_outside_logins?", "shared_outside_logins?"), strict=True):
            for i in range(10):
                self.assertEqual(inbound_sim.told(kind, f"t{i}", i % 2 == 0), behaviour, kind)

    def test_slow_guessing_from_one_address(self):
        """At SSH a script of the administrator can look the same, so it is listed without a notice. Nobody scripts a remote desktop."""
        for port, size, notice in ((22, 3500, ""), (3389, 60_000, "incident")):
            net = Net()
            self.assertEqual(net.guess(39, port=port, size=size, every=900), [])
            found = net.guess(1, port=port, size=size, every=900)
            self.assertEqual((found, net.last[1].news), ([("slow_outside_logins", NEEDS)], notice))
            self.assertEqual(net.last[0].evidence.get("hint", False), not notice)  # so no page counts it and no message is sent
            net.guess(20, port=port, size=size, every=900)
            self.assertEqual(net.last[1].news, "repeat")
            self.assertEqual(net.see(flow(net.t + 60, BAD, NAS, port, 5e4, 9e6, 900)), [("guessed_login", NEEDS)])  # it may have got in
            self.assertEqual(net.last[1].news, "incident")
            self.assertEqual(net.banned(), set())

    def test_who_was_served_before_does_not_guess(self):
        net = Net()
        net.see(flow(net.t, BAD, NAS, 22, 3000, 6000, 20))  # more than a refusal, less than a real session
        self.assertEqual(net.guess(200, every=600), [])

    def shared(self, net, networks, tries=6, days=1.0, **kw):
        out = []
        for _ in range(int(tries * days)):
            for i in range(networks):
                net.t += DAY / tries / networks
                out += net.see(flow(net.t, f"2001:db8:{i:x}::7", NAS, 22, 1600, 2000, 9) | kw)
        return out

    def test_guessing_shared_by_many_addresses(self):
        net = Net()
        self.assertEqual(self.shared(net, 30), [])  # the first day shows who else uses the service
        self.assertEqual(self.shared(net, 30, days=3), [("shared_outside_logins", "one of many addresses, each with a few tries")])
        self.assertEqual(net.last[1].news, "incident")
        self.assertFalse(any(net.inc.pointing.get(f"2001:db8:{i:x}::7") for i in range(30)))  # no evidence about the last address
        self.assertEqual(net.banned(), set())
        self.assertEqual(self.shared(Net(), 19, days=3), [])

    def test_a_service_with_many_users_is_not_guessed_at(self):
        net = Net()
        for i in range(12):
            net.see(flow(net.t, f"2001:db8:{i + 500:x}::7", NAS, 22, 3000, 90_000, 90))
        self.assertEqual(self.shared(net, 30, days=3), [])

    def test_tables_have_a_limit(self):
        rules = LoginRules(Capped)
        for i in range(3000):
            rules.observe(flow(i, f"2001:db8:{i:x}::1", NAS, 22, 1500, 2000, 9), False)
        self.assertLessEqual(len(rules.shared[(NAS, "ssh")][1]), 256)
        for i in range(200):
            rules.observe(flow(3000, OTHER, f"10.9.1.{i}", 22, 1500, 2000, 9), False)
        self.assertLessEqual(len(rules.slow[OTHER][1]), 16)
        rules = LoginRules(Capped)
        for i in range(5000):
            rules.observe(flow(i, f"2001:db8::{i:x}", NAS, 22, 1500, 2000, 9), False)
        self.assertLessEqual(len(rules.visits), 1024)


class TestNoticesWithoutAnAttack(unittest.TestCase):
    def upload(self, net, size, peers, port=40_000):
        """[news] of an upload to one address while the device exchanges data with so many others."""
        for i in range(peers):
            net.t += 5
            net.see(flow(net.t, PC, f"192.0.2.{i + 1}", port + i, 40_000, 60_000))
        out = []
        for _ in range(4):
            net.t += 20
            if net.see(flow(net.t, PC, BAD, 51_413, size / 4, 9000, 900)):
                out.append(net.last[1].news)
        return out

    def test_file_sharing_is_listed_without_a_notice(self):
        self.assertEqual(set(self.upload(Net(), 6e7, 12)), {"", "repeat"})
        for few in (0, 5):
            self.assertIn("incident", self.upload(Net(), 6e7, few))

    def test_a_very_large_upload_among_others_is_told(self):
        net = Net()
        self.assertEqual(set(self.upload(net, 6e7, 12)), {"", "repeat"})
        self.assertIn("incident", self.upload(net, 2e9, 12))  # also when a smaller one was listed before

    def test_a_service_with_a_fault_is_no_dead_control_server(self):
        for known in (True, False):
            net = Net()
            for i in range(2 * 96):
                net.t += 900 + i % 7 * 60
                net.see(flow(net.t, TV, BAD if known else USUAL, 8443, 400, 600))
            seen = []
            for _ in range(200):
                net.t += 30
                seen += net.see(flow(net.t, TV, BAD, 8443, 60, 0, 0))
            self.assertEqual("calls_dead_address" in {b for b, _ in seen}, not known)


class TestAttacksOnStrangers(unittest.TestCase):
    def hunt(self, net, src=TV, port=23, n=12, **kw):
        out = []
        for i in range(n):
            net.t += 1200
            out += net.see(flow(net.t, src, f"192.0.2.{i + 1}", port, **{"up": 60, "down": 0, "pkts_in": 0, **kw}))
        return out

    def beacon(self, net, src=TV, n=20, dst=BAD):
        out = []
        for _ in range(n):
            net.t += 300
            out += net.see(flow(net.t, src, dst, 8443, 400, 600))
        return out

    def test_a_regular_contact_alone_does_not_block(self):
        net = Net()
        self.assertEqual({h for _, h in self.beacon(net)}, {NEEDS})
        self.assertEqual(net.banned(), set())

    def test_neither_the_contacts_nor_the_device_after_many_failed_tries(self):
        """A device that tries many outside servers in vain may hunt for victims or look after servers of its own."""
        net = Net(own=True)
        self.hunt(net)
        self.hunt(net, port=22, up=3603, down=3997, pkts_in=17)
        self.assertEqual({h for _, h in self.beacon(net)}, {NEEDS})
        self.assertEqual(net.banned(), set())

    def test_flood(self):
        net = Net()
        for i in range(1100):
            self.assertEqual(net.banned() if i < 990 else set(), set())
            net.t += .05
            net.see({**flow(net.t + 30, TV, BAD, 80, 60, 0, 0, age=0), "begun": net.t, "timed": True})
        self.assertEqual(net.banned(), {BAD})
        self.assertEqual({h for _, h in self.beacon(net, dst=OTHER)}, {NEEDS})  # says nothing about its other contacts

    def test_waiting_for_a_server_is_no_flood(self):
        net = Net()
        net.see(flow(net.t, PC, OTHER, 8080))
        for _ in range(200):  # one that worked before
            net.t += .05
            net.see(flow(net.t, PC, OTHER, 8080, 60, 0, 0, age=0))
        for i in range(3000):  # a new one that is still starting
            net.t += .01  # the kernel clears the old connections together
            net.see({**flow(net.t, PC, BAD, 22, 60, 0, 0, age=0), "begun": net.t - 200 + i / 10, "timed": True} if i % 2 else
                    flow(net.t, PC, BAD, 22, 60, 0, 0, age=0))
        self.assertEqual(net.banned(), set())

    def test_a_web_page_cannot_get_an_address_blocked(self):
        """It can make a browser open some hundred connections, to an address and port of its choice."""
        net = Net()
        for _ in range(900):
            net.t += .01
            net.see({**flow(net.t, PC, BAD, 81, 240, 0, 0, age=0), "begun": net.t, "timed": True})
        self.assertEqual(net.banned(), set())

    def test_streams_without_answers_are_only_reported(self):
        """A picture sent to two receivers, and measurements from a new port each time."""
        net = Net()
        for _ in range(3000):
            net.t += .01
            net.see({**flow(net.t, PC, "192.0.2.77", 8125, 90, 0, 0, "UDP", age=0), "begun": net.t, "timed": True})
        big = {"port": 9000, "up": 5e6, "down": 0, "pkts_in": 0, "proto": "UDP", "age": 20}
        self.assertEqual(net.see(flow(net.t + 1, TV, BAD, **big)), [("flood", NEEDS)])
        self.assertEqual(net.see(flow(net.t + 2, TV, OTHER, **big)), [("flood", NEEDS)])
        self.assertEqual(net.banned(), set())


if __name__ == "__main__":
    unittest.main()
