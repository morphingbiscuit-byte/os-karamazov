"""Behaviour that may block without a second kind of evidence, and harmless behaviour that must not.

Offline tests: no sockets, no services, no attack traffic. Public addresses are documentation ranges.
"""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-heuristics"))
sys.path.insert(0, str(REPO_ROOT / "tests"))

import inbound_sim  # noqa: E402
from detectors import Finding, HeuristicDetectors  # noqa: E402
from flow_rules import Capped, FlowRules  # noqa: E402
from incidents import Incidents  # noqa: E402
from login_rules import LoginRules  # noqa: E402
from responder import GraduatedResponder  # noqa: E402
from sources import parse_conntrack_line  # noqa: E402

PC, NAS, TV, USUAL, BAD, OTHER = "10.9.0.5", "10.9.0.9", "10.9.0.11", "198.51.100.7", "203.0.113.66", "203.0.113.90"
NEEDS = "needs a second kind of evidence"


def flow(ts, src=PC, dst=USUAL, port=443, up=500, down=5000, pkts_in=6, proto="TCP", age=2):
    return {"src_ip": src, "dst_ip": dst, "dst_port": port, "ts": ts, "event_type": "flow", "proto": proto, "app_proto": "",
            "bytes_out": up, "bytes_in": down, "pkts_in": pkts_in, "age": age, "dns_query": ""}


class Net:
    """The rules, incidents and the responder, after two ordinary days."""

    def __init__(self, days=2, own=False, protected=()):
        self.rules = FlowRules(lambda ip: ip.startswith("10."))
        self.inc = Incidents(lambda ip: ip in protected, self.rules.known_destination, self.rules.is_inside)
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
                        x["summary"], f["ts"], {**x["evidence"], "about": x["about"]})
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
    # answers, flags of the answers): its first answer repeated; made larger by IP options; answers to wrong acknowledgements.
    FORGED = ((1640, 360, 6, 0), (860, 360, 6, 0x12), (900, 600, 6, 0), (914, 684, 6, 0x12), (2644, 714, 11, 0x16), (2560, 7000, 60, 0x16))

    def test_a_made_up_address_with_many_answers_is_only_reported(self):
        for up, down, answers, flags in self.FORGED:
            for hosts in ([NAS], [f"10.9.1.{i}" for i in range(8)]):  # many tries, and five local addresses
                with self.subTest(up=up, down=down, hosts=len(hosts)):
                    net, holds = Net(), set()
                    for i in range(48):
                        net.t += 5 if len(hosts) == 1 else 60
                        for port in (21, 22, 23, 3389, 5900):
                            out = net.see(flow(net.t, OTHER, hosts[i % len(hosts)], port, up, down, answers) | {"flags_in": flags})
                            holds |= {h for b, h in out if b == "outside_logins"}
                    self.assertEqual(holds, {"the address may be made up"})
                    out = net.see(flow(net.t + 5, OTHER, NAS, 22, 5e6, 9000, 90) | {"flags_in": flags})  # as if it got in
                    self.assertLessEqual(set(out), {("guessed_login", "the address may be made up")})
                    self.assertEqual(net.banned(), set())
                    self.assertFalse(net.inc.pointing.get(OTHER))  # nor does it count towards a block with a second sign

    def test_a_real_guesser_is_blocked_after_made_up_records(self):
        net = Net()
        self.assertEqual({h for _, h in net.guess(size=2000, answers=20)}, {"the address may be made up"})
        self.assertIn(("outside_logins", ""), net.guess(size=2000, answers=20, flags_in=0x1b))
        self.assertEqual(net.banned(), {BAD})

    # (bytes out, bytes in, answers) as recorded by Suricata with OpenSSH 9.6 and Paramiko
    REFUSED, HONEST, ZEROS = (4123, 3921, 13), (3603, 3997, 17), (82830, 1923, 28)

    def ssh(self, net, record, n, every, src=BAD, hosts=(NAS,)):
        out = []
        for i in range(n):
            net.t += every
            who = src(i) if callable(src) else src
            out += net.see({**flow(net.t, who, hosts[i % len(hosts)], 22, *record), "flags_in": 0x1b})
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

    def test_flags_come_from_the_record(self):
        read = HeuristicDetectors()._extract_fields
        ev = {"event_type": "flow", "tcp": {"tcp_flags": "1b", "tcp_flags_ts": "02", "tcp_flags_tc": "1a"}}
        self.assertEqual([read(ev)[k] for k in ("flags_out", "flags_in")], [2, 0x1a])
        for tcp in (None, {}, {"tcp_flags_tc": 24}, {"tcp_flags_tc": "zz"}, {"tcp_flags_tc": "1" * 5000}, []):
            self.assertEqual(read({"event_type": "flow", "tcp": tcp})["flags_in"], 0)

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
            suricata, kernel = ({inbound_sim.told(kind, f"t{i}", flags) for i in range(20)} for flags in (0x1b, 0))
            if kind == "guess_many_hosts":  # some are too slow for a block
                self.assertEqual(suricata, {"outside_logins", "outside_logins?"})
                continue
            self.assertEqual(suricata, {"outside_logins"}, kind)
            sure = kind in ("guess_ssh", "guess_rdp")  # the others answer in packets too small to prove it
            self.assertEqual(kernel, {"outside_logins" + "?" * (not sure)}, kind)
        for kind in inbound_sim.HONEST:
            self.assertEqual({inbound_sim.told(kind, f"t{i}", flags) for i in range(20) for flags in (0, 0x1b)}, {""}, kind)

    def test_tables_have_a_limit(self):
        rules = LoginRules(Capped)
        for i in range(5000):
            rules.observe(flow(i, f"2001:db8::{i:x}", NAS, 22, 1500, 2000, 9), False)
        self.assertLessEqual(len(rules.visits), 1024)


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

    def test_the_contact_of_a_device_that_hunts_is_blocked(self):
        net = Net()
        self.assertIn(("host_sweep", NEEDS), self.hunt(net))
        self.assertEqual(net.banned(), set())  # not its victims
        self.assertIn(("beacon", ""), self.beacon(net))
        self.assertEqual(net.banned(), {BAD})

    def test_only_that_device_and_only_for_a_day(self):
        net = Net()
        self.hunt(net)
        self.assertEqual({h for _, h in self.beacon(net, NAS, dst=OTHER)}, {NEEDS})
        net.t += 2 * 86400
        self.assertEqual({h for _, h in self.beacon(net)}, {NEEDS})

    def test_refused_logins_count_and_real_sessions_do_not(self):
        self.assertTrue(self.hunt(Net(), port=22, up=1500, down=2000, pkts_in=9))
        self.assertEqual([x for x in self.hunt(Net(), port=22, up=9000, down=90000, pkts_in=90) if x[0] == "host_sweep"], [])
        self.assertEqual([x for x in self.hunt(Net(), port=22, up=200, down=200, pkts_in=4) if x[0] == "host_sweep"], [])

    def test_the_device_itself_only_when_switched_on(self):
        net = Net(own=True)
        self.hunt(net)
        self.assertEqual(net.banned(), {TV})

    def test_other_ports_are_no_hunt(self):
        net = Net(own=True)
        for i in range(12):  # a game that looks for servers
            net.t += 60
            net.see(flow(net.t, PC, f"192.0.2.{i + 1}", 27015, 60, 0, 0))
        self.beacon(net, PC)
        self.assertEqual(net.banned(), set())

    def test_flood(self):
        net = Net()
        for i in range(1100):
            self.assertEqual(net.banned() if i < 990 else set(), set())
            net.t += .05
            net.see({**flow(net.t + 30, TV, BAD, 80, 60, 0, 0, age=0), "begun": net.t, "timed": True})
        self.assertEqual(net.banned(), {BAD})
        self.assertEqual({h for _, h in self.beacon(net, dst=OTHER)}, {NEEDS})  # says nothing about its other contacts

    def test_answers_to_a_made_up_address_are_no_flood(self):
        """If the record of the call is lost, the repeated first answers look like connections from here."""
        net = Net()
        for _ in range(1500):
            net.t += .02
            net.see({**flow(net.t + 30, NAS, BAD, 80, 60, 0, 0, age=0), "begun": net.t, "timed": True, "flags_out": 0x12})
        self.assertEqual(net.banned(), set())

    def test_file_sharing_is_no_hunt(self):
        """Others name the addresses and ports it tries, so they could lead it to anybody."""
        net = Net(own=True)
        for i in range(12):
            net.t += 60
            net.see(flow(net.t, PC, f"198.51.100.{i + 20}", 20000 + 977 * i, 60, 0, 0))
        self.hunt(net, PC, 22)
        self.assertEqual({h for _, h in self.beacon(net, PC)}, {NEEDS})
        self.assertEqual(net.banned(), set())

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

    def test_a_false_alarm_takes_the_sign_away(self):
        net = Net()
        self.hunt(net)
        self.assertTrue(net.inc.hunting)
        self.assertIn(("beacon", ""), self.beacon(net))
        net.inc.hunting.clear()
        self.assertEqual({h for _, h in self.beacon(net)}, {NEEDS})
        clean = Net()
        clean.inc.marks.covering = lambda f: type("Mark", (), {"kind": "mark", "since": 0, "id": "m"})()
        self.hunt(clean)
        self.assertFalse(clean.inc.hunting)


if __name__ == "__main__":
    unittest.main()
