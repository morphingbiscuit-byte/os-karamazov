"""Karamazov must not slow down the traffic it watches: priorities, wakeups and cost per event."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import random
import re
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-heuristics"))

import engine  # noqa: E402
import sources  # noqa: E402

INIT = REPO_ROOT / "openwrt" / "karamazov" / "files" / "etc" / "init.d" / "karamazov"


class PriorityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = INIT.read_text(encoding="utf-8")
        self.instances = dict(re.findall(r"procd_open_instance (\w+)\n(.*?)procd_close_instance", self.text, re.S))

    def test_analysis_yields_to_packet_forwarding(self) -> None:
        self.assertRegex(self.text, r"(?m)^NICE=([1-9]|1\d)$")
        for name, body in self.instances.items():
            if name == "heuristics":  # saving what was learned must not be cut short
                self.assertIn("procd_set_param term_timeout 30", body)
            if name != "enforcer":
                self.assertIn('procd_set_param nice "$NICE"', body, name)
        for job in ("update-feeds", "learn"):
            self.assertRegex(self.text, rf"\* nice -n \$NICE /usr/sbin/karamazov {job}")

    def test_bans_are_not_put_behind_other_work(self) -> None:
        self.assertIn("enforcer", self.instances)
        self.assertNotIn("nice", self.instances["enforcer"])


class CollectorTests(unittest.TestCase):
    LINE = ("[1700000000.1] [DESTROY] udp 17 src={} dst=203.0.113.9 sport=5000 dport=53 packets=1 bytes=60 "
            "src=203.0.113.9 dst=192.168.1.5 sport=53 dport=5000 packets=1 bytes=90")

    def test_address_memory_is_bounded_and_refuses_long_text(self) -> None:
        self.assertIsNotNone(sources._address.cache_info().maxsize)
        self.assertEqual(sources._address("1" * 5000), ("", False))
        self.assertEqual(sources._address("fe80::1%" + "x" * 5000), ("", False))
        self.assertEqual(sources._address("2001:DB8:0::1"), ("2001:db8::1", False))

    def test_remembered_addresses_give_the_same_answers(self) -> None:
        for _ in range(2):
            self.assertEqual(sources.parse_conntrack_line(self.LINE.format("192.168.1.5"))["src_ip"], "192.168.1.5")
            for bad in ("127.0.0.1", "::1", "nonsense"):
                self.assertIsNone(sources.parse_conntrack_line(self.LINE.format(bad)), bad)

    @staticmethod
    def attr(kind: int, value: bytes) -> bytes:
        return struct.pack("=HH", len(value) + 4, kind) + value + b"\0" * (-len(value) % 4)

    def message(self, src: str = "192.168.1.5", dst: str = "203.0.113.9", proto: int = 6, times: tuple = (),
                kind: int = 0x102, counters: bool = True, answers: tuple = ()) -> bytes:
        a, nested = self.attr, 0x8000
        s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
        first = 1 if s.version == 4 else 3
        body = a(1 | nested, a(1 | nested, a(first, s.packed) + a(first + 1, d.packed)) + a(2 | nested, a(1, bytes([proto]))
                 + a(2, struct.pack("!H", 51000)) + a(3, struct.pack("!H", 443))))
        if answers:  # the device that answers, its port, and to whom
            s, d = ipaddress.ip_address(answers[0]), ipaddress.ip_address(answers[2])
            body += a(2 | nested, a(1 | nested, a(1, s.packed) + a(2, d.packed)) + a(2 | nested, a(1, bytes([proto]))
                      + a(2, struct.pack("!H", answers[1])) + a(3, struct.pack("!H", 51000))))
        if counters:
            body += a(9 | nested, a(1, struct.pack("!Q", 12)) + a(2, struct.pack("!Q", 3400)))
            body += a(10 | nested, a(1, struct.pack("!Q", 10)) + a(2, struct.pack("!Q", 1 << 33)))
        if times:
            body += a(20 | nested, b"".join(a(i + 1, struct.pack("!Q", int(t * 1e9))) for i, t in enumerate(times)))
        body = b"\x02\0\0\0" + body
        return struct.pack("=IHHII", len(body) + 16, kind, 0, 0, 0) + body

    def test_kernel_message_gives_the_same_event_as_the_command(self) -> None:
        line = ("[1700000042.0] [DESTROY] tcp 6 src=192.168.1.5 dst=203.0.113.9 sport=51000 dport=443 packets=12 bytes=3400 "
                "src=203.0.113.9 dst=198.51.100.2 sport=443 dport=51000 packets=10 bytes=8589934592 delta-time=42")
        got = sources.parse_conntrack_message(self.message(times=(1700000000, 1700000042)), now=lambda: 1700000050.0)
        self.assertEqual(got[0]["flow"].pop("start"), 1700000000.0)  # the command gives whole seconds only
        self.assertEqual(got, [sources.parse_conntrack_line(line)])

    def test_kernel_message_names_the_device_behind_a_forwarded_port(self) -> None:
        def parse(**kw) -> dict:
            return sources.parse_conntrack_message(self.message(**kw), now=lambda: 99.0)[0]
        got = parse(src="8.8.4.4", dst="9.9.9.9", answers=("192.168.1.20", 22, "8.8.4.4"))
        self.assertEqual((got["src_ip"], got["dest_ip"], got["dest_port"]), ("8.8.4.4", "192.168.1.20", 22))
        got = parse(dst="9.9.9.9", answers=("192.168.1.1", 53, "192.168.1.5"))  # a lookup the router answers itself
        self.assertEqual((got["dest_ip"], got["dest_port"]), ("9.9.9.9", 443))

    def test_kernel_message_variants(self) -> None:
        def parse(**kw) -> list:
            return sources.parse_conntrack_message(self.message(**kw), now=lambda: 99.0)
        self.assertEqual(parse(src="2001:db8::5", dst="2001:db8::9", proto=17)[0]["src_ip"], "2001:db8::5")
        self.assertEqual(parse(proto=58)[0]["proto"], "IPV6-ICMP")
        self.assertEqual(parse(counters=False)[0]["flow"], {})
        self.assertEqual(parse(times=(1, 1e9))[0]["timestamp"], 99.0)  # the clock was set in between
        self.assertEqual([parse(proto=47), parse(src="127.0.0.1"), parse(kind=0x100)], [[], [], []])
        self.assertEqual(len(sources.parse_conntrack_message(self.message() + self.message())), 2)

    def test_damaged_kernel_messages_do_no_harm(self) -> None:
        whole = self.message(times=(1, 2))
        rng = random.Random(7)
        for cut in range(len(whole)):
            sources.parse_conntrack_message(whole[:cut])
        for _ in range(3000):
            damaged = bytearray(whole)
            for _ in range(rng.randint(1, 6)):
                damaged[rng.randrange(len(damaged))] = rng.randrange(256)
            for event in sources.parse_conntrack_message(bytes(damaged)):
                json.dumps(event)

    def test_the_command_is_used_when_the_socket_is_refused(self) -> None:
        used: list = []

        class Stop(Exception):
            pass

        def command(argv, _parse):
            used.append(argv[0])
            raise Stop
        with mock.patch.object(sources, "ConntrackSocket", side_effect=PermissionError), \
                mock.patch.object(sources, "CommandLineSource", command), self.assertRaises(Stop), self.assertLogs(level="WARNING"):
            sources.main(["--conntrack"])
        self.assertEqual(used, ["conntrack"])


class WaitTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.reader = engine.build_reader({
            "eve_sock": str(self.dir / "eve.sock"), "eve_json": str(self.dir / "eve.json"),
            "dpi_sock": str(self.dir / "dpi.sock"),
        })
        self.addCleanup(self.reader.close)
        self.reader.poll_events()

    def send(self, name: str) -> socket.socket:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(client.close)
        client.connect(str(self.dir / name))
        client.sendall(json.dumps({"event_type": "flow", "src_ip": "192.168.1.5", "dest_ip": "203.0.113.9",
                                   "dst_ip": "203.0.113.9", "proto": "TCP"}).encode() + b"\n")
        return client

    def test_idle_engine_sleeps_until_an_event_comes(self) -> None:
        started = time.monotonic()
        with mock.patch.object(engine, "IDLE_WAIT_SEC", 0.3):
            engine.wait_for_events(self.reader, 0.01)
        self.assertGreaterEqual(time.monotonic() - started, 0.28)

    def test_an_event_on_either_socket_wakes_it_at_once(self) -> None:
        for name in ("eve.sock", "dpi.sock"):
            timer = threading.Timer(0.1, self.send, (name,))
            timer.start()
            started = time.monotonic()
            with mock.patch.object(engine, "IDLE_WAIT_SEC", 10.0):
                engine.wait_for_events(self.reader, 0.01)
            timer.join()
            self.assertLess(time.monotonic() - started, 5.0, name)
            got: list = []
            for _ in range(20):
                got += self.reader.poll_events()
                if got:
                    break
                time.sleep(0.01)
            self.assertTrue(got, name)

    def test_a_connected_client_wakes_it_with_later_lines(self) -> None:
        client = self.send("eve.sock")
        for _ in range(5):
            self.reader.poll_events()
        timer = threading.Timer(0.1, client.sendall, (b"{}\n",))
        timer.start()
        started = time.monotonic()
        with mock.patch.object(engine, "IDLE_WAIT_SEC", 10.0):
            engine.wait_for_events(self.reader, 0.01)
        timer.join()
        self.assertLess(time.monotonic() - started, 5.0)

    def test_a_log_file_is_still_polled(self) -> None:
        (self.dir / "eve.json").write_text("", encoding="utf-8")
        started = time.monotonic()
        with mock.patch.object(engine, "IDLE_WAIT_SEC", 10.0):
            engine.wait_for_events(self.reader, 0.01)
        self.assertLess(time.monotonic() - started, 5.0)

    def test_a_reader_without_sockets_is_polled(self) -> None:
        started = time.monotonic()
        engine.wait_for_events(object(), 0.01)
        self.assertLess(time.monotonic() - started, 5.0)


if __name__ == "__main__":
    unittest.main()
