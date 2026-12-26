"""Limits of the web proxy scanner: one client, or one bad scan, must not stop the web for everyone."""

from __future__ import annotations

import gzip
import io
import logging
import os
from pathlib import Path
import random
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO_ROOT / "daemon" / "karamazov-avd"), str(REPO_ROOT / "tests")]

from bench_icap import ask, request  # noqa: E402
from icap_server import KaramazovICAPServer  # noqa: E402
from quarantine import QuarantineVault  # noqa: E402
from scan_load import Shares, client_key  # noqa: E402
from scanner import _EICAR_BYTES  # noqa: E402

HEAVY, OTHER = "192.0.2.9", "192.0.2.10"
PAGE = b"<html>ordinary page</html>" * 40


def exchange(port: int, head: bytes, parts: list[bytes], timeout: float = 20.0) -> bytes:
    """Everything the server says to one request."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(head + b"".join(parts))
        s.shutdown(socket.SHUT_WR)
        out = bytearray()
        while data := s.recv(65536):
            out += data
        return bytes(out)


def upload(body: bytes, end: bytes = b"0\r\n\r\n") -> tuple[bytes, list[bytes]]:
    req = b"POST /up HTTP/1.1\r\nHost: www.example\r\n\r\n"
    head = f"REQMOD icap://127.0.0.1/reqmod ICAP/1.0\r\nHost: x\r\nX-Client-IP: {HEAVY}\r\nEncapsulated: req-hdr=0, req-body={len(req)}\r\n\r\n"
    return head.encode() + req, [b"%x\r\n" % len(body[i:i + 65536]) + body[i:i + 65536] + b"\r\n" for i in range(0, len(body), 65536)] + [end]


def dechunk(data: bytes) -> bytes:
    out, src = bytearray(), io.BytesIO(data)
    while size := int(src.readline(), 16):
        out += src.read(size)
        src.read(2)
    return bytes(out)


class ProxyScannerLimits(unittest.TestCase):
    def setUp(self) -> None:
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

    def server(self, **kw: object) -> KaramazovICAPServer:
        server = KaramazovICAPServer(port=0, **kw)  # type: ignore[arg-type]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        return server

    def test_one_client_cannot_take_all_connections(self) -> None:
        server = self.server(max_workers=16)
        head, _ = request(b"", client=HEAVY)
        held = []
        for _ in range(12):  # downloads that never go on
            s = socket.create_connection(("127.0.0.1", server.server_port), timeout=5)
            self.addCleanup(s.close)
            s.sendall(head + b"10\r\nabc")
            held.append(s)
        time.sleep(0.3)
        self.assertEqual(server._busy.used, 4)  # a quarter
        began = time.monotonic()
        self.assertEqual(ask(server.server_port, *request(PAGE, client=OTHER)), "204")
        self.assertLess(time.monotonic() - began, 1.0)
        answers = []
        for s in held:
            s.settimeout(0.2)
            try:
                answers.append(s.recv(300))
            except TimeoutError:
                pass
        self.assertEqual(len(answers), 8)
        self.assertTrue(all(b"ICAP/1.0 200" in a and b"HTTP/1.1 503" in a for a in answers), answers[:1])

    def test_idle_connections_make_room(self) -> None:
        server = self.server(max_workers=4)
        idle = [socket.create_connection(("127.0.0.1", server.server_port), timeout=5) for _ in range(4)]
        for s in idle:
            self.addCleanup(s.close)
        time.sleep(0.2)
        began = time.monotonic()
        self.assertEqual(ask(server.server_port, *request(PAGE, client=OTHER)), "204")
        self.assertLess(time.monotonic() - began, 1.0)
        self.assertEqual(idle[0].recv(10), b"")  # the one that was idle longest

    def test_memory_for_bodies_is_shared(self) -> None:
        with mock.patch("icap_server.MEMORY_WAIT_SEC", 0.2):
            server = self.server(body_memory=0, max_body_bytes=2 << 20)  # the least it accepts: 8 MiB, 4 for one client
            head, parts = request(b"x" * (1900 << 10), client=HEAVY)
            held = []
            for _ in range(5):
                s = socket.create_connection(("127.0.0.1", server.server_port), timeout=5)
                self.addCleanup(s.close)
                held.append(s)
                s.sendall(head + b"".join(parts[:-1]))
            time.sleep(1.0)
            self.assertLessEqual(server._memory.used, 4 << 20)
            self.assertEqual(ask(server.server_port, *request(b"y" * (1900 << 10), client=OTHER)), "204")
        for s in held:
            s.close()
        time.sleep(0.5)
        self.assertEqual((server._memory.used, server._busy.used, server._scans.used), (0, 0, 0))
        self.assertFalse(server._memory._by)

    def test_monitor_mode_passes_a_body_on_whole_without_memory(self) -> None:
        with mock.patch("icap_server.MEMORY_WAIT_SEC", 0.2):
            server = self.server(body_memory=0, max_body_bytes=2 << 20, block=False)
            head, parts = request(b"x" * (1900 << 10), client=HEAVY)
            for _ in range(2):  # these hold the share of the client
                s = socket.create_connection(("127.0.0.1", server.server_port), timeout=5)
                self.addCleanup(s.close)
                s.sendall(head + b"".join(parts[:-1]))
            time.sleep(0.5)
            body = random.Random(1).randbytes(1900 << 10)
            answer = exchange(server.server_port, *request(body, client=HEAVY))
        self.assertTrue(answer.startswith(b"ICAP/1.0 200"))
        self.assertEqual(dechunk(answer.split(b"\r\n\r\n", 2)[2]), body)

    def test_large_scans_do_not_hold_up_a_small_page(self) -> None:
        server = self.server(scans_at_once=1)
        big = request(random.Random(1).randbytes(12 << 20), client=HEAVY)
        thread = threading.Thread(target=lambda: [ask(server.server_port, *big) for _ in range(5)])
        thread.start()
        time.sleep(0.3)
        waits = []
        while thread.is_alive():
            began = time.monotonic()
            self.assertEqual(ask(server.server_port, *request(PAGE, client=OTHER)), "204")
            waits.append(time.monotonic() - began)
        thread.join()
        self.assertGreater(len(waits), 3)
        self.assertLess(sorted(waits)[len(waits) // 2], 0.25)

    def test_what_is_scanned_in_a_process_is_blocked_and_kept(self) -> None:
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as z:
            z.writestr("a.txt", _EICAR_BYTES)
        with tempfile.TemporaryDirectory() as folder:
            sent: list[dict] = []
            server = self.server(quarantine=QuarantineVault(vault_dir=folder), enforcer_sender=sent.append)
            large = b"x" * 100_000 + _EICAR_BYTES
            for name, body, coding in (("large", large, ""), ("small archive", packed.getvalue(), ""),
                                       ("small, large once unpacked", gzip.compress(b"x" * 900_000 + _EICAR_BYTES), "gzip")):
                with self.subTest(name):
                    before = len(os.listdir(folder))
                    answer = exchange(server.server_port, *request(body, coding, client=HEAVY))
                    self.assertIn(b"HTTP/1.1 403", answer)
                    self.assertIn(b"EICAR", answer)
                    self.assertGreater(len(os.listdir(folder)), before)
                    self.assertEqual(sent.pop(), {"action": "kill_state", "ip": HEAVY})

    def test_a_scan_that_dies_is_a_refusal_and_the_next_one_works(self) -> None:
        class Dies:
            def scan_bytes(self, data: bytes, **_: str) -> object:
                if data[:1] == b"D":
                    os._exit(1)
                raise RuntimeError("a fault in a scan")

        server = self.server(scanner=Dies())
        for first in (b"D", b"E"):
            answer = exchange(server.server_port, *request(first * 100_000, client=HEAVY))
            self.assertTrue(answer.startswith(b"ICAP/1.0 200 OK"))
            self.assertIn(b"HTTP/1.1 500", answer)
        self.assertIn(b"HTTP/1.1 500", exchange(server.server_port, *request(b"E", client=HEAVY)))
        self.assertTrue(server._processes.alive())

    def test_the_server_ends_when_no_scan_can_start(self) -> None:
        server = self.server()
        os.kill(server._processes.keeper, 9)
        self.assertIn(b"HTTP/1.1 500", exchange(server.server_port, *request(b"x" * 100_000)))
        self.assertTrue(server._stop_event.wait(2))

    def test_failures_are_pages_for_squid(self) -> None:
        """Squid counts ICAP errors and closed connections, and then turns the scanner off for everyone."""
        server = self.server(max_body_bytes=100_000, request_deadline=0.5)
        self.assertIn(b"HTTP/1.1 403", exchange(server.server_port, *request(b"x" * 200_000)))
        head, _ = request(b"")
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=5) as s:
            s.sendall(head + b"10\r\nabc")
            self.assertIn(b"HTTP/1.1 504", s.recv(400))

    def test_too_large_is_known_from_the_stated_length(self) -> None:
        server = self.server(max_body_bytes=100_000)
        res = b"HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n"
        head = f"RESPMOD icap://x/respmod ICAP/1.0\r\nHost: x\r\nPreview: 4\r\nEncapsulated: res-hdr=0, res-body={len(res)}\r\n\r\n".encode() + res
        answer = exchange(server.server_port, head, [b"4\r\nabcd\r\n0\r\n\r\n"])
        self.assertNotIn(b"100 Continue", answer)
        self.assertIn(b"HTTP/1.1 403", answer)

    def test_monitor_mode_lets_everything_through_whole(self) -> None:
        server = self.server(max_body_bytes=100_000, block=False)
        body = random.Random(2).randbytes(3 << 20)
        answer = exchange(server.server_port, *request(body))
        head, http, rest = answer.split(b"\r\n\r\n", 2)
        self.assertTrue(head.startswith(b"ICAP/1.0 200") and http.startswith(b"HTTP/1.1 200 OK"))
        self.assertEqual(dechunk(rest), body)

    def test_an_upload_of_any_size_passes_and_only_its_start_is_held(self) -> None:
        server = self.server(max_body_bytes=100_000)
        body = random.Random(3).randbytes(5 << 20)
        answer: list[bytes] = []
        head, parts = upload(body)
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=20) as s:
            def read() -> None:
                out = bytearray()
                while data := s.recv(65536):
                    out += data
                answer.append(bytes(out))

            thread = threading.Thread(target=read)
            thread.start()
            most = 0
            for part in (head, *parts):
                s.sendall(part)
                most = max(most, server._memory.used)
            s.shutdown(socket.SHUT_WR)
            thread.join(20)
        self.assertEqual(dechunk(answer[0].split(b"\r\n\r\n", 2)[2]), body)
        self.assertLessEqual(most, 512 << 10)
        attack = b"cmd=; cat /etc/passwd " + b"x" * (1 << 20)
        self.assertIn(b"reqmod_cmd_injection", exchange(server.server_port, *upload(attack)))

    def test_a_download_gets_time_while_it_arrives(self) -> None:
        server = self.server(request_deadline=0.6, conn_deadline=0.8)
        head, parts = request(b"x" * 80_000, chunk=8000)
        self.assertEqual(ask(server.server_port, head, parts, pause=0.15), "204")  # 1.6 seconds, 50 kB a second

    def test_shares(self) -> None:
        shares = Shares(4, 3)
        self.assertTrue(all(shares.take("a", 1) for _ in range(3)))
        self.assertFalse(shares.take("a", 1))
        self.assertTrue(shares.take("b", 1))
        self.assertFalse(shares.take("c", 1))
        threading.Timer(0.1, shares.give, ("a", 1)).start()
        self.assertTrue(shares.take("c", 1, wait=2.0))
        self.assertEqual(client_key("2001:db8::1"), client_key("2001:db8::ffff"))
        self.assertNotEqual(client_key("2001:db8::1"), client_key("2001:db8:0:1::1"))
        self.assertEqual(client_key("::ffff:192.0.2.9"), "192.0.2.9")
        self.assertEqual(client_key("nonsense"), "")


if __name__ == "__main__":
    unittest.main()
