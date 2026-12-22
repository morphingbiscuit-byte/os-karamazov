"""Web proxy and file rule gaps found by the 2.0 audit of the code no earlier review had read.

Offline only: loopback sockets, harmless stand-ins, no live malware.
"""

from __future__ import annotations

import gzip
from pathlib import Path
import socket
import sys
import threading
import time
import unittest
import zlib

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-avd"))

from icap_server import KaramazovICAPServer, _decode_content, detect_reqmod_exploit  # noqa: E402
from scanner import _EICAR_BYTES, PipelineScanner  # noqa: E402

GET = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
JNDI = b"${jndi:ldap://203.0.113.5/a}"


class TestLongCharacterReferences(unittest.TestCase):
    """A reference with thousands of digits made the request scan fail, and Squid then let the request through."""

    def test_long_reference_does_not_stop_the_scan(self) -> None:
        for filler in (b"&#" + b"1" * 5000, b"&#" + b"0" * 9000 + b";", b"&#x" + b"f" * 9000 + b";", b"%26%23" + b"9" * 5000):
            with self.subTest(filler=filler[:8]):
                self.assertEqual(detect_reqmod_exploit(GET, filler + b" " + JNDI), "reqmod_jndi_injection")
                self.assertIsNone(detect_reqmod_exploit(GET, filler))

    def test_leading_zeros_are_still_decoded(self) -> None:
        self.assertEqual(detect_reqmod_exploit(GET, b"&#" + b"0" * 5000 + b"36;{jndi:ldap://203.0.113.5/a}"),
                         "reqmod_jndi_injection")


def raw_deflate(data: bytes) -> bytes:
    stream = zlib.compressobj(wbits=-15)
    return stream.compress(data) + stream.flush()


def head(*codings: str) -> bytes:
    return b"HTTP/1.1 200 OK\r\n" + b"".join(b"Content-Encoding: %s\r\n" % c.encode() for c in codings) + b"\r\n"


class TestEncodedDownloads(unittest.TestCase):
    """Bodies sent with Content-Encoding: deflate, br or zstd were scanned as sent and came back clean."""

    def setUp(self) -> None:
        self.calls: list[dict] = []
        self.servers: list[tuple[KaramazovICAPServer, threading.Thread]] = []

    def tearDown(self) -> None:
        for server, thread in self.servers:
            server.shutdown()
            thread.join(timeout=5)

    def answer(self, res_hdr: bytes, body: bytes, block: bool = True) -> bytes:
        server = KaramazovICAPServer(port=0, scanner=PipelineScanner(), enforcer_sender=self.calls.append, block=block)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.servers.append((server, thread))
        http = b"GET /file.bin HTTP/1.1\r\nHost: example.com\r\n\r\n"
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=10) as sock:
            sock.sendall(b"RESPMOD icap://127.0.0.1/respmod ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\nX-Client-IP: 192.0.2.7\r\n"
                         b"Encapsulated: req-hdr=0, res-hdr=%d, res-body=%d\r\n\r\n" % (len(http), len(http) + len(res_hdr))
                         + http + res_hdr + b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n")
            sock.shutdown(socket.SHUT_WR)
            out = b""
            while part := sock.recv(65536):
                out += part
        return out

    def test_every_readable_coding_is_unpacked(self) -> None:
        bad, good = b"x" * 40 + _EICAR_BYTES, b"an ordinary page " * 500
        for name, res_hdr, pack in (
            ("gzip", head("gzip"), gzip.compress),
            ("zlib", head("deflate"), zlib.compress),
            ("raw deflate", head("Deflate"), raw_deflate),
            ("two codings", head("deflate, gzip"), lambda d: gzip.compress(zlib.compress(d))),
            ("two header lines", head("deflate", "identity"), zlib.compress),
            ("folded header line", b"HTTP/1.1 200 OK\r\nContent-Encoding:\r\n deflate\r\n\r\n", zlib.compress),
            ("unknown coding is ignored", head("aws-chunked"), bytes),
            ("wrong header", head("gzip"), bytes),
            ("cut off", head("deflate"), lambda d: zlib.compress(d)[:-4]),
            ("wrong checksum", head("gzip"), lambda d: gzip.compress(d)[:-8] + b"\0" * 8),
        ):
            with self.subTest(name):
                self.assertIn(b"403 Forbidden", self.answer(res_hdr, pack(bad)))
                self.assertTrue(self.answer(res_hdr, pack(good)).startswith(b"ICAP/1.0 204"))

    def test_a_coding_that_cannot_be_read_is_never_called_clean(self) -> None:
        for coding in ("br", "zstd", "gzip, br", "gzip, gzip, gzip, gzip"):
            with self.subTest(coding):
                self.assertIn(b"could not be scanned", self.answer(head(coding), b"\x1f\x8b some bytes"))
        self.assertIn(b"could not be scanned", self.answer(head("gzip"), b"\x1f\x8b\x08\xff damaged"))
        self.assertEqual(self.calls, [])  # nothing harmful was found, so the client keeps its connections
        self.assertTrue(self.answer(head("br"), b"some bytes", block=False).startswith(b"ICAP/1.0 204"))  # Monitor mode
        self.assertTrue(self.answer(head("br"), b"").startswith(b"ICAP/1.0 204"))  # for example a 304 answer

    def test_unpacking_is_limited(self) -> None:
        started = time.monotonic()
        for body in (gzip.compress(b"\0" * 3_000_000), gzip.compress(b"") * 100_000):
            bodies, why = _decode_content(head("gzip"), body, 1_000_000)
            self.assertEqual(why, "too large once unpacked")
            self.assertLessEqual(len(bodies[0]), 1_000_000)
        self.assertLess(time.monotonic() - started, 10)

    def test_the_proxy_asks_for_gzip_only(self) -> None:
        conf = (REPO_ROOT / "opnsense-plugin/src/opnsense/service/templates/OPNsense/Karamazov/karamazov-squid-icap.conf").read_text()
        self.assertIn("request_header_access Accept-Encoding deny karamazov_icap_clients\n", conf)
        self.assertIn("request_header_replace Accept-Encoding gzip\n", conf)


if __name__ == "__main__":
    unittest.main()
