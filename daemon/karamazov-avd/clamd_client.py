#!/usr/bin/env python3
"""Native ClamAV clamd zINSTREAM protocol client (Unix socket or TCP offload)."""

from __future__ import annotations

from dataclasses import dataclass
import socket
import struct
from typing import Iterable

DEFAULT_CLAMD_SOCKET = "/var/run/clamav/clamd.sock"
DEFAULT_CLAMD_PORT = 3310
DEFAULT_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_TIMEOUT_SEC = 10.0
DEFAULT_CHUNK_SIZE = 65536


@dataclass(frozen=True)
class ClamResult:
    clean: bool
    signature: str = ""
    error: str | None = None
    lost: bool = False  # clamd hung up without a word, as it does when it was waiting too long or loads its database

    @property
    def suspicion(self) -> bool:
        """A rule of clamd.conf (a password, a macro, a damaged picture) or an unwanted program: no known piece of malware."""
        return self.signature.startswith(SUSPICIONS)


SUSPICIONS = ("Heuristics.", "PUA.")


def parse_clamd_response(raw_response: bytes | str) -> ClamResult:
    """Parse a clamd zINSTREAM reply line into a ClamResult."""
    if isinstance(raw_response, bytes):
        text = raw_response.decode("utf-8", errors="replace")
    else:
        text = raw_response
    text = text.rstrip("\x00\r\n ").strip()
    if not text:
        return ClamResult(clean=False, signature="", error="empty_response", lost=True)

    if text == "stream: OK" or text.endswith(": OK"):
        return ClamResult(clean=True, signature="", error=None)

    if text.endswith(" FOUND"):
        body = text[: -len(" FOUND")].strip()
        if ":" in body:
            sig = body.split(":", 1)[1].strip()
        else:
            sig = body
        if not sig:
            return ClamResult(clean=False, signature="", error=f"malformed_found: {text}")
        return ClamResult(clean=False, signature=sig, error=None)

    if "ERROR" in text or text.startswith("UNKNOWN"):
        return ClamResult(clean=False, signature="", error=text)

    return ClamResult(clean=False, signature="", error=f"unexpected_response: {text}")


class ClamAVClient:
    """Stream payloads to clamd using native zINSTREAM\\0 framing."""

    def __init__(
        self,
        unix_socket: str = DEFAULT_CLAMD_SOCKET,
        tcp_host: str | None = None,
        tcp_port: int = DEFAULT_CLAMD_PORT,
        max_bytes: int = DEFAULT_MAX_BYTES,
        timeout: float = DEFAULT_TIMEOUT_SEC,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if timeout <= 0.0:
            raise ValueError("timeout must be positive")
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self.unix_socket = unix_socket
        self.tcp_host = tcp_host
        self.tcp_port = int(tcp_port)
        self.max_bytes = int(max_bytes)
        self.timeout = float(timeout)
        self.chunk_size = int(chunk_size)
        self.ready: list[socket.socket] | None = None  # connections made by someone else, for one scan each

    def connect(self) -> socket.socket:
        if self.tcp_host:
            return socket.create_connection((self.tcp_host, self.tcp_port), timeout=self.timeout)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self.unix_socket)
        except Exception:
            sock.close()
            raise
        return sock

    def scan_bytes(self, data: bytes) -> ClamResult:
        """Scan an in-memory bytes buffer via zINSTREAM."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        total_len = len(data)
        if total_len > self.max_bytes:
            return ClamResult(
                clean=False,
                signature="",
                error=f"payload_exceeds_max_bytes ({total_len} > {self.max_bytes})",
            )
        view = memoryview(data)
        chunks = (
            bytes(view[off : off + self.chunk_size])
            for off in range(0, total_len, self.chunk_size)
        )
        return self.scan_stream(chunks)

    def scan_stream(self, chunks: Iterable[bytes]) -> ClamResult:
        """Stream chunks to clamd via zINSTREAM while enforcing max_bytes."""
        try:
            if self.ready is None:
                sock = self.connect()
            elif self.ready:
                sock = self.ready.pop()
            else:
                raise OSError("no connection to clamd")
        except OSError as exc:
            return ClamResult(clean=False, signature="", error=f"connect_failed: {exc}")

        try:
            with sock:
                sock.settimeout(self.timeout)
                sock.sendall(b"zINSTREAM\x00")
                sent = 0
                for chunk in chunks:
                    if not chunk:
                        continue
                    chunk_len = len(chunk)
                    if sent + chunk_len > self.max_bytes:
                        return ClamResult(
                            clean=False,
                            signature="",
                            error=f"stream_exceeds_max_bytes (> {self.max_bytes})",
                        )
                    header = struct.pack("!I", chunk_len)
                    sock.sendall(header + chunk)
                    sent += chunk_len
                sock.sendall(b"\x00\x00\x00\x00")

                reply = bytearray()
                while len(reply) < 4096:
                    part = sock.recv(1024)
                    if not part:
                        break
                    reply.extend(part)
                    if b"\x00" in part or b"\n" in part:
                        break
                return parse_clamd_response(bytes(reply))
        except OSError as exc:
            return ClamResult(clean=False, signature="", error=f"clamd_io_error: {exc}", lost=isinstance(exc, ConnectionError))
