"""Limits for the web proxy scanner, so that a few slow or huge downloads cannot stop everyone else's.

Shares divides something limited among clients. ScanProcesses scans large bodies in processes of their
own: Python runs one thread at a time, so a large file scanned in the server would hold up every small one.
"""

from __future__ import annotations

from collections import Counter
import ipaddress
import json
import logging
import os
import resource
import signal
import socket
import threading
import time
from typing import Any, Callable

LOGGER = logging.getLogger("karamazov-avd.icap")

SCAN_CPU_SEC = 30
_PIECE = 1 << 20


def physical_memory() -> int:
    try:
        return os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    except (ValueError, OSError):
        return 1 << 30


def client_key(address: str) -> str:
    """One client: an IPv4 address, or an IPv6 network of 64 bits, whose addresses a device changes at will."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return ""
    if isinstance(ip, ipaddress.IPv6Address):
        return str(ip.ipv4_mapped or ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


class Shares:
    """total units for all, of which one known client holds at most each."""

    def __init__(self, total: int, each: int) -> None:
        self.total, self.each = total, each
        self.used = 0
        self._by: Counter[str] = Counter()
        self._changed = threading.Condition()

    def _fits(self, who: str, amount: int) -> bool:
        return self.used + amount <= self.total and (not who or self._by[who] + amount <= self.each)

    def take(self, who: str, amount: int, wait: float = 0.0) -> bool:
        with self._changed:
            if not self._changed.wait_for(lambda: self._fits(who, amount), wait):
                return False
            self.used += amount
            self._by[who] += amount
            return True

    def give(self, who: str, amount: int) -> None:
        with self._changed:
            self.used -= amount
            self._by[who] -= amount
            if self._by[who] <= 0:
                del self._by[who]
            self._changed.notify_all()


def _read(sock: socket.socket, size: int) -> bytearray:
    data = bytearray(size)
    view, at = memoryview(data), 0
    while at < size:
        got = sock.recv_into(view[at:], min(_PIECE, size - at))
        if not got:
            raise EOFError
        at += got
    return data


def _send(sock: socket.socket, *parts: bytes | bytearray) -> None:
    sock.sendall(b"".join(len(p).to_bytes(4, "big") for p in parts))
    for part in parts:
        sock.sendall(part)


class ScanProcesses:
    """Runs work(info, body) in a process that ends afterwards, and returns its answer, which must fit in JSON.

    A keeper process is made before the server has threads, and makes the others. It holds nothing of the
    server but the scanner, and ends with the server.
    """

    def __init__(self, work: Callable[[dict[str, Any], bytearray], Any], before: Callable[[], None]) -> None:
        self._control, theirs = socket.socketpair()
        self._lock = threading.RLock()  # close() may run in a signal handler
        pid = os.fork()
        if pid == 0:
            try:
                self._keep(theirs, work, before)
            except Exception:  # noqa: BLE001 - keep the reason
                LOGGER.exception("The process for scans ends")
            finally:
                os._exit(0)
        self.keeper = pid
        theirs.close()

    @staticmethod
    def _keep(control: socket.socket, work: Callable[[dict[str, Any], bytearray], Any], before: Callable[[], None]) -> None:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)  # nobody waits for the scans
        keep = control.fileno()
        os.closerange(3, keep)
        os.closerange(keep + 1, 65536)  # the limit itself may be "none"
        while True:
            # Room for two: FreeBSD aligns what it hands over, and closes a descriptor that does not fit with its padding.
            _, fds, _, _ = socket.recv_fds(control, 1, 2)
            if not fds:
                return
            try:
                before()
                pid = os.fork()
            except Exception:  # noqa: BLE001 - this scan fails, the next one may not
                LOGGER.exception("A scan could not be started")
                pid = -1
            if pid == 0:
                control.close()
                resource.setrlimit(resource.RLIMIT_CPU, (SCAN_CPU_SEC, SCAN_CPU_SEC))
                os.nice(5)
                with socket.socket(fileno=fds[0]) as job:
                    sizes = _read(job, 8)
                    info = json.loads(_read(job, int.from_bytes(sizes[:4], "big")))
                    body = _read(job, int.from_bytes(sizes[4:], "big"))
                    _send(job, json.dumps(work(info, body)).encode())
                return
            os.close(fds[0])

    def run(self, info: dict[str, Any], body: bytes | bytearray, timeout: float) -> Any:
        """The answer; an OSError or EOFError when the process died or took too long."""
        ours, theirs = socket.socketpair()
        with ours:
            with theirs, self._lock:
                socket.send_fds(self._control, [b"s"], [theirs.fileno()])
            ends = time.monotonic() + timeout
            ours.settimeout(timeout)
            _send(ours, json.dumps(info).encode(), body)
            ours.settimeout(max(0.001, ends - time.monotonic()))
            return json.loads(_read(ours, int.from_bytes(_read(ours, 4), "big")))

    def alive(self) -> bool:
        with self._lock:
            if self.keeper and os.waitpid(self.keeper, os.WNOHANG)[0]:
                self.keeper = 0
            return self.keeper != 0

    def close(self) -> None:
        with self._lock:
            self._control.close()
            if self.keeper:
                os.waitpid(self.keeper, 0)
                self.keeper = 0
