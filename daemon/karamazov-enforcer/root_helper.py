#!/usr/bin/env python3
"""The part of the enforcer that stays root on OPNsense, and the pipe to it.

The enforcer forks this helper and then gives up root itself. It reads requests, decides, and keeps
the list of bans; the helper runs a firewall command only after checking it again. Nothing here
reads JSON, addresses of open connections or files that another user can write.

A request is one byte for its kind, four for its length, and that many bytes. The answer is any
number of blocks (four bytes for the length, then the block), an empty block, one byte for the
outcome, and an error text as a block.
"""

from __future__ import annotations

import logging
import os
import socket
import subprocess
import tempfile
import threading
from typing import Any, Callable, Mapping

USER = "_karamazov_enf"
REFUSED = 255
MAX_ERROR_BYTES = 2000
_CHUNK = 1 << 16

Send = Callable[[bytes], None]
# What the helper does for one kind of request: (longest request, work(payload, send) -> (outcome, error text)).
Work = tuple[int, Callable[[bytes, Send], "tuple[int, str]"]]

LOGGER = logging.getLogger("karamazov-enforcer")


def _block(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def _read(sock: socket.socket, size: int) -> bytearray:
    buf = bytearray()
    while len(buf) < size:
        part = sock.recv(min(_CHUNK, size - len(buf)))
        if not part:
            raise EOFError
        buf += part
    return buf


def run_streamed(argv: list[str], timeout_sec: float, send: Send) -> tuple[int, str]:
    """Run a command and pass its output on as it comes; a list of connections can be very long."""
    with tempfile.TemporaryFile() as errors:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors)  # noqa: S603
        assert proc.stdout is not None
        late = threading.Event()

        def stop() -> None:
            late.set()
            proc.kill()

        timer = threading.Timer(timeout_sec, stop)
        timer.daemon = True
        timer.start()
        try:
            while part := proc.stdout.read1(_CHUNK):  # type: ignore[attr-defined]
                send(part)
            code = proc.wait()
        finally:
            timer.cancel()
            proc.kill()
            proc.wait()
            proc.stdout.close()
        if late.is_set():
            return 1, f"no result within {timeout_sec:.0f} s"
        errors.seek(0)
        return min(abs(code), REFUSED - 1), errors.read(MAX_ERROR_BYTES).decode("utf-8", "replace")


def serve(sock: socket.socket, works: Mapping[bytes, Work]) -> None:
    """Answer requests until the other side is gone or breaks the protocol."""
    def send(part: bytes) -> None:
        if part:
            sock.sendall(_block(part))

    try:
        while True:
            head = _read(sock, 5)
            longest, work = works[bytes(head[:1])]
            size = int.from_bytes(head[1:], "big")
            if size > longest:
                raise ValueError("request too long")
            payload = bytes(_read(sock, size))
            try:
                code, error = work(payload, send)
            except (BrokenPipeError, ConnectionResetError):
                raise
            except Exception as exc:  # noqa: BLE001 - one failed request must not end the helper
                code, error = 1, str(exc) or type(exc).__name__
            sock.sendall(_block(b"") + bytes([code]) + _block(error.encode("utf-8", "replace")[:MAX_ERROR_BYTES]))
    except (EOFError, OSError):
        pass
    except (KeyError, ValueError) as exc:
        LOGGER.critical("The enforcer sent an impossible request: %s", exc)
    finally:
        sock.close()


class Pipe:
    """The enforcer's end. One line for short commands, one for long ones, so that a ban never waits for a list."""

    def __init__(self, quick: socket.socket, slow: socket.socket) -> None:
        self._lines = [(quick, threading.Lock()), (slow, threading.Lock())]

    def ask(self, kind: bytes, payload: bytes, slow: bool = False) -> tuple[int, bytes, str]:
        """(outcome, output, error text). Without its helper the enforcer can do nothing, so it ends too."""
        sock, lock = self._lines[slow]
        try:
            with lock:
                sock.sendall(kind + _block(payload))
                out = bytearray()
                while size := int.from_bytes(_read(sock, 4), "big"):
                    out += _read(sock, size)
                code = _read(sock, 1)[0]
                error = _read(sock, int.from_bytes(_read(sock, 4), "big"))
        except (EOFError, OSError) as exc:
            LOGGER.critical("The root helper is gone (%s)", exc or type(exc).__name__)
            self.lost()
            raise ConnectionError("no root helper") from exc
        return code, bytes(out), error.decode("utf-8", "replace")

    @staticmethod
    def lost() -> None:
        os._exit(1)


def account(name: str = USER) -> Any:
    """The enforcer's own account, or None when this process is not root or there is none."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return None
    import pwd  # noqa: PLC0415

    try:
        entry = pwd.getpwnam(name)
    except KeyError:
        return None
    if entry.pw_uid == 0 or entry.pw_gid == 0:
        raise PermissionError(f"{name} must not be root")
    return entry


def give_up_root(entry: Any, shared_gid: int) -> None:
    """Become the enforcer's account. The shared group lets it read the lists of root's."""
    groups = sorted({entry.pw_gid, shared_gid})
    if 0 in groups:
        raise PermissionError("the group must not be root's")
    os.chdir("/")
    os.setgroups([entry.pw_gid, *(g for g in groups if g != entry.pw_gid)])
    os.setgid(entry.pw_gid)
    os.setuid(entry.pw_uid)
    if 0 in (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) or 0 in os.getgroups():
        raise PermissionError("root was not given up")
    try:
        os.setuid(0)
    except PermissionError:
        return
    raise PermissionError("root could be taken back")


def start(works: Mapping[bytes, Work], also_close: tuple[socket.socket, ...] = ()) -> Pipe:
    """Fork the helper. Call this before any thread starts, and give up root right after it."""
    pairs = [socket.socketpair(), socket.socketpair()]
    if os.fork() == 0:
        try:
            for sock in (*(ours for ours, _ in pairs), *also_close):
                sock.close()
            threads = [threading.Thread(target=serve, args=(theirs, works), daemon=True) for _, theirs in pairs]
            for thread in threads:
                thread.start()
            for thread in threads:  # both lines close when the enforcer ends
                thread.join()
        finally:
            os._exit(0)
    for _, theirs in pairs:
        theirs.close()
    return Pipe(pairs[0][0], pairs[1][0])
