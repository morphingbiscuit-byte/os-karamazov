"""Run one piece of work in a child process that has given up root, and get bytes back.

The feed update runs as root, because it writes where root's programs read. What comes from the
Internet is downloaded, unpacked and compiled here instead. The caller checks the bytes it gets back
as strictly as a download: a child that was taken over can return anything.
"""

from __future__ import annotations

import os
import select
import signal
import sys
import time
from typing import Any, Callable

# The first of these that exists. The feed account of OPNsense shares nothing with the services.
USERS = ("_karamazov_feed", "_karamazov", "karamazov")
MAX_ERROR_BYTES = 2000
_CHUNK = 1 << 16
_HEAD = 9


class IsolatedError(Exception):
    """The work failed, or the child ended without a result."""


def isolation_user() -> Any:
    """The account for the child, or None when this process is not root or no such account exists."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return None
    import pwd  # noqa: PLC0415

    for name in USERS:
        try:
            entry = pwd.getpwnam(name)
        except KeyError:
            continue
        if entry.pw_uid == 0 or entry.pw_gid == 0:
            raise PermissionError(f"{name} must not be root")
        return entry
    return None


def _give_up_root(entry: Any, cpu_sec: int) -> None:
    os.chdir("/")
    try:
        import resource  # noqa: PLC0415

        for limit, value in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CPU, cpu_sec),
                             (resource.RLIMIT_AS, 1 << 30)):
            resource.setrlimit(limit, (value, value))
    except (ImportError, ValueError):
        pass  # a smaller Python without the module; the limits are an addition
    os.setgroups([entry.pw_gid])
    os.setgid(entry.pw_gid)
    os.setuid(entry.pw_uid)
    if 0 in (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) or 0 in os.getgroups():
        raise PermissionError("root was not given up")
    try:
        os.setuid(0)
    except PermissionError:
        return
    raise PermissionError("root could be taken back")


def _child(out: int, entry: Any, work: Callable[[Any], bytes], prepare: Callable[[], Any] | None, cpu_sec: int) -> None:
    """Never returns. Sends the outcome (one byte), the length (eight), then the result or the error text."""
    code = 1
    try:
        os.setsid()  # so that programs it starts can be ended with it
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, signal.SIG_DFL)
        null = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        os.dup2(out, 3, inheritable=False)
        os.closerange(4, 1024)
        try:
            ready = prepare() if prepare is not None else None
            for name in [n for n in os.environ if n.endswith("_KEY")]:
                del os.environ[name]
            _give_up_root(entry, cpu_sec)
            kind, data = b"+", work(ready)
        except BaseException as exc:  # noqa: BLE001 - the caller decides what a failure means
            text = str(exc) or type(exc).__name__
            kind, data = b"-", text.encode("utf-8", "replace")[:MAX_ERROR_BYTES]
        for part in (kind + len(data).to_bytes(8, "big"), data):
            view = memoryview(part)
            while view:
                view = view[os.write(3, view[:_CHUNK]):]
        code = 0
    finally:
        os._exit(code)


def run_isolated(work: Callable[[Any], bytes], *, max_bytes: int, timeout_sec: float,
                 prepare: Callable[[], Any] | None = None) -> bytes | bytearray:
    """Return work(prepare()), run without root when this process is root and an account exists.

    `prepare` still runs as root, in the child: a secret read there is never in the parent, so the
    child for the next download cannot find it. Failures of either raise IsolatedError.
    """
    entry = isolation_user()
    if entry is None:
        try:
            data = work(prepare() if prepare is not None else None)
        except Exception as exc:  # noqa: BLE001
            raise IsolatedError(str(exc) or type(exc).__name__) from exc
        if len(data) > max_bytes:
            raise IsolatedError(f"result exceeds {max_bytes} bytes")
        return data

    sys.stdout.flush()
    sys.stderr.flush()
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        _child(writer, entry, work, prepare, max(1, int(timeout_sec)))
    os.close(writer)
    buf = bytearray()
    problem = ""
    try:
        give_up_at = time.monotonic() + timeout_sec
        while True:
            left = give_up_at - time.monotonic()
            if left <= 0 or not select.select([reader], [], [], left)[0]:
                problem = f"no result within {timeout_sec:.0f} s"
                break
            chunk = os.read(reader, _CHUNK)
            if not chunk:
                break
            buf += chunk
            if len(buf) > max_bytes + _HEAD:
                problem = f"result exceeds {max_bytes} bytes"
                break
    finally:
        os.close(reader)
        # The child was not waited for yet, so its number cannot belong to another process.
        for end in (os.killpg, os.kill):
            try:
                end(pid, signal.SIGKILL)
            except OSError:
                pass
        _, status = os.waitpid(pid, 0)
    if problem:
        raise IsolatedError(problem)
    kind, size, body = bytes(buf[:1]), int.from_bytes(buf[1:_HEAD], "big"), buf
    if len(buf) < _HEAD or len(buf) - _HEAD != size:
        kind = b""  # it ended halfway
    del body[:_HEAD]  # in place: a second copy of a long list would not fit in a small router
    if kind == b"+":
        return body
    if kind == b"-":
        raise IsolatedError("".join(c if c.isprintable() else " " for c in body[:MAX_ERROR_BYTES].decode("utf-8", "replace")))
    raise IsolatedError(f"the separate process ended without a result (status {status})")
