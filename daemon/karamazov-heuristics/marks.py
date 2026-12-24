"""False alarm marks of the administrator: what each one keeps quiet, how large it may be, and until when.

A mark covers one check for one device and one destination, up to twice the size of the marked finding, for a
week. Confirmed after it ended, it lasts a month, then three months. Several devices marked for the same
destination, or for the same model finding in one zone, teach that destination or zone. A mark never changes a
model or a threshold. Kept in a file of its own, so neither a full database nor a reboot removes it.
"""

from __future__ import annotations

import errno
import hashlib
import ipaddress
import json
import math
import os
import stat
import tempfile
import time
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - development on Windows
    fcntl = None  # type: ignore[assignment]

MARKS_FILE = "false-alarms.json"
VERSION = 1
MAX_BYTES = 2 * 1024 * 1024
MAX_MARKS, MAX_REFUSED = 1024, 256
DAY = 86400.0
LENGTHS = (7 * DAY, 30 * DAY, 90 * DAY)  # of the first mark, the second and any later one
GROWTH = 2.0                             # a mark covers up to this many times the size of the marked finding
# A learned silence ends this long after the last mark it rests on.
LEARNED_FOR = 30 * DAY
DESTINATION_DEVICES = 3
ZONE_DEVICES, ZONE_DAYS = 5, 3
# Behaviour that is about one outside address. A scan or a spread names its last victim, which says nothing.
DESTINATION_BEHAVIOURS = frozenset({"beacon", "upload", "lasting_contact", "calls_dead_address", "transfer", "steady_contact",
                                    "rare_port", "settled_contact", "new_name_server"})
MODEL = "ml_adaptive_device"
# Which number says how large a finding is. Counts that only grow with time (callbacks, tries) are not a size.
SIZES = {"upload": "bytes_out", "port_scan": "unique_dst_ports", "outside_scan": "unique_dst_ports", "host_sweep": "unique_hosts",
         "lateral_movement": "new_targets", "repeated_login": "connections", "dns_volume": "characters",
         "mail_burst": "mail_servers", "login_sweep": "unique_hosts", "spread_upload": "bytes_out",
         "new_out": "new_addresses", "new_in": "new_addresses", "new_failed": "new_addresses",
         "new_admin": "new_addresses", "slow_logins": "connections", "outside_logins": "connections", "service_upload": "bytes_out"}

Key = tuple[str, str, str, str]


def finding_key(f: Any) -> Key:
    """What makes two findings the same: rule, device and what it is about."""
    ev = f.evidence
    return (str(f.detector), str(f.src_ip), str(ev.get("behaviour") or ""),
            str(ev["about"] if "about" in ev else f"{f.dst_ip}|{f.dst_port}|{f.sni}"))


def size_field(f: Any) -> str:
    """The evidence that says how large this finding is, "" when it has no size."""
    return "level" if f.detector == MODEL else SIZES.get(str(f.evidence.get("behaviour") or ""), "")


def size_of(f: Any) -> float:
    value = f.evidence.get(size_field(f))
    return float(value) if type(value) in (int, float) and math.isfinite(value) and value > 0 else 0.0


@lru_cache(maxsize=1024)  # repeats of a finding ask for the same address several times
def _network(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
        return str(ipaddress.ip_network((addr, 24 if addr.version == 4 else 64), strict=False))
    except ValueError:
        return ""


def _id(*parts: Any) -> str:
    return hashlib.blake2b(json.dumps(parts).encode("utf-8", "replace"), digest_size=8).hexdigest()


def _lesson(rule: str, behaviour: str, dst: str, port: int, zone: str) -> list[tuple[str, ...]]:
    """What a mark can help to teach, and so what a finding may be covered by."""
    out: list[tuple[str, ...]] = []
    net = _network(dst)
    if behaviour in DESTINATION_BEHAVIOURS and net:
        out.append(("destination", behaviour, net, str(port)))
    if rule == MODEL:
        out.append(("zone", behaviour, zone, str(port)))
    return out


@dataclass(slots=True)
class Mark:
    rule: str
    device: str
    behaviour: str
    about: str
    dst: str
    port: int
    zone: str
    size: float      # of the largest finding marked
    ts: float        # when it was marked last
    ends: float
    times: int       # how often it was confirmed after it had ended, the first time included
    teaches: bool    # false for findings of the first day, which count for their exact case only
    summary: str

    @property
    def key(self) -> Key:
        return self.rule, self.device, self.behaviour, self.about

    @property
    def id(self) -> str:
        return _id("mark", *self.key)


@dataclass(slots=True)
class Silence:
    """What keeps a finding quiet: one mark ("mark"), or what several taught ("destination" or "zone")."""
    id: str
    kind: str
    size: float
    since: float
    ends: float
    marks: list[Mark]
    lesson: tuple[str, ...] = ()

    def covers(self, size: float, ts: float) -> bool:
        return ts < self.ends and not size > GROWTH * self.size > 0


class Marks:
    def __init__(self, marks: Iterable[Mark] = (), refused: dict[str, float] | None = None) -> None:
        self.marks: dict[Key, Mark] = {m.key: m for m in marks}
        self.refused: dict[str, float] = dict(refused or {})  # learned silence taken back -> when
        self._learn()

    # What is quiet ------------------------------------------------------------------------------

    def _learn(self) -> None:
        """Derived from the marks each time, so taking one back also takes back what it taught."""
        taught: dict[tuple[str, ...], list[Mark]] = defaultdict(list)
        for m in self.marks.values():
            if m.teaches:
                for lesson in _lesson(m.rule, m.behaviour, m.dst, m.port, m.zone):
                    if m.ts > self.refused.get(_id(*lesson), 0.0):
                        taught[lesson].append(m)
        self.learned: dict[tuple[str, ...], Silence] = {}
        for lesson, marks in taught.items():
            last = max(m.ts for m in marks)
            marks = [m for m in marks if last - m.ts < LEARNED_FOR]
            devices, days = {m.device for m in marks}, {int(m.ts // DAY) for m in marks}
            if len(devices) >= (DESTINATION_DEVICES if lesson[0] == "destination" else ZONE_DEVICES) and (
                    lesson[0] == "destination" or len(days) >= ZONE_DAYS):
                sizes = sorted([m.size for m in marks if m.size > 0]) or [0.0]
                middle = (sizes[(len(sizes) - 1) // 2] + sizes[len(sizes) // 2]) / 2
                self.learned[lesson] = Silence(_id(*lesson), lesson[0], middle,
                                               min(m.ts for m in marks), last + LEARNED_FOR, marks, lesson)

    def get(self, key: Key) -> Mark | None:
        """The mark on this finding, also when it has ended."""
        return self.marks.get(key)

    def covering(self, f: Any, key: Key | None = None) -> Silence | None:
        """What keeps this finding quiet at its own time, or None."""
        if not self.marks and not self.learned:
            return None
        size, mark = size_of(f), self.marks.get(key or finding_key(f))
        if mark is not None and f.ts < mark.ends:
            own = self._silence(mark)
            return own if own.covers(size, f.ts) else None  # it outgrew its own mark: that is news
        if f.evidence.get("learning") is True:
            return None
        for lesson in _lesson(f.detector, str(f.evidence.get("behaviour") or ""), f.dst_ip, f.dst_port, f.vlan_zone):
            silence = self.learned.get(lesson)
            if silence is not None and silence.covers(size, f.ts):
                return silence
        return None

    @staticmethod
    def _silence(m: Mark) -> Silence:
        return Silence(m.id, "mark", m.size, m.ts, m.ends, [m])

    def in_force(self, now: float) -> list[Silence]:
        """Newest first."""
        every = [self._silence(m) for m in self.marks.values()] + list(self.learned.values())
        return sorted((s for s in every if now < s.ends), key=lambda s: -max(m.ts for m in s.marks))

    def released(self, now: float) -> list[str]:
        """Destinations marked again after a first mark ended. Only these may count as ordinary: one wrong click
        would otherwise make a control server ordinary for good."""
        return [m.dst for m in self.marks.values() if m.times > 1 and now < m.ends and m.behaviour in DESTINATION_BEHAVIOURS]

    # Changes ------------------------------------------------------------------------------------

    def add(self, f: Any, now: float) -> Mark:
        key, old = finding_key(f), self.marks.get(finding_key(f))
        times = 1 if old is None else old.times + (now >= old.ends)
        mark = Mark(*key, dst=str(f.dst_ip), port=int(f.dst_port), zone=str(f.vlan_zone),
                    size=max(size_of(f), old.size if old is not None else 0.0), ts=now,
                    ends=now + LENGTHS[min(times, len(LENGTHS)) - 1], times=times,
                    teaches=f.evidence.get("learning") is not True and f.evidence.get("widespread") is not True,
                    summary=str(f.summary)[:256])
        self.marks[key] = mark
        while len(self.marks) > MAX_MARKS:  # the one that ends, or ended, first
            del self.marks[min((k for k in self.marks if k != key), key=lambda k: self.marks[k].ends)]
        self._learn()
        return mark

    def remove(self, silence_id: str, now: float) -> Silence | None:
        """Take back a mark, or what several marks taught (the marks themselves stay)."""
        for m in self.marks.values():
            if m.id == silence_id:
                del self.marks[m.key]
                self._learn()
                return self._silence(m)
        for silence in self.learned.values():
            if silence.id == silence_id:
                self.refused[silence_id] = now
                while len(self.refused) > MAX_REFUSED:
                    del self.refused[min(self.refused, key=lambda k: self.refused[k])]
                self._learn()
                return silence
        return None

    # File ---------------------------------------------------------------------------------------

    @classmethod
    def load(cls, path: Path) -> Marks:
        """No file means no marks. Raises OSError or ValueError when there is one that cannot be used.

        Root reads this in a folder that the service user can write to, so it follows no link."""
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            return cls()
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):  # Linux, FreeBSD
                raise ValueError("a link, not a file") from exc
            raise
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("not a file")
            raw = fh.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("file too large")
        try:
            data = json.loads(raw)
            if data["version"] != VERSION:
                raise ValueError("made by another version")
            return cls([_read_mark(m) for m in data["marks"][:MAX_MARKS]],
                       {str(k): _number(v) for k, v in list(data["refused"].items())[:MAX_REFUSED]})
        except (KeyError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
            raise ValueError(f"damaged ({type(exc).__name__})") from exc

    def save(self, path: Path) -> None:
        """Written by root or by the service; the group of the folder may read it."""
        raw = json.dumps({"version": VERSION, "refused": self.refused, "marks": [
            [m.rule, m.device, m.behaviour, m.about, m.dst, m.port, m.zone, m.size, m.ts, m.ends, m.times, m.teaches, m.summary]
            for m in self.marks.values()]}, separators=(",", ":"))
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(raw)
                if hasattr(os, "fchown"):
                    if os.geteuid() == 0:
                        os.fchown(fd, -1, os.stat(path.parent).st_gid)
                    os.fchmod(fd, 0o640)
                fh.flush()
                os.fsync(fd)
            os.replace(tmp, path)
        except OSError:
            Path(tmp).unlink(missing_ok=True)
            raise


def _number(value: Any) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("bad number")
    return float(value)


def _read_mark(raw: Any) -> Mark:
    rule, device, behaviour, about, dst, port, zone, size, ts, ends, times, teaches, summary = raw
    if not all(isinstance(x, str) and len(x) <= 1024 for x in (rule, device, behaviour, about, dst, zone, summary)):
        raise ValueError("bad text")
    if type(port) is not int or type(times) is not int or times < 1 or type(teaches) is not bool:
        raise ValueError("bad mark")
    ts, ends = _number(ts), _number(ends)
    return Mark(rule, device, behaviour, about, dst, port, zone, _number(size), ts, min(ends, ts + LENGTHS[-1]), times, teaches, summary)


@contextmanager
def _alone(folder: Path) -> Iterator[None]:
    """Two clicks at once must not lose one. The folder itself is the lock, so there is no lock file to plant."""
    fd = os.open(folder, os.O_RDONLY)
    try:
        if fcntl is not None:
            for left in range(50, -1, -1):  # whoever keeps it locked must not hang the web interface
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if not left:
                        raise
                    time.sleep(0.1)
        yield
    finally:
        os.close(fd)


def change(path: Path, what: Callable[[Marks], Any]) -> Any:
    """Read, change and write the marks. A file that cannot be read is set aside: its findings are shown again."""
    with _alone(path.parent):
        try:
            marks = Marks.load(path)
        except ValueError:
            os.replace(path, path.with_name(path.name + ".damaged"))
            marks = Marks()
        result = what(marks)
        marks.save(path)
        return result


def describe(s: Silence) -> dict[str, Any]:
    """For the "Silenced" list."""
    m = s.marks[0]
    about = m.about.split("|")  # a scan names its last victim, but the mark is not about that one
    port = m.port if s.kind != "mark" or str(m.port) in about else 0
    return {
        "id": s.id, "kind": s.kind, "detector": m.rule, "behaviour": m.behaviour, "summary": m.summary,
        "device": m.device if s.kind == "mark" else "",
        "destination": s.lesson[2] if s.kind == "destination" else m.dst if s.kind == "mark" and m.dst in about else "",
        "port": port, "zone": s.lesson[2] if s.kind == "zone" else m.zone if s.kind == "mark" else "",
        "since": s.since, "until": s.ends, "times": m.times if s.kind == "mark" else 0,
        "size": s.size, "largest": GROWTH * s.size, "size_of": "level" if m.rule == MODEL else SIZES.get(m.behaviour, ""),
        "devices": len({x.device for x in s.marks}),
    }
