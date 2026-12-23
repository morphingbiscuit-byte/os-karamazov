"""Password guessing from the internet against remote administration that is reachable from outside.

One address that opens a login service here again and again, with each visit as small as a refused login, is guessing.
One that does this to several local devices, a little more slowly, is reported and not blocked, because somebody who looks
after several servers does the same. The guessing address is blocked only when the service here demonstrably sent data in these
connections, which it does for nobody who made up the address: see talked. Someone who really works here from outside has had a session that moved data
before the many short ones began, and is left alone.
"""

from __future__ import annotations

from collections import deque
from functools import lru_cache
import ipaddress
import math
from pathlib import Path
import time
from typing import Any

OUTSIDE_LOGINS = frozenset({"outside_logins", "guessed_login"})
DAY = 86400.0
SMALL = {"ssh": 9_000, "ftp": 5_000, "telnet": 5_000, "smb": 10_000, "rdp": 200_000, "vnc": 10_000}  # bytes, both ways together
PORTS = {21: "ftp", 22: "ssh", 23: "telnet", 445: "smb", 3389: "rdp", 5900: "vnc"}
APPS = {"ssh": "ssh", "ftp": "ftp", "telnet": "telnet", "smb": "smb", "rdp": "rdp", "vnc": "vnc", "rfb": "vnc"}  # on any port
# Below this it is a look whether the service is up, as monitoring services and search engines for devices do.
LOOK = {"ssh": 1_500, "ftp": 700, "telnet": 700, "smb": 700, "rdp": 1_000, "vnc": 700}
REAL_TIMES = 5           # a session with this many times more data than a refused login may be one that got in
WINDOW, TRIES = 600.0, 30
SPREAD_WINDOW, SPREAD, SPREAD_TRIES = 3600.0, 5, 10  # local addresses, visits to all of them
DOUBT = 10               # after this many short visits, a session with data no longer excuses them
SESSION_AFTER = DAY  # a real session this soon after guessing is a warning
KNOWN_FOR = 30 * DAY
EMPTY = 140  # no packet without content is larger: 60 bytes of IPv4 and 60 of TCP header, and some to spare


@lru_cache(maxsize=1024)
def caller(ip: str) -> str:
    """Who an outside address belongs to: one line usually has all addresses of an IPv6 /64. A block still needs enough tries
    by the one address, since blocking addresses that are used once would stop nothing and fill the list of blocks."""
    try:
        return ip if ":" not in ip else str(ipaddress.ip_network((ip, 64), strict=False))
    except ValueError:
        return ip


def talked(f: dict[str, Any]) -> bool:
    """Whether the side that was called sent content, not only empty packets. It does so when the caller acknowledged its
    first number, which somebody who made up the address never sees. The count of packets proves nothing: a server repeats
    its first answer several times and also answers wrong acknowledgements, and a caller can make those answers larger with
    IP options. Only records of the kernel's connection table count."""
    return f.get("kernel") is True and f["bytes_in"] > EMPTY * (f.get("pkts_in") or math.inf)


class OpenTunnels:
    """Whether this router ends a tunnel without keys (GRE, IP in IP, 6in4, VXLAN and the like). Its records then do not
    prove well enough who called. VPNs with keys (WireGuard, OpenVPN) do not count. True also when it cannot be found out."""
    KINDS = frozenset({768, 769, 776, 778, 823})  # ip(6) tunnels, 6in4, GRE for IPv4 and IPv6, as in linux/if_arp.h
    NAMES = frozenset({"vxlan", "geneve", "gretap", "ip6gretap", "erspan", "ip6erspan", "fou", "bareudp", "l2tpeth", "gtp", "amt"})
    EVERY = 30.0

    def __init__(self, root: str = "/sys/class/net") -> None:
        self.root, self.asked, self.answer = Path(root), -math.inf, True

    def __call__(self) -> bool:
        now = time.monotonic()
        if now - self.asked >= self.EVERY:
            self.asked = now
            try:
                self.answer = any(map(self._open, self.root.iterdir()))
            except (OSError, ValueError):
                self.answer = True
        return self.answer

    def _open(self, device: Path) -> bool:
        if not device.is_dir():  # bonding_masters is a file
            return False
        try:
            if not int((device / "flags").read_text(), 16) & 1:
                return False  # not switched on, like the empty sit0 and gre0 that the kernel modules bring
            kind = next((x[8:].strip() for x in (device / "uevent").read_text().splitlines() if x.startswith("DEVTYPE=")), "")
            return kind in self.NAMES or int((device / "type").read_text()) in self.KINDS
        except FileNotFoundError:
            return False  # it has just gone


class LoginRules:
    """Fed with the finished connections that outside addresses opened."""

    def __init__(self, table: Any) -> None:
        """table: a dict that forgets its oldest entry, made with its size."""
        self.visits = table(1024)    # outside address -> (time, local address, full address) of its short visits
        self.doubtful = table(512)   # the same for visits by an address that may be made up
        self.workers = table(512)    # outside address, or that and a service -> last session with data
        self.guessed = table(1024)   # outside address -> (when it was found guessing, which full address certainly did, if any)
        self.from_start = table(512)  # did so on the learning day already

    def observe(self, f: dict[str, Any], learning: bool) -> tuple[str, dict[str, Any]] | None:
        """Behaviour and evidence, or None."""
        replies, up, down, src, ts = f.get("pkts_in"), f["bytes_out"], f["bytes_in"], caller(f["src_ip"]), f["ts"]
        if f["proto"] != "TCP" or replies is None or replies < 3 or not up or not down:
            return None
        real = talked(f)
        kind = APPS.get(f.get("app_proto") or "") or PORTS.get(f["dst_port"])
        if kind is None:
            if f["dst_port"] >= 1024 and 0 < self._short(src) < DOUBT:
                self.workers.put((src, "ftp"), ts)  # which moves its files over connections of their own
            return None
        if up + down < LOOK[kind]:
            return None
        if up + down > SMALL[kind]:
            if up + down <= REAL_TIMES * SMALL[kind]:
                return None
            when, sure = self.guessed.get(src, (-SESSION_AFTER, ""))
            if ts - when < SESSION_AFTER:
                return "guessed_login", {"bytes": up + down, "service": kind, **({} if real and sure else {"unconfirmed": True}),
                                         **({} if sure in ("", f["src_ip"]) else {"by_this_address": 0})}
            # Only what the service sent counts: it sends much to those who got in, while anybody can send much to it.
            if self._short(src, ts) < DOUBT and down - EMPTY * replies > SMALL[kind]:
                self.workers.put(src, ts)
            return None
        table = self.visits if real else self.doubtful  # apart, so that made-up addresses push no real one out
        visits = self._recent(table, src, ts)
        visits.append((ts, f["dst_ip"], f["src_ip"]))
        table.put(src, visits)
        if ts - max(self.workers.get(src, -KNOWN_FOR), self.workers.get((src, kind), -KNOWN_FOR)) < KNOWN_FOR:
            return None
        lately = [who for at, _, who in visits if ts - at < WINDOW]
        devices = len({ip for _, ip, _ in visits})
        if len(lately) < TRIES and (devices < SPREAD or len(visits) < SPREAD_TRIES):
            return None
        if learning:
            self.from_start.put(src, True)
        own = lately.count(f["src_ip"])
        # Several devices in an hour may be somebody at work, whose next session is no break-in.
        if len(lately) >= TRIES and (real or not self.guessed.get(src, (0.0, ""))[1]):
            self.guessed.put(src, (ts, f["src_ip"] if real else ""))
        return "outside_logins", {"connections": len(lately), "devices": devices, "service": kind,
                                  **({} if own == len(lately) else {"by_this_address": own}),
                                  **({} if real else {"unconfirmed": True}),
                                  **({"since_start": True} if src in self.from_start and not learning else {})}

    def _short(self, src: str, ts: float = 0.0) -> int:
        return sum(len(self._recent(table, src, ts)) for table in (self.visits, self.doubtful))

    @staticmethod
    def _recent(table: Any, src: str, ts: float) -> deque:
        visits = table.get(src)
        if visits is None:
            return deque(maxlen=128)
        while visits and ts - visits[0][0] >= SPREAD_WINDOW:
            visits.popleft()
        return visits
