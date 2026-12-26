"""Password guessing from the internet against remote administration that is reachable from outside.

One address that opens a login service here again and again, with each visit as small as a refused login, is guessing.
One that does this to several local devices, a little more slowly, is reported and not blocked, because somebody who looks
after several servers does the same. The guessing address is blocked only when the service here demonstrably sent data in these
connections, which it does for nobody who made up the address: see talked. Someone who really works here from outside has had a session that moved data
before the many short ones began, and is left alone.

Two slower ways are reported and never block by themselves: one address that comes back all day and never gets more than a refused
login, and many addresses from different networks that share the work, each with a few tries.
"""

from __future__ import annotations

from collections import deque
from functools import lru_cache
import ipaddress
import math
from pathlib import Path
import time
from typing import Any, Callable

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
# Slow guessing, counted by the hour over a day.
SLOW_TRIES, HOURS = 40, 24
# More content than this from the service is no refusal, so somebody is at work. Three refusals at OpenSSH 9.6 had 3,250 bytes.
SERVED = {"ssh": 4_000, "ftp": 2_250, "telnet": 2_250, "smb": 4_500, "rdp": 90_000, "vnc": 4_500}
HEADERS = 52  # bytes of IPv4 and TCP in an ordinary packet; what is left is content
SCRIPTED = frozenset({"ssh", "ftp"})  # short visits all day may be somebody's own script
# Networks that were only refused, each with so many tries, and how many of them for each network that was served. Search
# engines for devices also ask a service for its keys from many addresses, but once or twice a day from each.
SHARED, SHARED_TRIES, SHARED_TIMES = 20, 4, 3
SHARED_AGAIN = 7 * DAY
EMPTY = 140  # no packet without content is larger: 60 bytes of IPv4 and 60 of TCP header, and some to spare


@lru_cache(maxsize=1024)
def caller(ip: str) -> str:
    """Who an outside address belongs to: one line usually has all addresses of an IPv6 /64. A block still needs enough tries
    by the one address, since blocking addresses that are used once would stop nothing and fill the list of blocks."""
    try:
        return ip if ":" not in ip else str(ipaddress.ip_network((ip, 64), strict=False))
    except ValueError:
        return ip


@lru_cache(maxsize=1024)
def neighbours(ip: str) -> str:
    """The network of an outside address, so that one provider's customer with many addresses counts once."""
    try:
        return str(ipaddress.ip_network((ip, 48 if ":" in ip else 24), strict=False))
    except ValueError:
        return ip


def has_content(f: dict[str, Any]) -> bool:
    """Whether the side that was called sent content, not only empty packets. It does so when the caller acknowledged its
    first number, which somebody who made up the address never sees. The count of packets proves nothing: a server repeats
    its first answer several times and also answers wrong acknowledgements, and a caller can make those answers larger with
    IP options."""
    return f["bytes_in"] > EMPTY * (f.get("pkts_in") or math.inf)


def talked(f: dict[str, Any]) -> bool:
    """The same as proof for a block without other evidence: only records of the kernel's connection table count."""
    return f.get("kernel") is True and has_content(f)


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

    def __init__(self, table: Any, name: Callable[[str], str] = str) -> None:
        """table: a dict that forgets its oldest entry, made with its size. name: what to call an address, as the state is saved."""
        self.name = name
        self.visits = table(1024)    # outside address -> (time, local address, full address) of its short visits
        self.doubtful = table(512)   # the same for visits by an address that may be made up
        self.workers = table(512)    # outside address -> last session with data
        self.files = table(512)      # (outside address, local address) -> (last file moved after a login at FTP, short visits since)
        self.guessed = table(1024)   # outside address -> (when it was found guessing, which full address certainly did, or "")
        self.from_start = table(512)  # did so on the learning day already
        self.slow = table(1024)      # outside address -> ({hour: short visits}, {local address: last hour}, all proven)
        self.guessed_slowly = table(512)  # the same address -> (last time, proven)
        self.served = table(1024)    # (outside address, local address, service) -> last time it gave more than a refusal
        self.shared = table(64)      # (local address, service) -> (first visit, {outside network: its last tries, or one time when it was served})
        self.told = table(64)        # (local address, service) -> when shared guessing was reported

    def observe(self, f: dict[str, Any], learning: bool) -> tuple[str, dict[str, Any]] | None:
        """Behaviour and evidence, or None."""
        replies, up, down, src, ts = f.get("pkts_in"), f["bytes_out"], f["bytes_in"], self.name(caller(f["src_ip"])), f["ts"]
        full, dst = self.name(f["src_ip"]), self.name(f["dst_ip"])
        if f["proto"] != "TCP" or replies is None or replies < 3 or not up or not down:
            return None
        real = talked(f)
        kind = APPS.get(f.get("app_proto") or "") or PORTS.get(f["dst_port"])
        if kind is None:
            # FTP moves its files over connections of their own, to the same device. Whoever got in needs one for each list and
            # file, so they excuse only the next few visits; otherwise one look at any port would hide a month of guessing.
            if f["dst_port"] >= 1024 and (self._excused(src, dst) or 0 < self._short(src, device=f["dst_ip"]) < DOUBT):
                self.files.put((src, dst), (ts, 0))
            return None
        if up + down < LOOK[kind]:
            return None
        if down - HEADERS * replies > SERVED[kind]:
            self.served.put((src, dst, kind), ts)
            self._callers(f, kind)[neighbours(f["src_ip"])] = (ts,)
        if up + down > SMALL[kind]:
            if up + down <= REAL_TIMES * SMALL[kind]:
                return None
            when, sure = self.guessed.get(src, (-SESSION_AFTER, ""))
            if ts - when < SESSION_AFTER:
                return "guessed_login", {"bytes": up + down, "service": kind, **({} if real and sure else {"unconfirmed": True}),
                                         **({} if sure in ("", full) else {"by_this_address": 0})}
            when, sure = self.guessed_slowly.get(src, (-SESSION_AFTER, False))
            if ts - when < SESSION_AFTER:
                return "guessed_login", {"bytes": up + down, "service": kind, "by_this_address": 0,
                                         **({} if real and sure else {"unconfirmed": True})}
            # Only what the service sent counts: it sends much to those who got in, while anybody can send much to it.
            if self._short(src, ts) < DOUBT and down - EMPTY * replies > SMALL[kind]:
                self.workers.put(src, ts)
            return None
        table = self.visits if real else self.doubtful  # apart, so that made-up addresses push no real one out
        visits = self._recent(table, src, ts)
        visits.append((ts, f["dst_ip"], f["src_ip"]))
        table.put(src, visits)
        if ts - self.workers.get(src, -KNOWN_FOR) < KNOWN_FOR:
            return None
        if kind == "ftp" and (excused := self._excused(src, dst)):
            self.files.put((src, dst), (excused[0], excused[1] + 1))
            return None
        lately = [who for at, _, who in visits if ts - at < WINDOW]
        devices = len({ip for _, ip, _ in visits})
        if len(lately) < TRIES and (devices < SPREAD or len(visits) < SPREAD_TRIES):
            return self._slowly(f, src, dst, kind, real, learning)
        if learning:
            self.from_start.put(src, True)
        own = lately.count(f["src_ip"])
        # Several devices in an hour may be somebody at work, whose next session is no break-in.
        if len(lately) >= TRIES and (real or not self.guessed.get(src, (0.0, ""))[1]):
            self.guessed.put(src, (ts, full if real else ""))
        return "outside_logins", {"connections": len(lately), "devices": devices, "service": kind,
                                  **({} if own == len(lately) else {"by_this_address": own}),
                                  **({} if real else {"unconfirmed": True}),
                                  **({"since_start": True} if src in self.from_start and not learning else {})}

    def _callers(self, f: dict[str, Any], kind: str) -> dict[str, Any]:
        """Who called this service: the last tries of the last day (a deque), or when it was served in the last 30 (a tuple)."""
        key, ts = (f["dst_ip"], kind), f["ts"]
        first, callers = self.shared.get(key) or (ts, {})
        callers = {who: x for who, x in callers.items() if ts - x[-1] < (KNOWN_FOR if type(x) is tuple else DAY)}
        if len(callers) >= 256:
            del callers[min(callers, key=lambda who: callers[who][-1])]
        self.shared.put(key, (first, callers))
        return callers

    def _slowly(self, f: dict[str, Any], src: str, dst: str, kind: str, real: bool, learning: bool) -> tuple[str, dict[str, Any]] | None:
        ts = f["ts"]
        # Only for this service of this device: one FTP server that answers many wrong commands says nothing about SSH elsewhere.
        if ts - self.served.get((src, dst, kind), -KNOWN_FOR) < KNOWN_FOR:
            return None
        hour = int(ts // 3600)
        hours, devices, proven = self.slow.get(src) or ({}, {}, True)
        hours = {h: n for h, n in hours.items() if h > hour - HOURS}
        devices = {ip: h for ip, h in devices.items() if h > hour - HOURS}
        proven = real and (proven or not hours)
        hours[hour] = hours.get(hour, 0) + 1
        if dst in devices or len(devices) < 16:
            devices[dst] = hour
        self.slow.put(src, (hours, devices, proven))
        tries = sum(hours.values())
        if tries >= SLOW_TRIES:
            if learning:
                self.from_start.put(src, True)
            elif src not in self.from_start:
                self.guessed_slowly.put(src, (ts, proven))
            return "slow_outside_logins", {"connections": tries, "devices": len(devices), "hours": len(hours), "service": kind,
                                           **({} if proven else {"unconfirmed": True}), **({"may_be_work": True} if kind in SCRIPTED else {}),
                                           **({"since_start": True} if src in self.from_start and not learning else {})}
        if kind == "ftp":  # files go over connections of their own, so honest visits look refused
            return None
        callers, net, key = self._callers(f, kind), neighbours(f["src_ip"]), (f["dst_ip"], kind)
        tries = callers.setdefault(net, deque(maxlen=SHARED_TRIES))
        if type(tries) is tuple:
            return None
        tries.append(ts)
        served = sum(type(x) is tuple for x in callers.values())
        refused = sum(len(x) == SHARED_TRIES and ts - x[0] < DAY for x in callers.values())
        # The first day shows whether the service has many users, of whom some were not served yet.
        if ts - self.shared[key][0] < DAY or refused < max(SHARED, SHARED_TIMES * served) or (
                ts - self.told.get(key, -SHARED_AGAIN) < SHARED_AGAIN):
            return None
        self.told.put(key, ts)
        return "shared_outside_logins", {"networks": refused, "service": kind, "one_of_many": True}

    def _excused(self, src: str, dst: str) -> tuple[float, int] | None:
        moved = self.files.get((src, dst))
        return moved if moved and moved[1] < DOUBT else None

    def _short(self, src: str, ts: float = 0.0, device: str = "") -> int:
        return sum(not device or ip == device for table in (self.visits, self.doubtful) for _, ip, _ in self._recent(table, src, ts))

    @staticmethod
    def _recent(table: Any, src: str, ts: float) -> deque:
        visits = table.get(src)
        if visits is None:
            return deque(maxlen=128)
        while visits and ts - visits[0][0] >= SPREAD_WINDOW:
            visits.popleft()
        return visits

    # State ------------------------------------------------------------------------------------

    def state(self) -> dict[str, Any]:
        """Who worked here, who guessed, and who did so from the start: a restart must not make a stranger of an administrator.
        Counts of visits begin anew. The names are hashes, see FlowRules."""
        return {"workers": [[k, round(at)] for k, at in self.workers.items()],
                "files": [[*k, round(at), n] for k, (at, n) in self.files.items()],
                "served": [[*k, round(at)] for k, at in self.served.items()],
                "guessed": [[k, round(at), sure] for k, (at, sure) in self.guessed.items()],
                "guessed_slowly": [[k, round(at), sure] for k, (at, sure) in self.guessed_slowly.items()],
                "from_start": list(self.from_start)}

    def load(self, state: dict[str, Any], now: float) -> None:
        """Raises on damage. The tables keep their size, and no time lies in the future, where it would never end."""
        def when(at: Any) -> float:
            if type(at) not in (int, float) or not math.isfinite(at):
                raise ValueError("bad time")
            return min(float(at), now)

        for k, at in state.get("workers", ()):
            self.workers.put(str(k), when(at))
        for k, dst, at, n in state.get("files", ()):
            self.files.put((str(k), str(dst)), (when(at), int(n)))
        for k, dst, kind, at in state.get("served", ()):
            self.served.put((str(k), str(dst), str(kind)), when(at))
        for k, at, who in state.get("guessed", ()):
            self.guessed.put(str(k), (when(at), str(who)))
        for k, at, sure in state.get("guessed_slowly", ()):
            self.guessed_slowly.put(str(k), (when(at), sure is True))
        for k in state.get("from_start", ()):
            self.from_start.put(str(k), True)
