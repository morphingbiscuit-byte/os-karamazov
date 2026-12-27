"""Behaviour rules that first learn what each device normally talks to.

An outside address is ordinary, and no longer judged, a day after its first use here, if several devices use it. Age
alone is no excuse: a hostile device could visit its server once and wait. What a device already did during the
learning day is not told later. A destination that was reported does not become ordinary by getting older. Every table
has a cap.
"""

from __future__ import annotations

from array import array
from bisect import bisect_left, bisect_right
from collections import OrderedDict
from functools import lru_cache
import hashlib
import ipaddress
import json
import logging
import math
from operator import sub
from pathlib import Path
import secrets
import time
from typing import Any, Callable, Iterable, Sequence

from attack_memory import FACTOR, AttackMemory, median, shape, with_devices
from login_rules import LoginRules, has_content

LOGGER = logging.getLogger("karamazov-heuristics.flow_rules")

STATE_FILE = "flow-rules.json"
STATE_VERSION = 1
MAX_STATE_BYTES = 32 * 1024 * 1024
DAY = 86400.0
LEARN_SEC = DAY  # findings of the first day are a start-up summary, never a reason to block
MAX_CLOCK_STEP = 3600.0
UNPROVEN_IDLE = 600.0  # a source address that nothing answers gives up its place after this long
PINGS, GROUPS = frozenset({"ICMP", "IPV6-ICMP"}), frozenset(map(str, range(224, 240)))
AUTH_PORTS = frozenset({21, 22, 23, 445, 3389, 5900})
SENSITIVE_PORTS = frozenset({22, 135, 139, 445, 3389, 5985})
SCAN_PORT_WINDOW, SCAN_HOST_WINDOW, LATERAL_WINDOW, DNS_WINDOW = 7200.0, 3600.0, 7200.0, 600.0
SESSION_WINDOW, SESSION_MIN_AGE, SESSION_MAX_RATE = 3 * 3600.0, 5400.0, 2000.0
OFFLINE_DEVICES = 3  # get no answer from addresses they normally use, and nobody else gets one: the internet connection is down
MODEL_LOOKS_BACK = 7200.0  # its longer window, see adaptive_model.py
OFFLINE_NOISE = frozenset({"host_sweep", "port_scan", "new_failed", "calls_dead_address"})  # what an outage looks like
MAIL_SERVERS = 10  # new ones within an hour, contacted directly
# What common attacks look like on any network. These need no learned past, so they count from the first minute.
SWEEP_LOGINS, SPREAD_LOGINS = 5, 32  # local addresses tried for remote administration: unanswered in an hour, any in ten minutes
# Services that ordinary devices stay in contact with. Bots, remote-control tools and miners mostly use other TCP ports.
USUAL_PORTS = frozenset({
    22, 25, 53, 80, 81, 110, 123, 143, 443, 465, 587, 853, 989, 990, 993, 995, 1194, 1723, 1883, 1935, 3478, 3479, 4070, 5061,
    5222, 5223, 5228, 5229, 5230, 5269, 5349, 5938, 7680, 8000, 8080, 8443, 8883})
# A flood may be one connection with very many packets. Calls and tunnels are answered; what is sent blindly for a good
# reason (a camera to its recorder, say) goes on for days and has done so since the first day.
FLOOD_BYTES, FLOOD_RATE = 1e6, 1e5  # all of it unanswered; bytes a second
# Pings that look after a line send at most one packet a second. An hour of that with the largest packets is 5.4 MB.
PING_BYTES, PING_COUNT = 6e6, 10_000
CALLS_MIN = 60  # unanswered connections to one address, over an hour or more
# In an office someone sends a large file to a new address every hour. A single transfer is only worth a
# word when it is larger than what happens here about once a day.
# At home it is rare, so there the fixed limit stays.
ONE_TRANSFER_MAX, TRANSFER_MEMORY, TRANSFER_MIN_DEVICES = 1e9, 7 * DAY, 50
# Backup and file services change their address daily but stay in one block. From the day after an upload
# to a block was told, others to that block are told only when they are more than twice as large. The level rises only
# with a told upload, so it cannot be raised quietly step by step.
UPLOAD_AGAIN, UPLOAD_MEMORY = 2.0, 90 * DAY
# A reported destination stays reported this long after the last time, unless marked twice as a false alarm. Otherwise a
# control server would count as ordinary after a day, and the next device it takes over would raise nothing.
# A destination told for more devices than REPORTED_MAX may become ordinary: it is more likely a new service, and the
# administrator has heard of it often enough.
REPORTED_MEMORY, REPORTED_MAX = 30 * DAY, 3
# On the first day every destination is new and ordinary services are reported too. Those keep their protection from
# automatic blocking, but they are judged again after learning and told once more if they go on.
FIRST_DAY_MAX, FIRST_DAY_PER_DEVICE, SHARED_BY = 1024, 64, 3
CONTACTS = frozenset({"beacon", "upload", "lasting_contact", "calls_dead_address"})
# So many devices must have used an outside address, or a port, before it is ordinary here. One hostile device controls
# all of its own history, but not that of the others. A source address that appeared after the learning day counts only
# when it is a week old, since a hostile device can make up others.
VOUCHERS, VOUCHER_AGE = 3, 7 * DAY
# Ports of other outside addresses in use within the hour, and how much one of these addresses may get without a notice.
SWARM, SWARM_BYTES = 10, 5e8
LOGINS, LOGINS_SETTLED = 10, 30  # connections to one login service within ten minutes, to a new one and a familiar one
# When most devices suddenly talk mainly to new addresses, the network changed (a new provider, say).
MOVED_SHARE, MOVED_MIN_DEVICES, ACTIVE_FLOWS = 0.5, 3, 50
BEACON_MIN, BEACON_SHARE = 5, 0.03
REMEMBERED = 4096  # addresses and names whose hash and place are kept at hand


def spread(ordered: Sequence[float], mid: float, limit: float) -> float:
    """The median distance of sorted values from mid, or infinity when it is certainly above limit."""
    near = bisect_right(ordered, mid + limit * 1.01) - bisect_left(ordered, mid - limit * 1.01)
    return median(sorted([abs(v - mid) for v in ordered])) if near >= len(ordered) // 2 else math.inf


@lru_cache(maxsize=1024)
def _block(ip: str) -> str:
    """The neighbourhood of an address: /20 in IPv4, /48 in IPv6."""
    addr = ipaddress.ip_address(ip)
    return f"{addr.version}:{int(addr) >> (12 if addr.version == 4 else 80):x}"


def plain_ping(f: dict[str, Any]) -> bool:
    """An answered echo of ordinary size, up to 56 bytes of content: a look whether a line works. Larger ones may carry data."""
    if f["proto"] not in PINGS:
        return False
    n = f.get("pkts_in")
    return bool(n) and max(f["bytes_out"], f["bytes_in"]) <= 104 * n


def begun(f: dict[str, Any]) -> float:
    """When the connection of this record began."""
    start = f.get("begun")
    return f["ts"] - f.get("age", 0.0) if start is None else start


class Capped(OrderedDict):
    """Dict that forgets its least recently used entry when full."""

    def __init__(self, cap: int) -> None:
        super().__init__()
        self.cap = cap

    def put(self, key: Any, value: Any) -> Any:
        self[key] = value
        self.move_to_end(key)
        if len(self) > self.cap:
            self.popitem(last=False)
        return value


class SmallCapped(dict):
    """Capped for up to some hundred entries, in half the memory. A router keeps about ten of these for each device.

    Finding the oldest entry takes longer the larger the table is, so the tables of the whole network stay Capped."""
    __slots__ = ("cap",)

    def __init__(self, cap: int) -> None:
        super().__init__()
        self.cap = cap

    def put(self, key: Any, value: Any) -> Any:
        if key in self:
            del self[key]
        elif len(self) >= self.cap:
            del self[next(iter(self))]
        self[key] = value
        return value


class _Users:
    """What was used -> {device: first use}. What several devices use has a table of its own, so a single device that
    meets thousands of addresses, for file sharing or on purpose, cannot push it out."""

    def __init__(self, cap: int) -> None:
        self.few, self.several = Capped(cap), Capped(cap)

    def get(self, key: Any) -> dict[str, float]:
        return self.several.get(key) or self.few.get(key) or {}

    def put(self, key: Any, users: dict[str, float]) -> None:
        if len(users) >= VOUCHERS:
            self.few.pop(key, None)
            self.several.put(key, users)
        else:
            self.few.put(key, users)

    def rows(self) -> list[list[Any]]:
        return [[k, *(x for d, v in w.items() for x in (d, round(v)))]
                for table in (self.few, self.several) for k, w in table.items()]


class _Device:
    __slots__ = ("born", "known", "ports", "hosts", "flows", "sent", "dns", "admin", "sessions", "silent", "novel", "answered", "good",
                 "seen", "logins", "near", "peers")

    def __init__(self, t: float, max_known: int) -> None:
        self.born = self.seen = t
        self.known: SmallCapped = SmallCapped(max_known)   # (destination, port) -> first seen
        self.near: SmallCapped = SmallCapped(max_known)    # the same for local devices, so that web pages do not push them out
        self.ports: SmallCapped = SmallCapped(32)          # destination -> {port: time} of connections that failed
        self.hosts: SmallCapped = SmallCapped(32)          # port -> {destination: time} of connections that failed
        self.flows: SmallCapped = SmallCapped(128)         # (destination, port) -> times of the last connections
        # destination -> sent, received, connections in all, then five-minute slot, the same three, and so on
        self.sent: SmallCapped = SmallCapped(128)
        self.dns: SmallCapped = SmallCapped(32)            # domain -> {name below it: time}
        self.admin: dict = {}  # new (destination, port) on remote-administration ports
        self.sessions: SmallCapped = SmallCapped(32)       # (destination, port) -> recent (time, duration, bytes)
        self.silent: SmallCapped = SmallCapped(64)         # (destination, port) that never answers -> [since, last, tries]
        self.good: SmallCapped = SmallCapped(64)           # port -> [time, answered connections to outside, fading]
        self.peers: SmallCapped = SmallCapped(64)          # outside address with a high port that answered -> (last time, port)
        self.logins: dict = {}  # local address tried for remote administration -> time
        self.novel, self.answered = 0.0, 0       # share of its connections that go to unusual addresses

    @property
    def answers(self) -> bool:
        """Something has answered it, so its address is not made up."""
        return bool(self.known or self.near)

    def met(self, inside: bool, key: tuple[str, int]) -> float | None:
        """First use of a destination. The state of 2.1 kept local ones among the others."""
        first = self.near.get(key) if inside else None
        return self.known.get(key) if first is None else first


def _distinct(table: dict, key: Any, t: float, window: float, cap: int = 64) -> int:
    """How many different keys were seen within the window, this one included."""
    table.pop(key, None)
    table[key] = t
    while table:
        oldest = next(iter(table))
        if table[oldest] >= t - window and len(table) <= cap:
            break
        del table[oldest]
    return len(table)


class FlowRules:
    """Feed it extracted fields; it returns what stands out as dicts, repeats included."""

    def __init__(
        self,
        is_internal: Callable[[str], bool],
        *,
        zone_of: Callable[[str], str] = lambda _ip: "",
        state_path: Path | None = None,
        max_devices: int = 256,
        max_known: int = 512,
        beacon_min_callbacks: int = 10,
        port_threshold: int = 15,
        host_threshold: int = 8,
        exfil_ratio: float = 5.0,
        exfil_bytes: int = 10 * 1024 * 1024,
    ) -> None:
        self.is_internal, self.zone_of = is_internal, zone_of
        self.is_inside = lru_cache(maxsize=REMEMBERED)(lambda ip: is_internal(ip) or bool(zone_of(ip)))
        self.state_path = state_path
        self.saved_with: list[Callable[[Callable[[Path, str], None]], None]] = []  # state that uses the same key
        self.max_known = max_known
        self.beacon_min = beacon_min_callbacks
        self.unanswered_ports = port_threshold  # when the source does not say whether anyone answered
        self.failed_ports = max(4, round(port_threshold * 8 / 15))
        self.failed_hosts = host_threshold
        self.exfil_ratio, self.exfil_bytes = exfil_ratio, exfil_bytes
        self.memory = AttackMemory()
        self._reset(max_devices)
        if state_path is not None and state_path.is_file():
            try:
                self._load(state_path)
            except Exception as exc:  # noqa: BLE001 - any damage means relearn, never a dead daemon
                LOGGER.warning("Learned destinations unusable (%s: %s); learning starts over", type(exc).__name__, exc)
                self.memory = AttackMemory()
                self._reset(max_devices)

    def _reset(self, max_devices: int) -> None:
        self.t = 0.0      # time this has been learning; a jump of the wall clock moves it one step at most
        self.last = 0.0   # time stamp of the newest event
        self.salt = secrets.token_bytes(16)
        self._id = lru_cache(maxsize=REMEMBERED)(self._hash)
        self.devices: Capped = Capped(max_devices)
        self.unproven: OrderedDict = OrderedDict()  # devices that nothing has answered yet -> last look
        self.network: Capped = Capped(8192)      # (destination, port) -> first seen by any device
        self.users = _Users(4096)                # outside address -> {device: first answered use}, a few
        self.port_users = _Users(1024)           # the same for ports
        self.excused: Capped = Capped(8192)      # (device, (destination, port), behaviour) of the learning day
        self.vouching_since = -DAY               # or since a state of 1.5 was loaded
        self.crossed: Capped = Capped(512)       # (zone, other zone, administration port) -> first use
        self.transfers: Capped = Capped(256)     # (device, day) -> its largest single upload to a new address
        self.told_uploads: Capped = Capped(512)  # address block -> [first told, last seen, size told, by which device and to where]
        self.reported: Capped = Capped(2048)     # destination of a beacon, upload or lasting contact -> [last told, devices]
        self.first_day: dict[str, list] = {}     # the same, only suspicious while learning -> [when, first devices that use it]
        self.online_at = -math.inf                 # start of the last connection that an outside address answered
        self.unheard: Capped = Capped(64)          # device -> start and address of its last unanswered connection to one it normally uses
        self.outages = 0                           # that have ended
        self.back_at = -math.inf                   # when the last one did
        self.cleared: frozenset[str] = frozenset()  # of these, the ones the administrator released
        self.attackers: frozenset[str] = frozenset()  # destinations of confirmed attacks
        self.names: Capped = Capped(16384)       # domain -> first seen
        self.names_from = 0.0                    # when this table began
        self.outside: Capped = Capped(512)       # outside address -> ports it tried here
        self.proven: Capped = Capped(1024)       # outside address -> last time a service here sent it content over TCP
        self.logins = LoginRules(Capped, lambda text: self._id(text))
        self.starts: Capped = Capped(256)        # (device, destination) -> (start of a minute, unanswered connections since)
        self.beacons: Capped = Capped(512)       # device -> (when it got a new regular contact, whether many did)
        self.ignored_devices = 0
        self._moving: set[str] = set()           # devices that talk mainly to new addresses

    def _hash(self, text: str) -> str:
        return hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=6, key=self.salt).hexdigest()

    @property
    def learning(self) -> bool:
        return self.t < LEARN_SEC

    @property
    def network_moved(self) -> bool:
        """Counted in devices, so one or two hostile ones cannot bring it about."""
        if self.learning or len(self._moving) < MOVED_MIN_DEVICES:
            return False
        yesterday = self.t - DAY
        moved = 0
        for key in self._moving:
            dev = self.devices.get(key)
            moved += dev is not None and dev.novel > MOVED_SHARE and dev.answered >= ACTIVE_FLOWS and dev.born <= yesterday
        return moved >= MOVED_MIN_DEVICES and 2 * moved >= sum(
            [d.answered >= ACTIVE_FLOWS and d.born <= yesterday for d in self.devices.values()])

    def known_destination(self, dst: str) -> bool:
        """True when several devices use this address, the first for more than a day, and it was not reported."""
        return self._common(self._id(dst))

    def _common(self, key: str) -> bool:
        return self._aged(key) and self._accepted(key)

    def _accepted(self, key: str) -> bool:
        """Of an address that is old enough: whether it was released, or enough devices use it."""
        told = self.reported.get(key)  # here: marked as a false alarm, told often enough, or long ago
        released = told is not None and self.t - told[0] < REPORTED_MEMORY
        return released or key in self.cleared or self._vouched(self.users.get(key))

    def pinged_before(self, f: dict[str, Any]) -> bool:
        dev = self.devices.get(self._id(f["src_ip"]))
        return dev is not None and len(dev.flows.get((self._id(f["dst_ip"]), f["dst_port"])) or ()) > 1

    def is_real(self, src: str) -> bool:
        """Whether this is a local device that something has answered."""
        dev = self.devices.get(self._id(src)) if src and self.is_inside(src) else None
        return dev is not None and dev.answers

    def new_name(self, name: str, window: float) -> bool:
        """Whether a domain was seen here for the first time within the window. On the first day nothing is news."""
        key = self._id(name)
        first = self.names.put(key, self.names.get(key, self.t))
        return first >= self.names_from + LEARN_SEC and self.t - first <= window

    def _vouched(self, users: dict[str, float]) -> bool:
        if len(users) < VOUCHERS or self.t - min(users.values()) < DAY:
            return False
        missing, devices, week_ago = VOUCHERS, self.devices, self.t - VOUCHER_AGE
        for device in users:
            dev = devices.get(device)
            if dev is not None and (dev.born < LEARN_SEC or dev.born <= week_ago):  # as in _may_vouch
                missing -= 1
                if not missing:
                    return True
        return False

    def _may_vouch(self, device: str) -> bool:
        dev = self.devices.get(device)
        return dev is not None and (dev.born < LEARN_SEC or self.t - dev.born >= VOUCHER_AGE)

    def _used(self, table: _Users, key: Any, device: str) -> None:
        popular = table.several.get(key)
        if popular is not None and device in popular:  # by far the most frequent case
            table.several.move_to_end(key)
            return
        users = popular or table.few.get(key) or {}
        if device not in users:
            if len(users) >= VOUCHERS + 2:
                devices, t = self.devices, self.t
                for other in users:
                    dev = devices.get(other)
                    if dev is None or not (dev.born < LEARN_SEC or t - dev.born >= VOUCHER_AGE):  # not self._may_vouch(other)
                        if self._may_vouch(device):  # it takes the place of one that may not
                            del users[other]
                        break
            if len(users) < VOUCHERS + 2:
                users[device] = self.t
        table.put(key, users)

    def _aged(self, key: str) -> bool:
        """Some device used it a day ago or earlier, and it was not reported."""
        seen = self.network.get(key)
        return seen is not None and self.t - seen >= DAY and not self._reported(key)

    def _reported(self, key: str) -> bool:
        if key in self.attackers:
            return True
        told = self.reported.get(key)
        return (told is not None and self.t - told[0] < REPORTED_MEMORY and len(told[1]) <= REPORTED_MAX
                and key not in self.cleared)

    def _report(self, key: str, device: str) -> None:
        told = self.reported.get(key)
        devices = told[1] if told is not None and self.t - told[0] < REPORTED_MEMORY else []
        if device not in devices and len(devices) <= REPORTED_MAX:
            devices = [*devices, device]
        self.reported.put(key, [self.t, devices])

    def _pending(self, key: str) -> list[str] | None:
        """The first devices that use a destination which was suspicious on the first day."""
        since, users = self.first_day.get(key, (-REPORTED_MEMORY, None))
        return users if self.t - since < REPORTED_MEMORY and key not in self.cleared else None

    def _remember(self, key: str, device: str, out: list[dict[str, Any]]) -> None:
        """A reported destination does not become ordinary by getting older."""
        # Not when many devices do the same at once: then a service moved, and it should become ordinary.
        kinds = [x["evidence"] for x in out if x["evidence"]["behaviour"] in CONTACTS and "widespread" not in x["evidence"]]
        if any(e["behaviour"] != "calls_dead_address" and (
                e.get("known_attack") or not (e.get("learning") or e.get("since_start"))) for e in kinds):
            self._report(key, device)
        elif kinds and self.learning and key not in self.first_day and len(self.first_day) < FIRST_DAY_MAX and (
                sum(users[0] == device for _, users in self.first_day.values()) < FIRST_DAY_PER_DEVICE):
            self.first_day[key] = [self.t, [device]]

    def clear(self, addresses: Iterable[str]) -> None:
        """Destinations that a false-alarm mark released (Marks.released): these may become ordinary."""
        self.cleared = frozenset(self._id(ip) for ip in addresses if ip)

    def confirm(self, attacks: Iterable[Any], taken_back: Iterable[Any] = ()) -> None:
        """All findings now confirmed as attacks. Their destinations stay reported and their behaviour is remembered."""
        attacks = list(attacks)
        self.attackers = frozenset(self._id(f.dst_ip) for f in attacks if f.dst_ip)
        for f in attacks:
            self.remember(f)
        for f in taken_back:
            self.memory.forget_like(str(f.evidence.get("behaviour")), f.dst_port, f.evidence.get("shape"), f.ts)

    def remember(self, f: Any) -> None:
        self.memory.learn(str(f.evidence.get("behaviour")), f.dst_port, f.evidence.get("shape"), f.ts, self.t)

    def _recall(self, kind: str, f: dict[str, Any], form: list[float], about: str) -> dict[str, Any] | None:
        return None if self.learning else self.memory.recall(
            kind, f["dst_port"], form, self._id(f"{f['src_ip']}|{about}"), self.t)

    def _tick(self, ts: float) -> None:
        step = ts - self.last
        if self.last and step > 0:
            self.t += min(step, MAX_CLOCK_STEP)
        if step < -MAX_CLOCK_STEP:  # clock set back: old time stamps would never leave the windows
            for d in self.devices.values():
                for table in (d.good, d.ports, d.hosts, d.flows, d.sent, d.dns, d.admin, d.logins, d.sessions, d.silent, d.peers):
                    table.clear()
            self.outside.clear()
            self.last = ts
        self.last = max(self.last, ts)

    def _device(self, src: str) -> _Device | None:
        key = self._id(src)
        dev = self.devices.get(key)
        if dev is None:
            if len(self.devices) >= self.devices.cap and not self._make_room():
                self.ignored_devices += 1
                return None
            dev = _Device(self.t, self.max_known)
            self.unproven[key] = self.t
        dev.seen = self.t
        return self.devices.put(key, dev)

    def _make_room(self) -> bool:
        """Made-up source addresses must not push out devices that are in use, or keep new ones out for long."""
        while self.unproven:  # nothing has ever answered these; the one not looked at for longest is first
            key, looked = next(iter(self.unproven.items()))
            dev = self.devices.get(key)
            if dev is None or dev.answers:
                del self.unproven[key]
            elif self.t - dev.seen >= UNPROVEN_IDLE:
                del self.unproven[key], self.devices[key]
                self._moving.discard(key)
                return True
            elif self.t - looked >= UNPROVEN_IDLE:  # still busy
                self.unproven[key] = self.t
                self.unproven.move_to_end(key)
            else:
                break
        key, dev = next(iter(self.devices.items()))
        if self.t - dev.seen < DAY:
            return False
        del self.devices[key]
        self.unproven.pop(key, None)
        self._moving.discard(key)
        return True

    # Rules ------------------------------------------------------------------------------------

    def observe(self, f: dict[str, Any]) -> list[dict[str, Any]]:
        src, dst, port, ts = f["src_ip"], f["dst_ip"], f["dst_port"], f["ts"]
        if not src:
            return []
        self._tick(ts)
        inside = self.is_inside(src)
        if f["dns_query"]:
            dev = self._device(src) if inside else None
            return self._dns(dev, f) if dev is not None and f.get("dns_type") not in ("answer", "response") else []
        if f["event_type"] != "flow" or not dst or dst == "255.255.255.255":
            return []
        if not inside:
            return self._from_outside(f)
        if port == 53 and self.is_inside(dst):
            return []
        dev = self._device(src)
        if dev is None:
            return []
        if port == 53:
            return self._port_53(dev, f)
        found = self._flow(dev, f)
        return self.explain(f, found) if found else found

    def _offline(self, began: float) -> bool:
        """Whether nobody outside has answered for a minute, neither new addresses nor several that are in daily use."""
        if began - self.online_at < 60:
            return False
        lost = [where for at, where in self.unheard.values() if max(self.online_at, began - 3600) < at]
        return len(lost) >= OFFLINE_DEVICES and len(set(lost)) >= OFFLINE_DEVICES

    def lately_offline(self, f: dict[str, Any]) -> bool:
        """Whether the connection is down, or came back so recently that the model still looks at the time without it."""
        return self.t - self.back_at < MODEL_LOOKS_BACK or self._offline(begun(f))

    def _back_online(self) -> None:
        """What went unanswered during an outage says nothing about the devices."""
        self.outages += 1
        self.back_at = self.t
        for dev in self.devices.values():
            dev.hosts.clear()
            dev.silent.clear()

    def explain(self, f: dict[str, Any], found: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Unanswered calls while the internet connection is down are one story for the whole network. Three devices that
        scan do not look like this: they do not lose addresses in daily use while nobody at all gets an answer."""
        if not found or self.is_inside(f["dst_ip"]):
            return found
        if not self._offline(begun(f)):
            return found
        for x in found:
            if x["evidence"]["behaviour"] in OFFLINE_NOISE:
                x["evidence"].update(widespread=True, offline=True)
                x["summary"] += ". Several devices got no answer from addresses they normally use: the internet connection was probably down"
                x["about"] += "|offline"  # what goes on afterwards is told on its own
        return found

    def _from_outside(self, f: dict[str, Any]) -> list[dict[str, Any]]:
        found = self.logins.observe(f, self.learning) if self.is_inside(f["dst_ip"]) else None
        if found is not None:
            behaviour, evidence = found
            made_up = ". The address may be made up, because nothing shows that the service answered with data" if "unconfirmed" in evidence else ""
            if behaviour == "guessed_login":
                return [self._found("lateral_recon", "T1078", 88, behaviour, f, "An outside address that was guessing passwords here "
                                    f"less than a day ago now had a {evidence['service']} session that moved {evidence['bytes'] / 1e6:.1f} MB. "
                                    f"It may have found a password{made_up}", evidence)]
            if behaviour == "slow_outside_logins":
                return [self._found("lateral_recon", "T1110", 72, behaviour, f, f"An outside address opened {evidence['connections']} short "
                                    f"{evidence['service']} connections here within a day and never got more than a refused login does, as when "
                                    f"passwords are tried slowly{'. A script of your own can look the same' if 'may_be_work' in evidence else ''}{made_up}",
                                    evidence, about="logins")]
            if behaviour == "shared_outside_logins":
                return [self._found("lateral_recon", "T1110", 74, behaviour, f, f"Outside addresses from {evidence['networks']} networks each "
                                    f"opened several short {evidence['service']} connections to this device within a day and never got more "
                                    "than a refused login does, as when many computers share the guessing of a password. This one is the last of them",
                                    evidence, about=f"{f['dst_ip']}|{evidence['service']}")]
            return [self._found("lateral_recon", "T1110", 82, behaviour, f, f"An outside address opened {evidence['connections']} short "
                                f"{evidence['service']} connections here within ten minutes and altogether to {evidence['devices']} local "
                                f"{'address' if evidence['devices'] == 1 else 'addresses'} within the hour, as when passwords are guessed{made_up}",
                                evidence, about="logins")]
        if f["proto"] == "TCP" and has_content(f):
            self.proven.put(f["src_ip"], f["ts"])
        tried = self.outside.get(f["src_ip"])
        if tried is None:
            tried = {}
        self.outside.put(f["src_ip"], tried)
        n = _distinct(tried, f["dst_port"], f["ts"], 60.0, max(64, self.unanswered_ports)) if f["dst_port"] else 0
        if n < self.unanswered_ports:
            return []
        # First packets alone prove no sender, and an innocent address must not be blocked for forged ones.
        real = abs(f["ts"] - self.proven.get(f["src_ip"], -DAY)) < DAY
        return [self._found("lateral_recon", "T1046", 80, "outside_scan", f,
                            f"An outside address tried {n} ports here within a minute",
                            {"unique_dst_ports": n, **({} if real else {"unconfirmed": True})}, about="")]

    def _dns(self, dev: _Device, f: dict[str, Any]) -> list[dict[str, Any]]:
        parts = [p for p in f["dns_query"].strip().lower().rstrip(".").split(".") if p]
        if len(parts) < 3 or parts[-1] in ("arpa", "local", "lan"):
            return []
        zone, below = ".".join(parts[-2:]), ".".join(parts[:-2])
        names = dev.dns.get(zone)
        if names is None:
            names = {}
        dev.dns.put(zone, names)
        n = _distinct(names, self._id(below) + f":{len(below)}", f["ts"], DNS_WINDOW)
        volume = sum(int(k.rsplit(":", 1)[1]) for k in names)
        # Content networks also use long random names, but few different ones per domain and window.
        if volume <= 600 * FACTOR or n < 5 * FACTOR:
            return []
        form, like = shape(volume / n), None
        if volume <= 600 or n < 5:
            like = self._recall("dns_volume", f, form, zone)
            if like is None:
                return []
        return [self._found("dga_dns_tunnel", "T1071.004", 78, "dns_volume", f,
                            f"{n} different long names under {zone} within ten minutes",
                            {"dns_query": zone, "different_names": n, "characters": volume, "shape": form, **(like or {})}, about=zone)]

    def _port_53(self, dev: _Device, f: dict[str, Any]) -> list[dict[str, Any]]:
        """Name lookups go to outside servers all day, so only what no lookup looks like counts: a flood or an upload."""
        key, ts, out = (self._id(f["dst_ip"]), 53), f["ts"], []
        recent = dev.flows.get(key) or array("d")
        dev.flows.put(key, recent)
        recent.append(ts)
        if len(recent) > 64:
            del recent[0]
        if f.get("pkts_in") == 0:
            if len(recent) == 64 and ts - recent[0] < 60:
                # A device that lost its name server asks a few times a second; a flood is faster.
                out.append(self._flood(f, common=ts - recent[0] < 20))
        elif f["bytes_out"] > 5e4 or key[0] in dev.sent:
            out += self._upload(dev, f, key[0], *self._sent(dev, key[0], ts, f["bytes_out"], f["bytes_in"]))
        return out

    def _flow(self, dev: _Device, f: dict[str, Any]) -> list[dict[str, Any]]:
        src, dst, port, ts, t = f["src_ip"], f["dst_ip"], f["dst_port"], f["ts"], self.t
        up, down, replies = f["bytes_out"], f["bytes_in"], f.get("pkts_in")
        inside, me, where = self.is_inside(dst), self._id(src), self._id(dst)
        # None: the source does not count packets, so nobody can say whether the other side answered.
        failed = None if replies is None else replies == 0 or (f["proto"] == "TCP" and replies <= 1 and down < 100)
        ntp = port == 123 and f["proto"] == "UDP" and up < 2000  # clocks ask many servers, at fixed intervals
        key = (where, port)
        first = dev.met(inside, key)
        fresh = first is None
        if fresh:
            first = t
        if not failed:  # an address that never answers is not part of ordinary use
            (dev.near if inside else dev.known).put(key, first)
        aged = not inside and self._aged(where)
        if not inside and failed is not None:
            began = begun(f)
            if not failed:
                if began > self.online_at:
                    if began - self.online_at >= 60 and self._offline(began):
                        self._back_online()
                    self.online_at = began
            elif t - first >= DAY:
                self.unheard.put(me, (began, where))
        if not failed and not inside:
            self._used(self.users, where, me)
            if port:
                self._used(self.port_users, port, me)
            if port >= 1024:
                dev.peers.put(where, (ts, port))
            dev.good.put(port, [ts, self._good(dev, port, ts) + 1])
            dev.answered += 1
            dev.novel += 0.02 * ((not aged) - dev.novel)
            if dev.novel > MOVED_SHARE:
                self._moving.add(me)
            else:
                self._moving.discard(me)
            seen = self.network.get(where, t)
            self.network.put(where, min(first, seen))  # in use, so it is not forgotten
            if first < seen:
                aged = self._aged(where)
        pending = None if inside else self._pending(where)
        if pending is not None and first >= LEARN_SEC and len(pending) >= SHARED_BY:
            pending = None  # a device that came later may use what several devices used from the start
        if pending is not None and not failed and me not in pending and len(pending) < SHARED_BY:
            pending.append(me)
        common = aged and pending is None and self._accepted(where)
        settled = t - first >= DAY
        if settled and (common or inside and port not in AUTH_PORTS):
            return []
        out: list[dict[str, Any]] = []
        since_start = pending is not None and not self.learning and first < LEARN_SEC

        def always_did(behaviour: str) -> bool:
            old = (me, key, behaviour)
            if self.learning or settled and t - self.vouching_since < DAY:
                self.excused.put(old, True)
            if not settled or old not in self.excused or pending is not None or self._reported(where):  # judged again
                return False
            self.excused.move_to_end(old)
            return True

        def add(x: dict[str, Any]) -> None:
            if since_start and not x["evidence"].get("known_attack"):
                x["evidence"]["since_start"] = True
                x["summary"] += ". It did so from the start, while this network was still being learned"
                if len(pending or ()) >= SHARED_BY:
                    x["evidence"]["shared"] = True
            out.append(x)

        def say(detector: str, mitre: str, score: int, behaviour: str, **kw: Any) -> None:
            if not always_did(behaviour):
                add(self._found(detector, mitre, score, behaviour, f=f, **kw))

        if inside and port in SENSITIVE_PORTS:
            here, there = f.get("vlan_zone") or self.zone_of(src), f.get("dst_vlan_zone") or self.zone_of(dst)
            if self._crosses(here, there, port, bool(failed)) and not settled:
                say("lateral_recon", "T1021", 86, "zone_crossing", summary=f"This device reached for port {port} in "
                    f"{there}, which nothing in {here or 'its network'} has used there before",
                    evidence={"zones": f"{here}->{there}"})

        # Peer-to-peer programs, calls and games try many high UDP ports of many addresses as a matter of course.
        chatter = f["proto"] == "UDP" and port >= 1024 and not inside
        if port and failed is not False and not ntp and not chatter and not settled:
            ports = dev.ports.get(where) or {}
            dev.ports.put(where, ports)
            hosts = dev.hosts.get(port) or {}
            dev.hosts.put(port, hosts)
            window, limit = (SCAN_PORT_WINDOW, self.failed_ports) if failed else (60.0, self.unanswered_ports)
            n = _distinct(ports, port, ts, window, max(64, limit))
            like = self._recall("port_scan", f, [], dst) if failed and FACTOR * limit <= n < limit else None
            if n >= limit or like:
                say("lateral_recon", "T1046", 80, "port_scan", summary=f"This device tried {n} ports of one address, "
                    "nearly all without an answer", evidence={"unique_dst_ports": n, "shape": [], **(like or {})}, about=dst)
            if failed or inside:
                n = _distinct(hosts, where, ts, SCAN_HOST_WINDOW if failed else 60.0,
                              max(64, self.failed_hosts))
                near = n >= FACTOR * self.failed_hosts and (inside or n > self._good(dev, port, ts))
                like = self._recall("host_sweep", f, [], str(port)) if near and n < self.failed_hosts else None
                if near and (n >= self.failed_hosts or like):
                    say("lateral_recon", "T1046", 82, "host_sweep", summary=f"This device tried port {port} on {n} "
                        "addresses, nearly all without an answer", evidence={"unique_hosts": n, "shape": [], **(like or {})}, about=str(port))

        recent = dev.flows.get(key) or array("d")
        dev.flows.put(key, recent)
        recent.append(ts)
        if len(recent) > 64:
            del recent[0]
        if inside:
            if not settled and (port in AUTH_PORTS or port in SENSITIVE_PORTS):
                self._logins(dev, where, bool(failed), ts, say)
            if port in AUTH_PORTS:
                tries = LOGINS_SETTLED if settled else LOGINS
                full, few = len(recent) >= tries and ts - recent[-tries] < 600, math.ceil(tries * FACTOR)
                like = self._recall("repeated_login", f, [], f"{dst}|{port}") if (
                    not full and len(recent) >= few and ts - recent[-few] < 600) else None
                if full or like:
                    say("lateral_recon", "T1110", 78, "repeated_login", summary=f"This device opened port {port} of one "
                        f"local address {tries if full else few} times within ten minutes",
                        evidence={"connections": len(recent), "shape": [], **(like or {})})
            if port in SENSITIVE_PORTS and fresh:
                n = _distinct(dev.admin, key, ts, LATERAL_WINDOW)
                if n >= 4:
                    say("lateral_recon", "T1021", 80, "lateral_movement", summary=f"This device reached for remote "
                        f"administration on {n} local addresses it had not used before", evidence={"new_targets": n}, about=str(port))
            return out
        calls = self._calls(me, key, f) if replies == 0 and f["proto"] == "TCP" and f.get("kernel") else 0
        if replies == 0 and len(recent) == 64 and ts - recent[0] < 60:
            out.append(self._flood(f))
            # Not UDP, where pictures and measurements are sent without any answer.
            if f["proto"] == "TCP" and port and where not in self.network and key not in dev.known:  # so a block takes nothing away from anybody
                out[-1]["evidence"].update(never_answered=True, calls=calls)
        elif replies == 0 and up >= FLOOD_BYTES and up >= FLOOD_RATE * (f.get("age") or 1) and not self._is_group(dst):
            old = (me, key, "flood")
            if self.learning:
                self.excused.put(old, True)
            if self.learning or old not in self.excused:
                add(self._found("lateral_recon", "T1498", 78, "flood", f, f"This device sent one address {up / 1e6:.1f} MB "
                                "at high speed without any answer", {"bytes_out": up, "seconds": f.get("age") or 0}))
                out[-1]["evidence"].pop("known_attack", None)
        if f["proto"] in PINGS:
            # A ping that has run all day is one record at its end, so only an hour's share of it counts.
            share = min(1.0, 3600 / max(1, f.get("age") or 0))
            pinged, count, _ = self._sent(dev, where + "|ping", ts, int(up * share), int((replies or 0) * share))
            if (pinged >= PING_BYTES or count >= PING_COUNT) and not always_did("upload"):
                add(self._found("exfil_asymmetry", "T1048", 74, "upload", f, f"This device sent {pinged / 1e6:.1f} MB in pings to a "
                                "new address within an hour, far more than a check of the line needs",
                                {"bytes_out": pinged, "pings": count}, about=dst))
        if port == 25 and not common:
            n = self._mail_servers(dev, where, ts)
            if n:
                say("lateral_recon", "T1071.003", 76, "mail_burst", summary=f"This device sent mail directly to {n} new mail "
                    "servers within an hour, as devices that spread spam do", evidence={"mail_servers": n}, about="25")
        if failed and not common and not ntp and not settled:  # one that answered for a day is a service with a fault
            calls = dev.silent.get(key)
            if calls is None or ts - calls[1] > 3600:
                calls = dev.silent.put(key, [ts, ts, 0])
            calls[1:] = ts, calls[2] + 1
            full, form = calls[2] >= CALLS_MIN and ts - calls[0] >= 3600, shape((ts - calls[0]) / max(1, calls[2] - 1))
            like = self._recall("calls_dead_address", f, form, f"{dst}|{port}") if (
                not full and calls[2] >= CALLS_MIN * FACTOR and ts - calls[0] >= 3600 * FACTOR) else None
            if full or like:
                say("c2_beacon", "T1071", 65, "calls_dead_address", summary=f"This device tried a new address "
                    f"{calls[2]} times and never got an answer", evidence={"tries": calls[2], "shape": form, **(like or {})})
        if failed or common or ntp:
            return out
        total_up, total_down, count = self._sent(dev, where, ts, up, down)
        times: list[float] = []
        if not plain_ping(f) and len(recent) >= max(4, self.beacon_min * FACTOR if self.memory.records else self.beacon_min):
            times = sorted(recent)
            if ts - recent[0] >= DAY:  # what comes once a day is an update or a backup
                times = times[bisect_right(times, ts - DAY):]
        full = len(times) >= self.beacon_min and ts - times[0] > 1800
        if full or (self.memory.records and len(times) >= max(4, self.beacon_min * FACTOR) and ts - times[0] > 180):
            gaps = sorted(map(sub, times[1:], times))
            mid = median(gaps)
            off = spread(gaps, mid, 0.35 * mid) / mid if mid >= 20 else math.inf
            steady = off < 0.35
            form = shape(mid, total_up / count, total_down / count) if steady else []
            like = self._recall("beacon", f, form, f"{dst}|{port}") if steady and not full else None
            if steady and (full or like):
                say("c2_beacon", "T1071", 70 + int(18 * (1 - off)), "beacon", summary=f"This device contacts a new "
                    f"address about every {mid:.0f} seconds", evidence={
                        "callbacks": len(times), "interval_sec": round(mid, 1), "spread": round(off, 3), "shape": form, **(like or {})})
        for x in self._upload(dev, f, where, total_up, total_down, count):
            if not always_did("upload"):
                add(x)
        if port and (pending is not None or not self._vouched(self.port_users.get(port))):
            open_for = dev.sessions.get(key) or []
            dev.sessions.put(key, open_for)
            open_for.append((ts, f.get("age") or 0, up + down))
            while len(open_for) > 32 or open_for[0][0] < ts - SESSION_WINDOW:
                del open_for[0]
            total = sum([x[1] for x in open_for])
            quiet = total >= SESSION_MIN_AGE * FACTOR and sum(x[2] for x in open_for) / total < SESSION_MAX_RATE
            form = shape(sum(x[2] for x in open_for) / max(1, total), total / len(open_for)) if quiet else []
            like = self._recall("lasting_contact", f, form, f"{dst}|{port}") if quiet and total < SESSION_MIN_AGE else None
            if quiet and (total >= SESSION_MIN_AGE or like):
                say("c2_beacon", "T1496", 60, "lasting_contact", summary=f"This device stays connected to a new "
                    f"address on port {port}, which few others here use", evidence={
                        "minutes_connected": round(total / 60), "connections": len(open_for), "shape": form, **(like or {})})
        if out:
            self._remember(where, me, out)
        return out

    def _calls(self, device: str, key: tuple[str, int], f: dict[str, Any]) -> int:
        """How many unanswered connections to a destination began within a minute, 0 when that is not known. The time of the
        record does not say it: the kernel clears many old connections at the same moment."""
        if not f.get("timed"):
            return 0
        since, n = self.starts.get((device, key), (-math.inf, 0))
        if f["begun"] - since >= 60:
            since, n = f["begun"], 0
        self.starts.put((device, key), (since, n + 1))
        return n + 1

    def _flood(self, f: dict[str, Any], common: bool = True) -> dict[str, Any]:
        found = self._found("lateral_recon", "T1498", 78, "flood", f, "This device sends one address a flood of traffic "
                            "that is not answered", {"flows_per_minute": 64})
        if not common:
            found["evidence"].pop("known_attack", None)
        return found

    def _mail_servers(self, dev: _Device, target: str, ts: float) -> int:
        """How many new mail servers this device tried within the hour, once it is a burst. Computers hand their mail to one
        server on another port; a real mail server has done this for more than a day, so it is left alone."""
        tried = dev.hosts.get("mail") or {}
        dev.hosts.put("mail", tried)
        n = _distinct(tried, target, ts, SCAN_HOST_WINDOW)
        if n < MAIL_SERVERS or any(p == 25 and self.t - first >= DAY for (_, p), first in dev.known.items()):
            return 0
        return n

    @staticmethod
    def _is_group(ip: str) -> bool:
        """Multicast: nobody answers, by design."""
        return ip[:2].lower() == "ff" if ":" in ip else ip.split(".", 1)[0] in GROUPS

    @staticmethod
    def _sent(dev: _Device, target: str, ts: float, up: int, down: int) -> tuple[int, int, int]:
        """Adds a connection to the hour's account of this destination: bytes sent, bytes received, connections."""
        # At most 13 slots, mostly one. One flat array takes a third of the memory of a list of lists; its numbers are
        # exact up to nine million gigabytes.
        sent, slot = dev.sent.get(target), ts // 300
        if sent is None:
            sent = array("d", (0, 0, 0, slot, 0, 0, 0))
        elif sent[-4] < slot:
            sent.extend((slot, 0, 0, 0))
        dev.sent.put(target, sent)
        while sent[3] < slot - 12:
            sent[0] -= sent[4]
            sent[1] -= sent[5]
            sent[2] -= sent[6]
            del sent[3:7]
        sent[-3] += up
        sent[-2] += down
        sent[-1] += 1
        sent[0] += up
        sent[1] += down
        sent[2] += 1
        return int(sent[0]), int(sent[1]), int(sent[2])

    def _upload(self, dev: _Device, f: dict[str, Any], target: str, total_up: int, total_down: int, count: int) -> list[dict[str, Any]]:
        src, dst, sent = f["src_ip"], f["dst_ip"], dev.sent[target]
        if total_up <= self.exfil_ratio * total_down or total_up <= FACTOR * min(5e5, self.exfil_bytes):
            return []
        single = 2 if count == 1 else 1
        full = total_up > self.exfil_bytes * single or (total_up > 5e5 and count >= 6)
        form = shape(total_up / count)
        like = self._recall("upload", f, form, dst) if not full and (
            total_up > FACTOR * self.exfil_bytes * single or (total_up > FACTOR * 5e5 and count >= 6 * FACTOR)) else None
        if not (full or like):
            return []
        ratio, me = total_up / max(1.0, total_down), self._id(src)
        usual = self._usual_transfer(me, total_up) if len(sent) < 15 else 0.0  # in one or two slots
        if total_up <= usual or not self._upload_is_news(me, target, dst, total_up):
            return []
        # A file sharing program sends to many addresses at once, each with a port of its own.
        swarm = like is None and target in dev.peers and len({
            p for who, (at, p) in dev.peers.items() if who != target and f["ts"] - at < 3600}) >= SWARM
        sharing = swarm and total_up <= SWARM_BYTES
        others = ", while it exchanged data with many others as file sharing programs do" if sharing else ""
        return [self._found("exfil_asymmetry", "T1041", 72 + int(min(16.0, ratio)), "upload", f, summary=f"This device sent "
                f"{total_up / 1e6:.1f} MB to a new address within an hour and got little back{others}", evidence={
                    "bytes_out": total_up, "bytes_in": total_down, "ratio": round(ratio, 1), "shape": form, **(like or {}),
                    **({"may_be_work": True} if sharing else {})}, about=dst if sharing or not swarm else f"{dst}|large")]

    def _logins(self, dev: _Device, target: str, failed: bool, ts: float, say: Callable[..., None]) -> None:
        """Looking for a way into other devices: many that do not answer, or very many one after another."""
        before = dev.logins.pop(target, (0, False))
        dev.logins[target] = (ts, failed or before[1])
        while len(dev.logins) > 256 or next(iter(dev.logins.values()))[0] < ts - SCAN_HOST_WINDOW:
            del dev.logins[next(iter(dev.logins))]
        silent = sum(bad for _, bad in dev.logins.values())
        lately = sum(ts - at < 600 for at, _ in dev.logins.values())
        if failed and silent >= SWEEP_LOGINS or lately >= SPREAD_LOGINS:
            say("lateral_recon", "T1021", 82, "login_sweep", summary=f"This device tried remote administration or file "
                f"sharing on {len(dev.logins)} local addresses within an hour, {silent} without an answer",
                evidence={"unique_hosts": len(dev.logins), "unanswered": silent}, about="")

    def _crosses(self, here: str, there: str, port: int, failed: bool) -> bool:
        """Whether this is the first use of an administration port from one zone to another."""
        if not there or here == there:
            return False
        use = (here, there, port)
        seen = self.crossed.get(use)
        if not failed:  # an attempt that nobody answers does not make it ordinary
            self.crossed.put(use, self.t if seen is None else seen)
        return seen is None

    @staticmethod
    def _good(dev: _Device, port: int, ts: float) -> float:
        """Answered connections to outside addresses on this port lately; a busy browser has failures too."""
        since, count = dev.good.get(port, (ts, 0.0))
        return count * 0.5 ** (max(0.0, ts - since) / SCAN_HOST_WINDOW)

    def _usual_transfer(self, device: str, size: float) -> float:
        """The size that single uploads to new addresses pass about once a day on this network."""
        key = (device, int(self.t // DAY))  # one entry per device and day, so no device can raise it alone
        self.transfers.put(key, max(size, self.transfers.get(key, 0.0)))
        first = int(max(0.0, self.t - TRANSFER_MEMORY) // DAY)
        others = sorted((v for (d, day), v in self.transfers.items() if day >= first and d != device), reverse=True)
        days = int(min(self.t, TRANSFER_MEMORY) // DAY) + 1
        if len(self.devices) < TRANSFER_MIN_DEVICES or len(others) <= days:
            return 0.0
        return min(ONE_TRANSFER_MAX, others[days])

    def _upload_is_news(self, device: str, target: str, dst: str, size: float) -> bool:
        try:
            block = self._id(_block(dst))
        except ValueError:
            return True
        told = self.told_uploads.get(block)
        if told is None or self.t - told[1] >= UPLOAD_MEMORY:
            told = [self.t, self.t, 0.0, []]
        news = self.t - told[0] < DAY or size > UPLOAD_AGAIN * told[2] or told[3] == [device, target]
        self.told_uploads.put(block, [told[0], self.t, max(size, told[2]), [device, target]] if news
                              else [told[0], self.t, *told[2:]])
        return news

    def _shared_beacon(self, device: str) -> bool:
        """The first few devices with a new regular contact are told one by one. When many get one within an
        hour, a service they share has moved, or many are infected: both are one story, not one per device."""
        first, shared = self.beacons.get(device, (-DAY, False))
        if self.t - first >= DAY:  # decided once a day, so that repeats stay with the story they began in
            others = sum(self.t - since < 3600 for since, _ in self.beacons.values())
            first, shared = self.t, not self.learning and others >= max(BEACON_MIN, BEACON_SHARE * len(self.devices))
        self.beacons.put(device, (first, shared))
        return shared

    @staticmethod
    def _known_attack(behaviour: str, f: dict[str, Any]) -> bool:
        """Whether this points to an attack on any network, whatever is usual here."""
        if behaviour in ("beacon", "lasting_contact", "calls_dead_address"):
            return f["proto"] == "TCP" and f["dst_port"] not in USUAL_PORTS
        if behaviour == "repeated_login":
            return f["dst_port"] != 445  # programs open file shares again and again
        return behaviour in ("port_scan", "host_sweep", "login_sweep", "flood", "dns_volume", "outside_logins", "guessed_login")  # not mail_burst: a mail server looks the same on its first day

    def _found(self, detector: str, mitre: str, score: int, behaviour: str, f: dict[str, Any], summary: str = "",
               evidence: dict[str, Any] | None = None, about: str | None = None) -> dict[str, Any]:
        """about: what repeats of this are told apart by; the destination and port unless given."""
        wide = behaviour in ("beacon", "upload", "lasting_contact") and self.network_moved or (
            behaviour == "beacon" and self._shared_beacon(self._id(f["src_ip"])))
        since = (evidence or {}).get("resembles_ts")
        if since is not None:
            summary += time.strftime(". It behaves like the attack confirmed from %Y-%m-%d", time.gmtime(since))
        return {
            "detector": detector, "mitre_id": mitre, "score": score, "summary": summary,
            "evidence": {"behaviour": behaviour, **(evidence or {}), **({"learning": True} if self.learning else {}),
                         **({"known_attack": True} if self._known_attack(behaviour, f) else {}),
                         **({"widespread": True} if wide else {})},
            "about": f"{f['dst_ip']}|{f['dst_port']}" if about is None else about,
        }

    # State ------------------------------------------------------------------------------------

    def save(self, write: Callable[[Path, str], None]) -> None:
        if self.state_path is None:
            return
        write(self.state_path, with_devices({
            "version": STATE_VERSION, "t": round(self.t, 1), "salt": self.salt.hex(),
            "network": [[k, round(v)] for k, v in self.network.items()],
            "ports": [[k, min(when)] for k, *w in self.port_users.rows() if (when := w[1::2])],  # for 1.5, after a downgrade
            "users": self.users.rows(),
            "port_users": self.port_users.rows(),
            "excused": [[d, *k, what] for d, k, what in self.excused],
            "vouching_since": round(self.vouching_since),
            "crossed": [[*k, round(v)] for k, v in self.crossed.items()],
            "uploads": [[k, round(first), round(last), round(size), *who] for k, (first, last, size, who) in self.told_uploads.items()],
            "reported": [[k, round(last), *who] for k, (last, who) in self.reported.items()],
            "first_day": [[k, round(v), *users] for k, (v, users) in self.first_day.items()],
            "names_from": round(self.names_from), "names": [[k, round(v)] for k, v in self.names.items()],
            "attacks": self.memory.state(), "logins": self.logins.state(),
            "near": [[k, *(x for (a, p), v in d.near.items() for x in (a, p, round(v)))] for k, d in self.devices.items() if d.near],
            "transfers": [[*k, round(v)] for k, v in self.transfers.items()],
        }, ([k, round(d.born), [[a, p, round(v)] for (a, p), v in d.known.items()]] for k, d in self.devices.items())))
        for save in self.saved_with:
            save(write)

    def _load(self, path: Path) -> None:
        if path.stat().st_size > MAX_STATE_BYTES:
            raise ValueError("file too large")
        st = json.loads(path.read_text(encoding="utf-8"))
        if st["version"] != STATE_VERSION:
            raise ValueError("made by another version")

        def when(v: Any) -> float:
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
                raise ValueError("bad time")
            return min(float(v), self.t)

        self.t = float(st["t"])
        when(st["t"])
        self.salt = bytes.fromhex(st["salt"])
        if len(self.salt) != 16:
            raise ValueError("bad header")
        self._id = lru_cache(maxsize=REMEMBERED)(self._hash)
        for k, v in st["network"]:
            self.network.put(str(k), when(v))
        for zone, a, p, v in st.get("crossed", ()):  # not in the state of 1.5.0
            self.crossed.put((str(zone), str(a), int(p)), when(v))
        self.names_from = when(st.get("names_from", self.t))  # not in the state of 2.6
        for k, v in st.get("names", ()):
            self.names.put(str(k), when(v))
        for name, table, kind in (("users", self.users, str), ("port_users", self.port_users, int)):
            for k, *who in st.get(name, ()):  # not in the state of 1.5
                table.put(kind(k), {str(d): when(v) for d, v in zip(who[:2 * VOUCHERS + 4:2], who[1::2], strict=False)})
        for d, a, p, what in st.get("excused", ()):
            self.excused.put((str(d), (str(a), int(p)), str(what)), True)
        since = st.get("vouching_since", self.t)
        self.vouching_since = -DAY if since == -DAY else when(since)
        for k, last, *who in st.get("reported", ()):  # not in the state of 1.5.1
            self.reported.put(str(k), [when(last), [str(x) for x in who[:REPORTED_MAX + 1]]])
        for k, v, first, *others in st.get("first_day", ())[:FIRST_DAY_MAX]:  # not in the state of 1.5.2
            self.first_day[str(k)] = [when(v), [str(u) for u in (first, *others)[:SHARED_BY]]]
        self.memory.load(st.get("attacks", {"records": [], "forgotten": []}), self.t)
        self.logins.load(st.get("logins", {}), time.time())  # not in the state of 2.7.0
        for k, day, v in st.get("transfers", ()):
            if not math.isfinite(v) or v < 0:
                raise ValueError("bad size")
            self.transfers.put((str(k), int(day)), float(v))
        for k, first, last, size, device, target in st.get("uploads", ()):  # not in the state of 1.5.1
            if not math.isfinite(size) or size < 0:
                raise ValueError("bad size")
            self.told_uploads.put(str(k), [when(first), when(last), float(size), [str(device), str(target)]])
        near = {str(k): list(zip(row[::3], row[1::3], row[2::3], strict=True)) for k, *row in st.get("near", ())}  # not in the state of 2.1
        for k, born, known in st["devices"]:
            dev = _Device(when(born), self.max_known)
            dev.seen = self.t
            for a, p, v in known:
                dev.known.put((str(a), int(p)), when(v))
            for a, p, v in near.get(str(k), ()):
                dev.near.put((str(a), int(p)), when(v))
            if not dev.answers:
                self.unproven[str(k)] = self.t
            self.devices.put(str(k), dev)
            if "users" not in st:  # made by 1.5; only outside addresses are in network
                for (a, p), v in dev.known.items():
                    for table, what in ((self.users, a), (self.port_users, p)) if a in self.network else ():
                        users = table.get(what)
                        if str(k) in users or len(users) < VOUCHERS + 2:
                            users[str(k)] = min(v, users.get(str(k), v))
                            table.put(what, users)
