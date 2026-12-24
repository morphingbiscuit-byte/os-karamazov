#!/usr/bin/env python3
"""
Adaptive anomaly model: learns how each device on this network behaves and keeps learning.

It works on devices, not single flows. For every local device it summarises the last 10 minutes and
the last 2 hours in 25 numbers (how many connections, how many new destinations, how much was sent
to a place nobody else uses, how regular the contact is, ...) and compares them with that device's
own past. A new device borrows the network's average until it has a past of its own.

- Evidence: each number's surprise is read from a histogram of surprises seen on this network, so a
  naturally noisy number needs a larger jump. The two most surprising kinds of behaviour add up.
- Alert budget: the cut-off is refitted so that ordinary traffic would raise about one alert a day
  across the network. It limits how many alerts there are; it does not promise that each is right.
- Slow attacks: a per-device running total rises while a device stays a little unusual for hours.
- Learning: every finished window moves the baseline a little. One window counts for at most three
  standard deviations, and nothing learned may move further than a fixed step a week, so neither a
  burst nor a patient ramp can quickly redefine normal.
- Privacy: the saved state holds salted hashes, never addresses or names.

Findings only alert. The responder never blocks on an ml_ finding alone.

Pure standard library, Python 3.10+. Every table has a fixed size.
"""

from __future__ import annotations

from array import array
from collections import OrderedDict
from functools import lru_cache
import hashlib
import ipaddress
import json
import logging
import math
from pathlib import Path
import secrets
import time
from typing import Any, Callable

from live_model import _atomic_write_text, open_plain

LOGGER = logging.getLogger("karamazov-ml")

STATE_FILE = "adaptive-state.json"
STATE_VERSION = 1
MAX_STATE_BYTES = 32 * 1024 * 1024
SAVE_INTERVAL_SEC = 6 * 3600  # flash wear on routers
FIRST_SAVE_SEC = 600

WINDOWS = (600, 7200)
WARMUP_SEC = 86400
DAILY_ALERT_BUDGET = 1.0
MIN_SCORED_WINDOWS = 200
STALE_EVENT_SEC = 900
SWEEP_SEC = 60
IDLE_EVICT_SEC = 6 * 3600

PRIOR_WINDOWS = 5.0  # how many windows of its own a device needs to outweigh the network average
HOST_RATE = 0.004
NETWORK_RATE = HOST_RATE / 5
CLIP_SD = 3.0
ANCHOR_SEC = 7 * 86400  # between two anchors: mean within 3 sd, variance within 4x, cut-off within 1.3x
MAX_VAR_GROWTH = 4.0
MAX_CUTOFF_GROWTH = 1.3
VAR_FLOOR = 0.4 ** 2
EVIDENCE_CAP = 8.0
SLOW_QUANTILE = 0.85
STORM_ALERTS = 3
STORM_SEC = 6 * 3600
MUTE_MIN_SEC = 3600.0
MUTE_MAX_SEC = 6 * 3600.0
PORT_COUNT_LIMIT = 50_000
SETTLED_USE_SEC = 6 * 3600
YOUNG_SEC = 86400  # a destination counts as new for this long

MAX_NEW_DSTS = 512  # per device and window
MAX_PAIRS = 512
MAX_YOUNG = 256
MAX_PORT_DSTS = 64
MAX_PORTS_PER_DST = 64
MAX_NEW_PORTS = 64
SCORE_HISTORY = 6000
SAVED_HISTORY = 1000

ADMIN_PORTS = frozenset({22, 23, 135, 139, 445, 3389, 5900, 5985})
SERVICE_PORTS = frozenset({53, 123, 853})
PLAIN_RRTYPES = frozenset({"", "A", "AAAA", "HTTPS", "PTR", "SRV"})

# One entry per number in the summary: (name, family). Only the strongest of a family counts.
FEATURES = (
    ("flows", 0), ("ext_dsts", 1), ("local_dsts", 1), ("new_dsts", 1), ("ports_on_one_dst", 2),
    ("unanswered", 3), ("unanswered_share", 3), ("bytes_out", 4), ("bytes_in", 4),
    ("busiest_service", 5), ("rare_ports", 6), ("local_unanswered", 3), ("dns_queries", 7),
    ("dns_name_length", 8), ("dns_odd_types", 8), ("upload_skew", 4), ("admin_targets", 1),
    ("steady_contact", 9), ("sent_to_new_dst", 4), ("regular_timing", 9), ("private_new_dsts", 1),
    ("sent_to_private_dst", 4), ("rare_port_contact", 6), ("admin_repeats", 5), ("long_contact", 9),
)
N = len(FEATURES)
FAMILIES = (  # (key, MITRE technique, what the admin reads)
    ("connections", "T1071", "far more connections than usual"),
    ("spread", "T1046", "reaches many destinations it does not normally use"),
    ("port_sweep", "T1046", "tries many ports on one address"),
    ("unanswered", "T1046", "many of its connections go unanswered"),
    ("transfer", "T1048", "moves an unusual amount of data"),
    ("repeated_login", "T1110", "connects to the same service again and again"),
    ("rare_port", "T1571", "uses ports that are rare on this network"),
    ("dns_volume", "T1071.004", "asks far more DNS questions than usual"),
    ("dns_names", "T1071.004", "asks for unusually long or odd DNS names"),
    ("steady_contact", "T1071", "keeps contacting a new address that no other device uses"),
)

# What a new provider or content network changes on every device at once.
CHANGE_FAMILIES = ("spread", "transfer", "rare_port", "steady_contact")

_LOCAL_NETS = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))

# Fields of a destination record.
FIRST, SLOTS, LAST_SLOT, SENT, LAST, GAP, GAP_DEV, GAPS, SOLO, AGE, RARITY = range(11)
WHOLE = (SLOTS, LAST_SLOT, SENT, GAPS)
# A record is an array of doubles, in half the memory of a list: there are up to a few hundred for each device.


def _record_row(k: array) -> list[Any]:
    """A destination record as the state file has it: whole numbers without a point, SOLO as true or false."""
    row: list[Any] = [round(v, 1) for v in k]
    for i in WHOLE:
        row[i] = int(k[i])
    row[SOLO] = bool(k[SOLO])
    return row


def _lg(x: float) -> float:
    return math.log2(x + 1.0)


def _is_local_default(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr.version == n.version and addr in n for n in _LOCAL_NETS)


class _Table(OrderedDict):
    """Dict that forgets its least recently used entry when full."""

    def __init__(self, cap: int) -> None:
        super().__init__()
        self.cap = cap

    def put(self, key: Any, value: Any) -> None:
        self[key] = value
        if len(self) > self.cap:
            self.popitem(last=False)


class _Known(dict):
    """The same for the few hundred destinations of one device, in half the memory."""

    __slots__ = ("cap",)

    def __init__(self, cap: int) -> None:
        super().__init__()
        self.cap = cap

    def put(self, key: Any, value: Any) -> None:
        if key not in self and len(self) >= self.cap:
            del self[next(iter(self))]
        self[key] = value

    def use(self, key: Any) -> Any:
        """The value, now the most recently used one, or None."""
        value = self.pop(key, None)
        if value is not None:
            self[key] = value
        return value


class _Window:
    __slots__ = ("id", "n", "ext", "local", "new", "ports", "fail", "sent", "got", "pairs", "rare", "local_fail",
                 "dns", "dns_len", "dns_odd", "admin", "young", "next_check", "solo", "new_ports")

    def __init__(self, wid: int) -> None:
        self.id = wid
        self.n = self.new = self.fail = self.sent = self.got = self.local_fail = 0
        self.dns = self.dns_len = self.dns_odd = self.solo = self.new_ports = 0
        self.rare = 0.0
        self.next_check = 32
        self.ext: set[str] = set()
        self.local: set[str] = set()
        self.admin: set[tuple[str, int]] = set()
        self.ports: dict[str, set[int]] = {}
        self.pairs: dict[tuple[str, int], int] = {}
        self.young: dict[str, list] = {}


class _Baseline:
    """Running mean and variance of the summary; c is the slow-attack running total."""

    __slots__ = ("m", "v", "n", "c", "w", "am", "av", "due")

    def __init__(self) -> None:
        self.m = [0.0] * N
        self.v = [1.0] * N
        self.n = 0
        self.c = 0.0
        self.w: _Window | None = None
        self.am: list[float] = []  # mean and variance at the last anchor; empty on the first day
        self.av: list[float] = []
        self.due = 0.0  # when to take the next anchor

    def learn(self, x: list[float], rate: float, t: float) -> None:
        if not self.n:
            self.due = t + 86400
        elif t >= self.due:
            self.am, self.av, self.due = self.m[:], self.v[:], t + ANCHOR_SEC
        self.n += 1
        a = max(rate, 1 / (self.n + 1))
        keep, clip, am, av, sqrt = 1 - a, self.n > 20, self.am, self.av, math.sqrt
        for i, (new, m, v) in enumerate(zip(x, self.m, self.v)):
            d = new - m
            if clip:
                lim = CLIP_SD * sqrt(v + VAR_FLOOR)
                d = -lim if d < -lim else lim if d > lim else d
            m = m + a * d
            v = keep * (v + a * d * d)
            if am:
                lim = CLIP_SD * sqrt(av[i] + VAR_FLOOR)
                low, high, most = am[i] - lim, am[i] + lim, MAX_VAR_GROWTH * (av[i] + VAR_FLOOR)
                m = low if m < low else high if m > high else m
                v = most if v > most else v
            self.m[i], self.v[i] = m, v


class _Host:
    __slots__ = ("known", "scales", "mute", "ip", "zone", "seen", "slot")

    def __init__(self, max_known: int) -> None:
        self.known = _Known(max_known)
        self.scales = [_Baseline() for _ in WINDOWS]
        self.mute: dict[int, tuple[float, float]] = {}
        self.ip = self.zone = ""
        self.slot = -1  # the short window its open windows belong to
        self.seen = 0.0


class _Tail:
    """Decayed histogram of one number's surprise, with an exponential tail past its 99th percentile."""

    __slots__ = ("bins", "n", "u", "excess", "above")
    BINS, STEP = 80, 0.2

    def __init__(self) -> None:
        self.bins = [0.0] * self.BINS
        self.n = 0.0
        self.u, self.excess = 3.0, 1.0
        self.above = [1.0] * self.BINS

    def fit(self) -> None:
        if self.n <= 0:
            return
        total, found, self.u = 0.0, False, 0.0
        for i in range(self.BINS - 1, -1, -1):
            total += self.bins[i]
            self.above[i] = total / self.n
            if not found and total > 0.01 * self.n:
                self.u, found = (i + 1) * self.STEP, True
        tail = [(i * self.STEP, c) for i, c in enumerate(self.bins) if i * self.STEP >= self.u]
        self.excess = max(0.15, (sum(c * (x + self.STEP / 2 - self.u) for x, c in tail) + 0.3)
                          / (sum(c for _, c in tail) + 1))

    def decay(self) -> None:
        self.bins = [c * 0.99 for c in self.bins]
        self.n *= 0.99

    def evidence(self, z: float) -> float:
        """-log10 of how often a surprise this large was seen."""
        if z <= 0:
            return 0.0
        if z > self.u:
            return min(EVIDENCE_CAP, 2 + (z - self.u) / (self.excess * 2.3026))
        return -math.log10(max(0.01, min(1.0, self.above[min(self.BINS - 1, int(z / self.STEP))])))


class _Scale:
    """What the whole network has shown for one window length."""

    def __init__(self) -> None:
        self.base = _Baseline()
        self.tails = [_Tail() for _ in range(N)]
        self.scores: list[float] = []
        self.totals: list[float] = []
        self.windows = 0
        self.cutoff = self.slow_cutoff = self.reference = math.inf
        self.anchor = (math.inf, math.inf)
        self.due = 0.0

    def refit(self, t: float) -> None:
        for tail in self.tails:
            tail.fit()
            tail.decay()
        if len(self.scores) < MIN_SCORED_WINDOWS:
            return
        per_day = max(1.0, self.windows / max(t / 86400, 0.1))
        ordered = sorted(self.scores)
        self.cutoff = min(_tail_cutoff(ordered, per_day), MAX_CUTOFF_GROWTH * self.anchor[0])
        self.reference = ordered[int(SLOW_QUANTILE * len(ordered))]
        if len(self.totals) >= MIN_SCORED_WINDOWS:
            # Never so low that a single window passes it: that is what the other cut-off is for.
            low = max(3.0, self.cutoff - self.reference)
            self.slow_cutoff = min(max(low, _tail_cutoff(sorted(self.totals), per_day)), MAX_CUTOFF_GROWTH * self.anchor[1])
        if t >= max(self.due, 2 * WARMUP_SEC):
            self.anchor, self.due = (self.cutoff, self.slow_cutoff), t + ANCHOR_SEC


def _tail_cutoff(q: list[float], per_day: float) -> float:
    """Level that ordinary windows pass about as often as this test's share of the alert budget. q is sorted."""
    top = int(0.97 * len(q))
    u = q[top]
    over = [x - u for x in q[top:] if x > u]
    mean_excess = min(sum(over) / max(1, len(over)), 3.0)
    share = DAILY_ALERT_BUDGET / (2 * len(WINDOWS))
    return u + mean_excess * math.log(max(1.0, 0.03 * per_day / share))


class AdaptiveModel:
    """Feed it every event's extracted fields; it returns the alerts that event completed."""

    def __init__(
        self,
        state_path: Path | None = None,
        *,
        is_local: Callable[[str], bool] | None = None,
        max_hosts: int = 256,
        max_known: int = 512,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self.state_path = state_path
        self.max_known = max_known
        self._clock, self._wall = clock, wall
        self._extra_local = is_local or (lambda _ip: False)
        # Results repeat for the same few addresses, so parsing and hashing are cached.
        self._kind = lru_cache(maxsize=4096)(self._classify)
        self._reset(max_hosts)
        if state_path is not None and state_path.is_file():
            try:
                self._load(state_path)
            except Exception as exc:  # noqa: BLE001 - any damage means relearn, never a dead daemon
                LOGGER.warning("Adaptive model state unusable (%s: %s); learning starts over", type(exc).__name__, exc)
                self._reset(max_hosts)
                self.note = "state_reset"
        # Model time is uptime carried across restarts: a jump of the wall clock cannot touch it.
        self._offset = self.t - clock()
        self.on_window: Callable[..., None] | None = None  # takes finished windows, see training_share.py
        self.next_save = self.t + FIRST_SAVE_SEC

    def _reset(self, max_hosts: int) -> None:
        self.t = 0.0
        self.salt = secrets.token_bytes(16)
        self._id = lru_cache(maxsize=4096)(self._hash)
        self.hosts: _Table = _Table(max_hosts)
        self.ports: _Table = _Table(2048)
        self.port_total = 0
        self.owners: _Table = _Table(8192)  # destination -> its only user, or "*"
        self.scales = [_Scale() for _ in WINDOWS]
        self.recent: dict[str, float] = {}  # device -> its last slow alert
        self.storm_told = -math.inf
        self.counts = {"events": 0, "stale": 0, "ignored_hosts": 0, "alerts": 0, "folded": 0, "muted": 0,
                       "errors": 0}
        self.next_sweep = 0.0
        self.swept = -1  # the short window of the last sweep
        self.note = ""

    # Input ------------------------------------------------------------------------------------

    def _hash(self, text: str) -> str:
        return hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=6, key=self.salt).hexdigest()

    def _classify(self, ip: str) -> int:
        """0 not usable, 1 local, 2 external."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return 0
        if addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_unspecified or ip == "255.255.255.255":
            return 0
        return 1 if _is_local_default(ip) or self._extra_local(ip) else 2

    def _host(self, ip: str, zone: str) -> _Host | None:
        key = self._id(ip)
        h = self.hosts.get(key)
        if h is None:
            if len(self.hosts) >= self.hosts.cap:
                # Made-up source addresses must not push out devices that are in use.
                oldest = next(iter(self.hosts.values()))
                if self.t - oldest.seen < IDLE_EVICT_SEC:
                    self.counts["ignored_hosts"] += 1
                    return None
            h = _Host(self.max_known)
            self.hosts.put(key, h)
        else:
            self.hosts.move_to_end(key)
        h.ip, h.zone, h.seen = ip, zone, self.t
        return h

    def observe(self, f: dict[str, Any]) -> list[dict[str, Any]]:
        """Learn from one event; return alerts (usually none)."""
        kind = f["event_type"]
        if kind not in ("flow", "dns"):
            return []
        self.t = max(self.t, self._clock() + self._offset)
        # The reader replays old log lines after a restart; learning them twice would skew the counts.
        if abs(self._wall() - f["ts"]) > STALE_EVENT_SEC:
            self.counts["stale"] += 1
            return []
        alerts: list[dict[str, Any]] = []
        if self.t >= self.next_sweep:
            self.next_sweep = self.t + SWEEP_SEC
            slot = int(self.t // WINDOWS[0])
            if slot != self.swept:  # every window ends together with a short one
                for h in list(self.hosts.values()):
                    self._roll(h, alerts, reopen=False)
                self.swept = slot
        if self._kind(f["src_ip"]) != 1:
            return alerts
        host = self._host(f["src_ip"], f["vlan_zone"])
        if host is None:
            return alerts
        self.counts["events"] += 1
        slot = int(self.t // WINDOWS[0])
        if host.slot != slot:
            self._roll(host, alerts, reopen=True)
            host.slot = slot
        if kind == "dns":
            if f.get("dns_type") not in ("answer", "response") and f["dns_query"]:
                odd = f["dns_rrtype"] not in PLAIN_RRTYPES
                for b in host.scales:
                    b.w.dns += 1
                    b.w.dns_len += len(f["dns_query"])
                    b.w.dns_odd += odd
        else:
            self._flow(host, f, alerts)
        return alerts

    def _flow(self, host: _Host, f: dict[str, Any], alerts: list[dict[str, Any]]) -> None:
        dst, port, sent, got = f["dst_ip"], f["dst_port"], f["bytes_out"], f["bytes_in"]
        dst_kind = self._kind(dst)
        if not dst_kind:
            return
        local = dst_kind == 1
        replies = f.get("pkts_in")  # None when the source does not count packets
        fail = replies is not None and (replies == 0 or (f["proto"] == "TCP" and replies <= 1 and got < 100))
        t, me, key, first = self.t, self._id(host.ip), self._id(dst), host.scales[0].w

        k = host.known.use(key)
        new = k is None
        if new:
            owner = self.owners.get(key)
            # Only an answered connection claims or shares a destination: one forged packet from a second
            # address must not hide a private contact. A scanning device may not flush the table either.
            if not fail and owner is None and first.new < MAX_NEW_DSTS:
                self.owners.put(key, me)
            elif not fail and owner not in (None, me):
                self.owners[key] = "*"
            k = array("d", (t, 0, -1, 0, t, 0, 0, 0, owner is None or owner == me, 0, 0))
            host.known.put(key, k)
        else:
            gap = t - k[LAST]
            k[LAST] = t
            if gap > 2:
                n = k[GAPS] = k[GAPS] + 1
                a = 1 / n if n < 10 else 0.1
                d = gap - k[GAP]
                k[GAP] += a * d
                if n > 1:
                    k[GAP_DEV] += a * (abs(d) - k[GAP_DEV])
            if k[SOLO] and self.owners.get(key, me) != me:
                k[SOLO] = 0
        slot = t // WINDOWS[0]
        if k[LAST_SLOT] != slot:
            k[SLOTS] += 1
            k[LAST_SLOT] = slot
        k[SENT] += sent

        service = f"{f['proto']}/{port}"
        used = self.ports.get(service, 0)
        share = (self.port_total + 1) / (used + 1)
        rare = math.log2(share) - 8 if share > 256 else 0.0
        # Counted once per device and destination, so repeating a connection cannot make its port common.
        if new and (used or first.new_ports < MAX_NEW_PORTS):
            first.new_ports += not used
            self.ports.put(service, used + 1)
            self.ports.move_to_end(service)
            self.port_total += 1
            if self.port_total > PORT_COUNT_LIMIT:
                for name, n in self.ports.items():
                    self.ports[name] = (n + 1) // 2
                self.port_total = sum(self.ports.values())
        k[AGE] += f.get("age") or 0
        if rare:
            k[RARITY] = max(k[RARITY], min(1.0, rare / 4))

        young = not local and t - k[FIRST] < YOUNG_SEC
        # When the usual name or time server is slow, every device asks again and again. That is no attack.
        upkeep = port in SERVICE_PORTS and t - k[FIRST] >= YOUNG_SEC
        fail = fail and not upkeep
        pair = (dst, port)
        for scale, b in zip(self.scales, host.scales):
            w = b.w
            w.n += 1
            w.sent += sent
            w.got += got
            w.fail += fail
            w.new += new
            w.rare += rare
            w.solo += new and k[SOLO] and not local
            if local:
                w.local_fail += fail
            ports, count = w.ports.get(dst), 0 if upkeep else w.pairs.get(pair, 0)
            if count and ports is not None and port in ports:  # seen in this window: only the count changes
                w.pairs[pair] = count + 1
            else:
                seen = w.local if local else w.ext
                if len(seen) < MAX_NEW_DSTS * 2:
                    seen.add(dst)
                if local and port in ADMIN_PORTS and len(w.admin) < MAX_NEW_DSTS:
                    w.admin.add(pair)
                if ports is None:
                    if len(w.ports) >= MAX_PORT_DSTS:
                        # Keep the addresses with the most ports: drop one that has shown a single port.
                        single = next((d for d, p in w.ports.items() if len(p) == 1), None)
                        if single is not None:
                            del w.ports[single]
                    if len(w.ports) < MAX_PORT_DSTS:
                        ports = w.ports[dst] = set()
                if ports is not None and len(ports) < MAX_PORTS_PER_DST:
                    ports.add(port)
                if not upkeep and (count or len(w.pairs) < MAX_PAIRS):
                    w.pairs[pair] = count + 1
            if young and (dst in w.young or len(w.young) < MAX_YOUNG):
                w.young[dst] = k
            # Do not wait for the window to end when a lot is happening. Only the short window: the extra
            # looks are not part of the alert budget, and on the long one they were mostly false alarms.
            if scale is self.scales[0] and w.n >= w.next_check:
                w.next_check *= 2
                self._judge(scale, host, b, False, alerts)

    # Scoring ----------------------------------------------------------------------------------

    def _roll(self, host: _Host, alerts: list[dict[str, Any]], reopen: bool) -> None:
        """Close windows whose time is up."""
        for size, scale, b in zip(WINDOWS, self.scales, host.scales):
            wid = int(self.t // size)
            if b.w is not None and b.w.id != wid:
                try:
                    self._judge(scale, host, b, True, alerts)
                finally:
                    b.w = None  # even after an error: a window that never closes would blind this device
            if b.w is None and reopen:
                b.w = _Window(wid)

    @staticmethod
    def _summary(w: _Window) -> list[float]:
        young = w.young.values()
        solo = [k for k in young if k[SOLO]]
        regular = max((_lg(k[GAPS]) * max(0.0, 1 - 2 * k[GAP_DEV] / k[GAP])
                       for k in young if k[GAPS] >= 6 and k[GAP] > 0), default=0.0)
        return [
            _lg(w.n), _lg(len(w.ext)), _lg(len(w.local)), _lg(w.new),
            _lg(max(map(len, w.ports.values()), default=0)), _lg(w.fail), 4 * w.fail / (w.n + 4),
            _lg(w.sent / 1000), _lg(w.got / 1000), _lg(max(w.pairs.values(), default=0)), _lg(w.rare),
            _lg(w.local_fail), _lg(w.dns), w.dns_len / (w.dns + 2) / 8, _lg(w.dns_odd),
            max(0.0, _lg(w.sent / 1000) - _lg(w.got / 1000)), _lg(len(w.admin)),
            _lg(max((k[SLOTS] for k in solo), default=0)), _lg(max((k[SENT] for k in young), default=0) / 1000),
            regular, _lg(w.solo), _lg(max((k[SENT] for k in solo), default=0) / 1000),
            # Not only private destinations: two infected devices may share one server on an odd port.
            max((_lg(k[SLOTS]) * k[RARITY] for k in young), default=0.0),
            _lg(max((c for (_, p), c in w.pairs.items() if p in ADMIN_PORTS), default=0)),
            _lg(max((k[AGE] for k in solo), default=0.0) / 60),
        ]

    def _judge(self, scale: _Scale, host: _Host, b: _Baseline, final: bool, alerts: list[dict[str, Any]]) -> None:
        w = b.w
        x = self._summary(w)
        net = scale.base
        r = b.n / (b.n + PRIOR_WINDOWS)
        rest, z = 1 - r, []
        for new, own_m, own_v, net_m, net_v in zip(x, b.m, b.v, net.m, net.v):
            m = r * own_m + rest * net_m
            v = r * own_v + rest * (net_v + (net_m - m) ** 2)
            z.append((new - m) / math.sqrt(v + VAR_FLOOR))
        best: dict[int, tuple[float, int]] = {}
        for i, (tail, zi) in enumerate(zip(scale.tails, z)):
            if zi <= 0:  # no evidence
                continue
            e, fam = tail.evidence(zi), FEATURES[i][1]
            if e > best.get(fam, (0.0, 0))[0]:
                best[fam] = (e, i)
        top = sorted(best.values(), reverse=True)[:2] or [(0.0, 0)]
        score = sum(e for e, _ in top)
        total = max(0.0, b.c + min(score, scale.cutoff) - scale.reference)
        # Unknown devices teach only their own baseline for a day: made-up ones must not move the cut-off.
        # A day since it was first seen, not a day of use: an office PC is on for ten hours a day.
        settled = self.t <= WARMUP_SEC or (self.t >= b.due if not b.am else True) and (
            b.n * WINDOWS[self.scales.index(scale)] >= SETTLED_USE_SEC)
        told = False
        if (score > scale.cutoff or settled and total > scale.slow_cutoff) and self.t > WARMUP_SEC:
            told = self._alert(scale, host, w, top, score, total, settled, alerts)
        if not final:
            return
        # Evidence that was not reported is kept, at the level that reports it next time.
        b.c = 0.0 if told and total > scale.slow_cutoff else min(total, scale.slow_cutoff)
        if settled:
            for tail, zi in zip(scale.tails, z):  # no function call, as this runs 25 times for each window
                i = int(zi / tail.STEP)
                tail.bins[0 if i < 0 else i if i < tail.BINS else tail.BINS - 1] += 1
                tail.n += 1
            scale.scores.append(score)
            if scale.reference < math.inf:  # before that every total is zero
                scale.totals.append(total)
            scale.windows += 1
        for history in (scale.scores, scale.totals):
            if len(history) > SCORE_HISTORY:
                del history[:1000]
        if settled and scale.windows % 50 == 0:
            scale.refit(self.t)
        b.learn(x, HOST_RATE, self.t)
        if settled:
            net.learn(x, NETWORK_RATE, self.t)
            if self.on_window is not None and self.t > WARMUP_SEC:
                size = WINDOWS[self.scales.index(scale)]
                self.on_window(self._id(host.ip), w.id * size, (w.id + 1) * size, size == WINDOWS[1], x, z, score)

    def _alert(self, scale: _Scale, host: _Host, w: _Window, top: list[tuple[float, int]], score: float,
               total: float, settled: bool, alerts: list[dict[str, Any]]) -> bool:
        """Report it, unless it is old news. True when the admin was told."""
        fams = [FEATURES[i][1] for e, i in top if e > 0] or [FEATURES[top[0][1]][1]]
        fam = next((x for x in fams if self.t > host.mute.get(x, (0.0, 0.0))[0]), None)
        if fam is None:
            self.counts["muted"] += 1
            return False
        direct = score > scale.cutoff
        if not direct or FAMILIES[fam][0] in CHANGE_FAMILIES:
            # New destinations on many devices at once are a change of the network (a new provider, a new
            # content network): say so once, not per device. Scans, floods and logins are never folded.
            me = self._id(host.ip)
            self.recent = {k: t for k, t in self.recent.items() if t > self.t - STORM_SEC}
            if len(self.recent.keys() - {me}) >= STORM_ALERTS:
                self.counts["folded"] += 1
                if self.t - self.storm_told < STORM_SEC:
                    return False
                self.storm_told = self.t
                alerts.append({
                    "src_ip": host.ip, "vlan_zone": host.zone, "dst_ip": "", "dst_port": 0, "mitre_id": "T1071",
                    "score": 50, "summary": "Several devices started to use new destinations at the same time",
                    "evidence": {"behaviour": "network_change", "devices": len(self.recent.keys() | {me})},
                })
                self.counts["alerts"] += 1
                return True
            if settled:  # made-up devices cannot start a fold
                self.recent[me] = self.t
        # The same news from the same device backs off; a quiet spell resets the interval. The alert names
        # every behaviour in it, so all of them back off, or one event would be told once per behaviour.
        for x in fams:
            until, wait = host.mute.get(x, (0.0, 0.0))
            wait = min(MUTE_MAX_SEC, wait * 2) if wait and self.t - until < 4 * wait else MUTE_MIN_SEC
            host.mute[x] = (self.t + wait, wait)
        self.counts["alerts"] += 1
        key, mitre, text = FAMILIES[fam]
        dst, port = self._culprit(w, key)
        limit = scale.cutoff if direct else scale.slow_cutoff
        level = score if direct else total
        minutes = WINDOWS[self.scales.index(scale)] // 60
        alerts.append({
            "src_ip": host.ip, "vlan_zone": host.zone, "dst_ip": dst, "dst_port": port, "mitre_id": mitre,
            "score": 50 + int(min(15.0, 5 * max(0.0, level - limit))),
            "summary": f"This device {text}" + ("" if direct else ", a little at a time for hours"),
            "evidence": {
                "behaviour": key, "signals": [FEATURES[i][0] for _, i in top], "window_minutes": minutes,
                "level": round(level, 2), "cutoff": round(limit, 2), "slow": not direct,
            },
        })
        return True

    @staticmethod
    def _culprit(w: _Window, family: str) -> tuple[str, int]:
        """The address (and port) that stands out most for this kind of behaviour, if there is one."""
        if family == "port_sweep" and w.ports:
            return max(w.ports, key=lambda d: len(w.ports[d])), 0
        if family == "repeated_login" and w.pairs:
            return max(w.pairs, key=lambda p: w.pairs[p])
        field = {"transfer": SENT, "steady_contact": SLOTS, "rare_port": RARITY}.get(family)
        if field is not None and w.young:
            dst = max(w.young, key=lambda d: (w.young[d][SOLO], w.young[d][field]))
            return dst, next((p for d, p in w.pairs if d == dst), 0)
        return "", 0

    # State ------------------------------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        scored = min(len(s.scores) for s in self.scales)
        watching = self.t > WARMUP_SEC and self.scales[0].cutoff < math.inf
        return {
            "phase": "watching" if watching else "learning",
            "uptime_hours": round(self.t / 3600, 1), "devices": len(self.hosts), "windows": scored,
            "note": "" if watching else self.note, **self.counts,
        }

    def save_due(self) -> bool:
        return self.state_path is not None and self._clock() + self._offset >= self.next_save

    def save(self) -> None:
        """Write the state in one step; open windows are left out and simply restart."""
        if self.state_path is None:
            return
        self.next_save = self._clock() + self._offset + SAVE_INTERVAL_SEC

        def num(x: float) -> float:
            return float(f"{x:.5g}")

        def base(b: _Baseline) -> list[Any]:
            return [[num(v) for v in b.m], [num(v) for v in b.v], b.n, num(b.c),
                    [num(v) for v in b.am], [num(v) for v in b.av], round(b.due, 1)]

        def finite(x: float) -> float | None:
            return x if x < math.inf else None

        state = {
            "version": STATE_VERSION, "features": [n for n, _ in FEATURES], "windows": list(WINDOWS),
            "status": {**self.status(), "saved_at": int(self._wall())}, "t": round(self.t, 1), "salt": self.salt.hex(),
            "port_total": self.port_total, "ports": list(self.ports.items()), "owners": list(self.owners.items()),
            "scales": [{
                "base": base(s.base), "tails": [[[num(c) for c in t.bins], num(t.n)] for t in s.tails],
                "scores": [num(v) for v in s.scores[-SAVED_HISTORY:]],
                "totals": [num(v) for v in s.totals[-SAVED_HISTORY:]], "seen": s.windows,
                "cutoffs": [finite(s.cutoff), finite(s.slow_cutoff), finite(s.reference), *map(finite, s.anchor)], "due": s.due,
            } for s in self.scales],
            "hosts": [],
        }
        # One device at a time: the lists of all of them together would take about 12 MB for 200 devices.
        encode = json.JSONEncoder(separators=(",", ":"), allow_nan=False).encode
        hosts = ",".join([encode([
            key, round(h.seen, 1), [base(b) for b in h.scales], [[fam, round(u, 1), d] for fam, (u, d) in h.mute.items()],
            [[d, *_record_row(k)] for d, k in h.known.items()]])
            for key, h in self.hosts.items()])
        _atomic_write_text(self.state_path, encode(state)[:-2] + hosts + "]}")

    def _load(self, path: Path) -> None:
        if path.stat().st_size > MAX_STATE_BYTES:
            raise ValueError("file too large")

        def refuse(name: str) -> None:
            raise ValueError(f"{name} in state")

        def numbers(raw: Any, count: int) -> list[float]:
            if len(raw) != count or not all(math.isfinite(v) for v in raw):
                raise ValueError("bad number list")
            return [float(v) for v in raw]

        def base(b: _Baseline, raw: Any) -> None:
            b.m, b.v, b.n, b.c = numbers(raw[0], N), numbers(raw[1], N), int(raw[2]), float(raw[3])
            b.am, b.av = (numbers(v, N) if v else [] for v in raw[4:6])
            b.due = numbers([raw[6]], 1)[0]
            if min(b.v + b.av) < 0 or b.n < 0 or not math.isfinite(b.c) or len(b.am) != len(b.av):
                raise ValueError("bad baseline")

        st = json.loads(path.read_text(encoding="utf-8"), parse_constant=refuse)
        if (st["version"], st["features"], st["windows"]) != (STATE_VERSION, [n for n, _ in FEATURES], list(WINDOWS)):
            raise ValueError("made by another version")
        self.t = numbers([st["t"]], 1)[0]
        self.salt = bytes.fromhex(st["salt"])
        if len(self.salt) != 16 or self.t < 0:
            raise ValueError("bad header")
        self._id = lru_cache(maxsize=4096)(self._hash)
        self.port_total = int(st["port_total"])
        for key, n in st["ports"]:
            self.ports.put(str(key), max(1, int(n)))
        for key, owner in st["owners"]:
            self.owners.put(str(key), str(owner))
        for s, raw in zip(self.scales, st["scales"], strict=True):
            base(s.base, raw["base"])
            for tail, (bins, n) in zip(s.tails, raw["tails"], strict=True):
                tail.bins, tail.n = numbers(bins, _Tail.BINS), numbers([n], 1)[0]
                tail.fit()
            s.scores, s.totals = numbers(raw["scores"], len(raw["scores"])), numbers(raw["totals"], len(raw["totals"]))
            s.windows = int(raw["seen"])
            s.cutoff, s.slow_cutoff, s.reference, *anchor = (
                math.inf if v is None else numbers([v], 1)[0] for v in raw["cutoffs"])
            s.anchor = (anchor[0], anchor[1])
            s.due = numbers([raw["due"]], 1)[0]
        for key, seen, bases, mutes, known in st["hosts"]:
            h = _Host(self.max_known)
            h.seen = numbers([seen], 1)[0]
            for b, raw in zip(h.scales, bases, strict=True):
                base(b, raw)
            h.mute = {int(fam): (float(u), float(d)) for fam, u, d in mutes}
            for dst, *k in known:
                h.known.put(str(dst), array("d", numbers(k, RARITY + 1)))
            self.hosts.put(str(key), h)
        for name, n in st["status"].items():
            if name in self.counts and name != "errors":  # errors count for this run only
                self.counts[name] = int(n)


def adaptive_status(model_dir: Path) -> dict[str, Any]:
    """What the saved state says about itself, for the health page and the router's status command."""
    try:
        with open_plain(Path(model_dir) / STATE_FILE) as fh:
            head = fh.read(4096).decode("utf-8", "ignore")  # save() puts the status first; the rest can be megabytes
        mark = '"status":'
        status, _ = json.JSONDecoder().raw_decode(head, head.index(mark) + len(mark))
        return {**status, "saved_at": int(status["saved_at"]), "phase": str(status["phase"])}
    except FileNotFoundError:
        return {"phase": "starting"}
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError) as exc:
        return {"phase": "unreadable", "note": type(exc).__name__}
