"""Behaviour rules for what flow_rules.py is too quick to see: contacts that are watched for days.

flow_rules.py asks what a device does within minutes or hours. Malware nobody has listed yet can stay below
those limits: it calls home a few times a day, changes the address each time, or spreads an upload over many
addresses. These rules compare a device with its own last days instead. They only ever raise an alert; the
decision to block stays with incidents.py, which asks for a second kind of evidence.
"""

from __future__ import annotations

from array import array
from collections import OrderedDict, deque
import json
import logging
import math
from pathlib import Path
import statistics
from typing import Any, Callable

from flow_rules import DAY, LEARN_SEC, MAX_CLOCK_STEP, SENSITIVE_PORTS, TRANSFER_MIN_DEVICES, Capped, FlowRules, _block

LOGGER = logging.getLogger("karamazov-heuristics.stealth_rules")

STATE_FILE = "stealth-rules.json"
STATE_VERSION = 1
MAX_STATE_BYTES = 32 * 1024 * 1024
HOUR = 3600.0
WATCH = 7 * DAY          # how long a new contact is watched
VISIT_GAP = 60.0         # connections closer together than this are one visit
VISITS, SPAN = 6, 6 * HOUR
MANY_USE = 3             # a new address this many devices use is a service, not one device's secret
WEB_PORTS = frozenset({80, 443, 8080, 8443})
POOL_VISITS, POOL_MIN = 16, 5
HISTORY_DAYS, ENOUGH_DAYS = 7, 3
SETTLED_MAX = 3          # devices that meet more new addresses a day than this are not "settled"
ACTIVE_DAY = 20          # connections that make a day count; a device that was switched off says nothing
LOCAL_PORTS = SENSITIVE_PORTS | {23, 80, 8080, 5900}  # where one device takes over another
BURST_MIN, BURST_TIMES = {"out": 3, "in": 4, "failed": 4}, 3
SETTLED = 1              # so few new addresses a day that a single one is worth watching
CALLBACK_SEC = HOUR
UPLOAD_SLOT, UPLOAD_SLOTS = 1800.0, 24
SLOW_UPLOAD, SLOW_UPLOAD_CONNECTIONS, SLOW_UPLOAD_HOURS = 2_000_000, 8, 4
SETTLED_UPLOAD = 1_000_000
LONG_LABEL, DNS_NAMES = 16, 20


class _Contact:
    """One device and one outside address that was new to the network when they met."""
    __slots__ = ("first", "begun", "times", "sizes", "hours", "up", "down", "count", "since")

    def __init__(self, t: float, begun: float) -> None:
        self.first = self.since = t                      # in FlowRules' own time
        self.begun = begun                               # time stamp of the first visit
        self.times, self.sizes = array("d"), array("f")  # one entry per visit
        self.hours = 1                                   # one bit per hour since the first visit
        self.up = self.down = self.count = 0             # of the last day or so


class _Watched:
    __slots__ = ("contacts", "pools", "day", "today", "active", "past", "uploads", "zones")

    def __init__(self, day: int) -> None:
        self.contacts: Capped = Capped(128)
        self.pools: Capped = Capped(48)      # (port, size class) -> last visits to new addresses
        self.day = day
        self.active = 0
        self.today: dict[str, set[str]] = {"out": set(), "in": set(), "failed": set()}
        self.past: deque = deque(maxlen=HISTORY_DAYS)  # per full day: how many new ones of each kind
        self.uploads: deque = deque()        # [slot, sent, received, {address: sent}]
        self.zones: Capped = Capped(16)      # domain -> {name below it: time}


def _spread(values: Any) -> tuple[float, float]:
    """Median, and the median distance from it as a share of it."""
    mid = statistics.median(values)
    return mid, statistics.median(abs(v - mid) for v in values) / mid if mid > 0 else math.inf


def _gaps(times: Any) -> list[float]:
    ordered = sorted(times)
    return [b - a for a, b in zip(ordered, ordered[1:])]


class StealthRules:
    """Reads the same fields as FlowRules, after it, and uses what it has learned about the network."""

    def __init__(self, rules: FlowRules, *, state_path: Path | None = None) -> None:
        self.rules, self.state_path = rules, state_path
        rules.saved_with.append(self.save)
        self._reset()
        if state_path is not None and state_path.is_file():
            try:
                self._load(state_path)
            except Exception as exc:  # noqa: BLE001 - any damage means watching starts over, never a dead daemon
                LOGGER.warning("Watched contacts unusable (%s: %s); watching starts over", type(exc).__name__, exc)
                self._reset()

    def _reset(self) -> None:
        self.last = 0.0
        cap = self.rules.devices.cap
        self.devices: Capped = Capped(cap)
        self.users: Capped = Capped(min(4096, 32 * cap))     # new outside address or its provider -> the first few devices that used it
        self.callers: Capped = Capped(1024)   # outside address -> (time, port) of its last answered connection to us
        self.spreads: Capped = Capped(256)    # (device, day) -> the most it sent to new addresses in half a day
        self.zones: Capped = Capped(min(4096, 32 * cap))     # domain -> [first seen, the first few devices that asked]

    # Rules ------------------------------------------------------------------------------------

    def observe(self, f: dict[str, Any]) -> list[dict[str, Any]]:
        rules, src, dst, port = self.rules, f["src_ip"], f["dst_ip"], f["dst_port"]
        if not src:
            return []
        if f["ts"] < self.last - MAX_CLOCK_STEP:  # clock set back: the old time stamps would lie in the future
            self.callers.clear()
            for watched in self.devices.values():
                for table in (watched.contacts, watched.pools, watched.uploads, watched.zones):
                    table.clear()
            self.last = f["ts"]
        self.last = max(self.last, f["ts"])
        inside = rules.is_internal(src) or bool(rules.zone_of(src))
        if f["dns_query"]:
            return self._names(f) if inside and f.get("dns_type") not in ("answer", "response") else []
        if f["event_type"] != "flow" or not dst or port in (53, 123) or dst == "255.255.255.255":
            return []
        replies = f.get("pkts_in")
        failed = replies == 0 or (replies == 1 and f["proto"] == "TCP" and f["bytes_in"] < 100)
        if not inside:
            if not failed and f["proto"] == "TCP" and (port < 1024 or 8000 <= port < 9000):
                self.callers.put(rules._id(src), (f["ts"], port))
            return []
        device = rules._id(src)
        known = rules.devices.get(device)
        if known is None or not known.known:  # nothing has ever answered it: the address may be made up
            return []
        watched = self._watched(device)
        return self._flow(f, device, known, watched, failed)

    def _watched(self, device: str) -> _Watched:
        today = int(self.rules.t // DAY)
        watched = self.devices.get(device)
        if watched is None:
            if len(self.devices) >= self.devices.cap:
                for gone in [d for d in self.devices if d not in self.rules.devices]:
                    del self.devices[gone]
            watched = _Watched(today)
        self.devices.put(device, watched)
        if watched.day != today:
            if watched.day > 0 and watched.active >= ACTIVE_DAY:  # on the first day everything is new
                watched.past.append([len(watched.today[k]) for k in ("out", "in", "failed")])
            watched.day, watched.active = today, 0
            for names in watched.today.values():
                names.clear()
        return watched

    def _flow(self, f: dict[str, Any], device: str, known: Any, watched: _Watched, failed: bool) -> list[dict[str, Any]]:
        rules, dst, port, ts, t = self.rules, f["dst_ip"], f["dst_port"], f["ts"], self.rules.t
        up, down = f["bytes_out"], f["bytes_in"]
        inside = rules.is_internal(dst) or bool(rules.zone_of(dst))
        where = rules._id(dst)
        out: list[dict[str, Any]] = []
        say = lambda *a, **kw: out.append(self._found(f, *a, **kw))  # noqa: E731

        watched.active += 1
        met = known.known.get((where, port))
        fresh = met is None if failed else met == t
        kind = "in" if inside else "failed" if failed else "out"
        if fresh and not (inside and (f["proto"] != "TCP" or port not in LOCAL_PORTS)) and len(watched.today[kind]) < 256:
            watched.today[kind].add(where)
            n, usual = len(watched.today[kind]), self._usual(watched, kind)
            if usual is not None and usual <= SETTLED_MAX and n >= BURST_MIN[kind] + BURST_TIMES * usual:
                say("lateral_recon" if inside or failed else "c2_beacon", "T1018" if inside else "T1595" if failed else "T1071", 70,
                    f"new_{kind}", f"This device tried {n} addresses {'on the local network ' if inside else ''}today that it "
                    f"had not used before; on its busiest recent day there were {usual}", {"new_addresses": n, "usual": usual}, about="")
        if inside or failed:
            return out

        first = rules.network.get(where)
        contact = watched.contacts.get(where)
        if contact is None:
            settled = self._usual(watched, "out")
            unusual_here = first is not None and first >= LEARN_SEC and t - first < DAY
            # For a settled device an address is news even when others use it.
            if not fresh or rules.learning or not (unusual_here or settled is not None and settled <= SETTLED):
                return out
            contact = _Contact(t, ts - f["age"])
        watched.contacts.put(where, contact)
        if t - contact.first > WATCH:
            return out
        if rules.network_moved or self._shared(where, device):
            return out
        # In an office, a provider where several devices find new addresses is a service whose addresses change.
        try:
            provider = len(rules.devices) >= TRANSFER_MIN_DEVICES and self._shared(rules._id(_block(dst)), device)
        except ValueError:  # a damaged record: no address
            return out

        if f["proto"] == "TCP":
            called = self.callers.get(where)
            if called and 0 <= ts - called[0] < CALLBACK_SEC + f["age"] and (port != called[1] or f["age"] >= 300) and (
                    f.get("app_proto") != "bittorrent" and port != 25):
                say("c2_beacon", "T1571", 80, "connect_back", "An outside address connected to this network, and soon after "
                    f"this device opened a connection back to it on port {port}", {"inbound_port": called[1]})

        begun = ts - f["age"]
        visit = not contact.times or begun - contact.times[-1] >= VISIT_GAP
        contact.hours |= 1 << max(0, min(int(WATCH // HOUR), int(begun // HOUR) - int(contact.begun // HOUR)))
        if visit:
            contact.times.append(begun)
            contact.sizes.append(up)
            if len(contact.times) > 32:
                del contact.times[0], contact.sizes[0]
            self._visits(say, watched, contact, provider)
            self._pool(say, watched, where, port, up, begun)
        self._upload(say, watched, contact, device, where, dst, port, up, down, ts, provider)
        return out

    def _shared(self, where: str, device: str) -> bool:
        users = self.users.get(where) or []
        if device not in users and len(users) < MANY_USE:
            users = [*users, device]
        self.users.put(where, users)
        return len(users) >= MANY_USE

    @staticmethod
    def _usual(watched: _Watched, kind: str) -> int | None:
        """The most new addresses of this kind on one of the last days; None while there are too few days."""
        if len(watched.past) < ENOUGH_DAYS:
            return None
        return max(day[("out", "in", "failed").index(kind)] for day in watched.past)

    def _visits(self, say: Callable[..., None], watched: _Watched, contact: _Contact, provider: bool) -> None:
        n, times = len(contact.times), contact.times
        settled = self._usual(watched, "out")
        if settled is not None and settled <= SETTLED and contact.hours.bit_count() >= 3:
            say("c2_beacon", "T1071", 70, "settled_contact", "This device hardly ever contacts anything new, and now keeps "
                "going back to a new address", {"visits": n, "usual": settled})
        if provider or n < VISITS or times[-1] - contact.begun < SPAN:
            return
        gaps = _gaps(times)
        every, timing = _spread(gaps)
        _, size = _spread(contact.sizes)
        lately = contact.hours >> max(0, contact.hours.bit_length() - 20)
        steady = [size < 0.2, timing < 0.35, times[-1] - contact.begun >= 18 * HOUR and (
            max(gaps) < 4 * every or lately.bit_count() >= 19)]
        if every >= VISIT_GAP and steady[0] and sum(steady) >= 2:
            say("c2_beacon", "T1071", 70 + 4 * sum(steady), "beacon", f"This device keeps contacting a new address, about every "
                f"{every / 60:.0f} minutes, in much the same way each time", {
                    "callbacks": n, "interval_sec": round(every), "spread": round(timing, 3), "size_spread": round(size, 3)})

    def _pool(self, say: Callable[..., None], watched: _Watched, where: str, port: int, up: int, begun: float) -> None:
        """Calls of one size at even intervals, whatever address they go to."""
        size = math.log(max(1, up)) * 4
        for key in ((port, 0, int(size)), (port, 1, int(size + 0.5))):  # two grids, so that no size sits on an edge
            calls = watched.pools.get(key) or []
            watched.pools.put(key, calls)
            calls.append((begun, where))
            del calls[:-POOL_VISITS]
            if len(calls) < POOL_VISITS or len({w for _, w in calls}) < POOL_MIN:
                continue
            gaps = _gaps(x for x, _ in calls)
            every, timing = _spread(gaps)
            if every >= VISIT_GAP and timing < 0.35 and max(gaps) < 2.5 * every and min(gaps) > 0.25 * every:
                say("c2_beacon", "T1568", 74, "moving_beacon", f"This device makes the same kind of call about every {every / 60:.0f} "
                    "minutes, each time to one of several new addresses", {
                        "callbacks": len(calls), "addresses": len({w for _, w in calls}), "interval_sec": round(every)}, about=str(port))

    def _upload(self, say: Callable[..., None], watched: _Watched, contact: _Contact, device: str, where: str, dst: str, port: int,
                up: int, down: int, ts: float, provider: bool) -> None:
        if port >= 1024 and port not in WEB_PORTS:  # peer-to-peer programs send to many addresses as a matter of course
            return
        ratio = self.rules.exfil_ratio
        if self.rules.t - contact.since >= DAY:
            contact.since, contact.up, contact.down, contact.count = self.rules.t, contact.up // 2, contact.down // 2, contact.count // 2
        contact.up, contact.down, contact.count = contact.up + up, contact.down + down, contact.count + 1
        settled = self._usual(watched, "out")
        slow = contact.up >= SLOW_UPLOAD and contact.count >= SLOW_UPLOAD_CONNECTIONS and contact.hours.bit_count() >= SLOW_UPLOAD_HOURS
        if contact.up > ratio * contact.down and (slow or settled is not None and settled <= BURST_MIN["out"] and contact.up >= SETTLED_UPLOAD):
            say("exfil_asymmetry", "T1041", 74, "upload", f"This device sent {contact.up / 1e6:.1f} MB to a new address in small "
                "parts and got little back", {"bytes_out": contact.up, "bytes_in": contact.down}, about=dst)
        if provider:
            return
        slot = int(ts // UPLOAD_SLOT)
        parts = watched.uploads
        if not parts or parts[-1][0] < slot:
            parts.append([slot, 0, 0, {}])
        while parts[0][0] <= slot - UPLOAD_SLOTS:
            parts.popleft()
        part = parts[-1]
        if len(part[3]) >= 128 and where not in part[3] or up <= ratio * down:
            return
        part[1:3], part[3][where] = [part[1] + up, part[2] + down], part[3].get(where, 0) + up
        sent = sum(p[1] for p in parts)
        if sent < self.rules.exfil_bytes:
            return
        by: dict[str, int] = {}
        for p in parts:
            for key, value in p[3].items():
                by[key] = by.get(key, 0) + value
        if len(by) >= 4 and max(by.values()) < 0.6 * sent and sent > self._usual_spread(device, sent):
            say("exfil_asymmetry", "T1030", 76, "spread_upload", f"This device sent {sent / 1e6:.1f} MB to {len(by)} new addresses within "
                "half a day and got little back", {"bytes_out": sent, "addresses": len(by)}, about="")

    def _usual_spread(self, device: str, sent: int) -> float:
        """In an office several people a day send files to new places. There, only clearly more than any other device sent
        this week is worth a word; a home has too few devices for such a comparison."""
        day = int(self.rules.t // DAY)
        self.spreads.put((device, day), max(sent, self.spreads.get((device, day), 0)))
        if len(self.rules.devices) < TRANSFER_MIN_DEVICES:
            return 0.0
        if min(day, HISTORY_DAYS) < ENOUGH_DAYS:
            return math.inf
        return 1.5 * max((v for (d, when), v in self.spreads.items() if d != device and day - when < HISTORY_DAYS), default=0)

    def _names(self, f: dict[str, Any]) -> list[dict[str, Any]]:
        parts = [p for p in f["dns_query"].strip().lower().rstrip(".").split(".") if p]
        cut = 3 if len(parts) > 2 and len(parts[-1]) == 2 and len(parts[-2]) <= 3 else 2  # example.co.uk
        if len(parts) <= cut or parts[-1] in ("arpa", "local", "lan"):
            return []
        rules, zone = self.rules, ".".join(parts[-cut:])
        key, device = rules._id(zone), rules._id(f["src_ip"])
        seen = self.zones.get(key) or [rules.t, []]
        self.zones.put(key, seen)
        if device not in seen[1] and len(seen[1]) < MANY_USE:
            seen[1].append(device)
        if rules.learning or seen[0] < LEARN_SEC or rules.t - seen[0] > WATCH or len(seen[1]) >= MANY_USE or (
                max(map(len, parts[:-cut])) < LONG_LABEL) or not (known := rules.devices.get(device)) or not known.known:
            return []
        watched = self._watched(device)
        names = watched.zones.get(key) or OrderedDict()
        watched.zones.put(key, names)
        below = rules._id(".".join(parts[:-cut]))
        names.pop(below, None)
        names[below] = f["ts"]
        while len(names) > DNS_NAMES + 4 or next(iter(names.values())) < f["ts"] - DAY:
            names.popitem(last=False)
        if len(names) < DNS_NAMES:
            return []
        return [self._found(f, "dga_dns_tunnel", "T1071.004", 74, "dns_volume", f"{len(names)} different long names under {zone}, a domain "
                            "new to this network, within a day", {"dns_query": zone, "different_names": len(names)}, about=zone)]

    @staticmethod
    def _found(f: dict[str, Any], detector: str, mitre: str, score: int, behaviour: str, summary: str,
               evidence: dict[str, Any], about: str | None = None) -> dict[str, Any]:
        """The same shape as FlowRules uses; the same behaviour and subject count as one finding with its."""
        return {"detector": detector, "mitre_id": mitre, "score": score, "summary": summary,
                "evidence": {"behaviour": behaviour, "watched": "days", **evidence},
                "about": f"{f['dst_ip']}|{f['dst_port']}" if about is None else about}

    # State ------------------------------------------------------------------------------------

    def save(self, write: Callable[[Path, str], None]) -> None:
        """Addresses and domains are stored as keyed hashes only, with the key that FlowRules keeps."""
        if self.state_path is None:
            return
        write(self.state_path, json.dumps({
            "version": STATE_VERSION, "of": self._of(),
            "zones": [[k, round(first), users] for k, (first, users) in self.zones.items()],
            "users": list(self.users.items()), "spreads": [[*k, v] for k, v in self.spreads.items()],
            "devices": [[k, w.day, w.active, {kind: sorted(v) for kind, v in w.today.items()}, list(w.past), [
                [c, round(x.first), round(x.since), round(x.begun), [round(v) for v in x.times], [round(v) for v in x.sizes],
                 f"{x.hours:x}", x.up, x.down, x.count] for c, x in w.contacts.items()]] for k, w in self.devices.items()],
        }, separators=(",", ":")))

    def _of(self) -> str:
        """Tells whether the hashes in the file were made with the present key."""
        return self.rules._hash(STATE_FILE)

    def _load(self, path: Path) -> None:
        if path.stat().st_size > MAX_STATE_BYTES:
            raise ValueError("file too large")
        st = json.loads(path.read_text(encoding="utf-8"))
        if st["version"] != STATE_VERSION or st["of"] != self._of():
            raise ValueError("made by another version or for other learned destinations")

        def number(v: Any, high: float = 1e15) -> float:
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= high:
                raise ValueError("bad number")
            return v

        now, today = self.rules.t, int(self.rules.t // DAY)
        for key, first, users in st["zones"]:
            self.zones.put(str(key), [min(number(first), now), [str(u) for u in users[:MANY_USE]]])
        for key, users in st["users"]:
            self.users.put(str(key), [str(u) for u in users[:MANY_USE]])
        for key, day, sent in st["spreads"]:
            self.spreads.put((str(key), int(number(day, today))), int(number(sent)))
        for key, day, active, new, past, contacts in st["devices"]:
            watched = _Watched(int(number(day, today)))
            watched.active = int(number(active))
            for kind, names in watched.today.items():
                names.update(str(v) for v in new[kind][:256])
            watched.past.extend([int(number(v)) for v in counts] for counts in past if len(counts) == 3)
            for where, first, since, begun, times, sizes, hours, up, down, count in contacts:
                if len(times) != len(sizes):  # both are empty for an address that several devices already used
                    raise ValueError("bad contact")
                contact = _Contact(min(number(first), now), number(begun))
                contact.since = min(number(since), now)
                contact.times.extend(number(v) for v in times[-32:])
                contact.sizes.extend(number(v) for v in sizes[-32:])
                contact.hours = int(hours[:64], 16) | 1
                contact.up, contact.down, contact.count = (int(number(v)) for v in (up, down, count))
                watched.contacts.put(str(where), contact)
            self.devices.put(str(key), watched)
