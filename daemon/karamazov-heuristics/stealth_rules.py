"""Behaviour rules for what flow_rules.py is too quick to see: contacts that are watched for days.

flow_rules.py asks what a device does within minutes or hours. Malware nobody has listed yet can stay below
those limits: it calls home a few times a day, changes the address each time, or spreads an upload over many
addresses. These rules compare a device with its own last days instead. They only ever raise an alert; the
decision to block stays with incidents.py, which asks for a second kind of evidence.
"""

from __future__ import annotations

from array import array
from collections import deque
import ipaddress
import json
import logging
import math
from pathlib import Path
from typing import Any, Callable

from attack_memory import median, with_devices
from flow_rules import (
    AUTH_PORTS, DAY, LEARN_SEC, MAX_CLOCK_STEP, SENSITIVE_PORTS, TRANSFER_MIN_DEVICES, Capped, FlowRules, SmallCapped, _block,
    begun, plain_ping)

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
WAKE_SEC = 10.0
FIRSTS = 16
KNOCK_SEC = 60.0          # a sleeping back door calls at once when its packet arrives
PING_EXTRA = 100          # allows for the headers of packets that were split on the way
PING_FILL = 22            # network cards fill small packets up to 60 or 64 bytes, and Suricata counts that in answers only
UPLOAD_SLOT, UPLOAD_SLOTS = 1800.0, 24
SLOW_UPLOAD, SLOW_UPLOAD_CONNECTIONS, SLOW_UPLOAD_HOURS = 2_000_000, 8, 4
SETTLED_UPLOAD = 1_000_000
LONG_LABEL, DNS_NAMES = 16, 20
# What is counted per device and day and compared with its own last days.
KINDS = ("out", "in", "failed", "admin", "logins", "sent")
UNKNOWN = 10 ** 15  # more than can be exceeded
ADDRESSES = ("out", "in", "failed", "admin")
# Android debugging, and the maintenance ports of routers and cameras that botnets on the inside try
ADMIN_PORTS = SENSITIVE_PORTS | AUTH_PORTS | {2323, 5555, 7547, 8291, 37215}
ADMIN_MIN, ADMIN_TIMES = 4, 2
# A login that was refused is short and small, whatever the protocol.
LOGIN_UP, LOGIN_DOWN, LOGIN_AGE, LOGINS_MIN, LOGINS_TIMES = 5000, 8000, 30, 20, 3
DEAD_CALLS, DEAD_ADDRESSES = 12, 4
SLOW_MAIL = 6
SLOW_PORTS = 8            # in a day; flow_rules.py looks for as many within two hours
HABIT_CALLS, HABIT_SPAN = 16, HOUR
PAUSE, NONSTOP_CALLS = 5 * HOUR, 12  # people sleep longer than this, and their programs with them
NONSTOP_TELL = DAY + 3 * HOUR  # a program just installed on several devices is on the list of each by then
PING_ANSWERS = 4          # answers to one ping that are taken for copies, as a broken network makes them
LOOKUPS = 8  # name lookups after which a device counts as a user of a name server, not one that asked in passing
LOOKUP_BYTES, LOOKUP_REST = 5e5, 6 * HOUR  # in an hour, about 5,000 lookups; more is looked at like any other traffic
WEEKEND = 3 * DAY
OWN_NAME_SERVERS = 16  # of one device; one that looks names up itself, as a resolver does, asks thousands
SENT_MIN, SENT_TIMES = 500_000_000, 5  # videos and photos of a day are often 100 MB


NEW_PROGRAM = "New mail, weather or update programs do this too: check whether one was installed"
# Large public name servers. Whoever changes to one of them has most likely done so on purpose.
PUBLIC_RESOLVERS = frozenset({  # NOSONAR (S1313) well-known public addresses
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9"})


def _is_public_resolver(ip: str) -> bool:
    """Suricata writes IPv6 addresses with all their zeros."""
    try:
        return str(ipaddress.ip_address(ip)) in PUBLIC_RESOLVERS
    except ValueError:
        return False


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
    __slots__ = ("contacts", "pools", "day", "today", "active", "past", "usual", "uploads", "zones", "dead", "habits", "logins",
                 "sent", "sent_checked", "ports", "mail")

    def __init__(self, day: int) -> None:
        self.contacts: SmallCapped = SmallCapped(128)
        self.pools: SmallCapped = SmallCapped(48)      # (port, size class) -> last visits to new addresses
        self.day = day
        self.active = 0
        self.today: dict[str, set[str]] = {kind: set() for kind in ADDRESSES}
        self.logins = self.sent = 0          # today: short logins to local devices, bytes sent to services in use
        self.dead: SmallCapped = SmallCapped(16)       # port -> last calls to addresses that never answered
        self.habits: SmallCapped = SmallCapped(128)    # (service in use, size class) -> its beginning (inf once
        # it has paused), last calls
        self.sent_checked = 0                # what it was when last compared with the other devices
        self.mail: set[str] = set()          # today: new mail servers contacted directly
        self.ports: SmallCapped = SmallCapped(32)      # today: local address -> ports that did not answer
        self.past: deque = deque(maxlen=HISTORY_DAYS)  # per full day: how many new ones of each kind
        self.usual: dict[str, int] = {}      # the most of each kind on one of these days; empty while there are too few
        self.uploads: list[list[Any]] = []   # [slot, sent, received, {address: sent}]
        self.zones: SmallCapped = SmallCapped(16)      # domain -> {name below it: time}

    def compare(self) -> None:
        """After past changed."""
        if len(self.past) >= ENOUGH_DAYS:
            self.usual = dict(zip(KINDS, map(max, zip(*self.past))))


def _spread(values: Any) -> tuple[float, float]:
    """Median, and the median distance from it as a share of it."""
    mid = median(sorted(values))
    return mid, median(sorted([abs(v - mid) for v in values])) / mid if mid > 0 else math.inf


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
        self.regulars: Capped = Capped(1024)  # service in use -> {device that calls it at even intervals: since when}
        self.regulars_from = self.rules.t     # habits as old as this table are not new
        self.callers: Capped = Capped(1024)   # outside address -> (time, port) of its last answered connection to us
        self.outages = self.rules.outages
        self.pings: Capped = Capped(1024)     # (outside address, local address) -> first ping, sent when nobody knew the address
        self.asked: Capped = Capped(256)      # local address -> last name lookup it did not answer; inf if it answers any
        self.knocks: Capped = Capped(1024)    # (outside address, local address) -> when its last unanswered connection began
        # A record is written when a connection is forgotten, and an unanswered packet is remembered longer than a short
        # connection. So the record of what woke a device may come after that of the call it made, and both orders count.
        self.calls: Capped = Capped(1024)     # (outside address, local address) -> the last calls that nothing had come before
        self.firsts: Capped = Capped(256)     # local address -> its last calls to addresses that nobody here had used
        self.name_servers: Capped = Capped(256)  # outside name server -> (first asked regularly, the first few devices that do)
        self.name_servers_from = self.rules.t
        self.lookups: Capped = Capped(1024)   # local address -> [hour, bytes it sent to outside name servers, when they were too many]
        self.spreads: Capped = Capped(256)    # (device, day) -> the most it sent to new addresses in half a day
        self.zones: Capped = Capped(min(4096, 32 * cap))     # domain -> [first seen, the first few devices that asked]

    # Rules ------------------------------------------------------------------------------------

    def observe(self, f: dict[str, Any]) -> list[dict[str, Any]]:
        rules, src, dst, port = self.rules, f["src_ip"], f["dst_ip"], f["dst_port"]
        if not src:
            return []
        if f["ts"] < self.last - MAX_CLOCK_STEP:  # clock set back: the old time stamps would lie in the future
            self.callers.clear()
            for table in (self.knocks, self.pings, self.asked, self.calls, self.firsts):
                table.clear()
            for watched in self.devices.values():
                for table in (watched.contacts, watched.pools, watched.uploads, watched.zones):
                    table.clear()
            self.last = f["ts"]
        self.last = max(self.last, f["ts"])
        inside = rules.is_inside(src)
        if f["dns_query"]:
            return self._names(f) if inside and f.get("dns_type") not in ("answer", "response") else []
        if port == 53 and f["event_type"] == "flow" and inside and rules.is_inside(dst):
            return self._asked(rules._id(dst), f)
        if f["event_type"] != "flow" or not dst or port == 123 or dst == "255.255.255.255" or (
                port == 53 and (not inside or f["proto"] != "TCP" and self.asked.get(rules._id(src)) == math.inf)):
            return []
        replies = f.get("pkts_in")
        pings = f.get("pkts_out") or 0
        if replies and pings and f["proto"] in ("ICMP", "IPV6-ICMP") and inside != rules.is_inside(dst) and (
                0 < (f["bytes_out"] + PING_EXTRA) * min(PING_ANSWERS, max(1.0, replies / pings)) + PING_FILL * replies < f["bytes_in"]):
            return [self._ping_answers(f, inside)]
        failed = replies == 0 or (replies == 1 and f["proto"] == "TCP" and f["bytes_in"] < 100)
        if not inside:
            if not failed and f["proto"] == "TCP" and (port < 1024 or 8000 <= port < 9000):
                self.callers.put(rules._id(src), (f["ts"], port))
                # A program that was broken into often holds the first connection open for as long as the second lasts.
                key = (rules._id(src), rules._id(dst))
                for call in self.calls.get(key, ()):
                    if 0 <= call[0] - begun(f) < CALLBACK_SEC and call[2]["dst_port"] not in (25, port):
                        del self.calls[key]
                        return [self._called_back(self._earlier(f, call), port)]
            # Not ICMP, which returns errors for what this device sent, nor the high UDP ports of file sharing and calls.
            elif replies == 0 and (f["proto"] == "TCP" or f["proto"] == "UDP" and 0 < port < 1024):
                key, knock = (rules._id(src), rules._id(dst)), begun(f)
                self.knocks.put(key, knock)
                for call in self.calls.get(key, ()):
                    if 0 <= call[0] - knock < KNOCK_SEC:
                        del self.calls[key]
                        return [self._knocked_found(self._earlier(f, call))]
            return []
        device = rules._id(src)
        known = rules.devices.get(device)
        if known is None or not known.answers:  # nothing has ever answered it: the address may be made up
            return []
        if port == 53:  # of name servers, only one that is new to this device and has just knocked
            self._looked_up(device, f["bytes_out"])
            lookups = known.flows.get((rules._id(dst), 53)) or ()
            moved = [] if failed or len(lookups) < LOOKUPS else self._name_server(f, rules._id(dst), device)
            if failed or len(lookups) > 8 or any(f["ts"] - x >= DAY for x in lookups):
                return moved
            if f["proto"] == "TCP" and self._knocked(f, rules._id(dst), device):
                return [self._knocked_found(f)]
            return moved or self._woken(f, rules._id(dst), device)
        if self.outages != rules.outages:
            self.outages = rules.outages
            for other in self.devices.values():
                other.today["failed"].clear()
                other.dead.clear()
        watched = self._watched(device)
        return rules.explain(f, self._flow(f, device, known, watched, failed))

    def _name_server(self, f: dict[str, Any], where: str, device: str) -> list[dict[str, Any]]:
        """Several devices change to the same new name server at once when somebody changed the settings they get from the router."""
        rules = self.rules
        first, users = seen = self.name_servers.get(where) or (rules.t, [])
        if device in users or len(users) >= MANY_USE:
            self.name_servers.put(where, seen)
            return []
        # A device that is new here has changed nothing, and one computer can take several addresses to look like many. Nor may
        # one device fill the table.
        if not rules._may_vouch(device) or sum(device in u for _, u in self.name_servers.values()) >= OWN_NAME_SERVERS:
            return []
        users.append(device)
        self.name_servers.put(where, seen)
        # In the first days of this table a name server may be new to it only because an office was closed, and one that a full
        # table forgot is not new either.
        if len(users) < MANY_USE or rules.learning or rules.network_moved or first - self.name_servers_from < WEEKEND or (
                rules.t - first >= DAY or len(self.name_servers) >= self.name_servers.cap or _is_public_resolver(f["dst_ip"])):
            return []
        return [self._found(f, "rogue_doh_dot", "T1557", 74, "new_name_server", f"{MANY_USE} devices have begun to ask the name server {f['dst_ip']} "
                            "within a day, and nobody here had used it before. If you did not change it, check the name servers set in the router "
                            "and its password", {"devices": MANY_USE}, about=f["dst_ip"])]

    def _looked_up(self, device: str, sent: int) -> None:
        hour, total, over = self.lookups.get(device) or (0, 0, -math.inf)
        now = int(self.rules.t // HOUR)
        total = sent + (total if hour == now else 0)
        self.lookups.put(device, (now, total, self.rules.t if total > LOOKUP_BYTES else over))

    def only_looks_up(self, src: str, dst: str) -> bool:
        """Whether an outside address is a name server that several devices use, and this one sends no more than lookups need."""
        if len(self.name_servers.get(self.rules._id(dst), (0, ()))[1]) < MANY_USE:
            return False
        return self.rules.t - self.lookups.get(self.rules._id(src), (0, 0, -math.inf))[2] > LOOKUP_REST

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
                watched.past.append([*(len(names) for names in watched.today.values()), watched.logins, watched.sent])
                watched.compare()
            watched.day, watched.active, watched.logins, watched.sent = today, 0, 0, 0
            watched.sent_checked = 0
            watched.ports.clear()
            watched.mail.clear()
            for names in watched.today.values():
                names.clear()
        return watched

    def _flow(self, f: dict[str, Any], device: str, known: Any, watched: _Watched, failed: bool) -> list[dict[str, Any]]:
        rules, dst, port, ts, t = self.rules, f["dst_ip"], f["dst_port"], f["ts"], self.rules.t
        up, down = f["bytes_out"], f["bytes_in"]
        inside = rules.is_inside(dst)
        where = rules._id(dst)
        out: list[dict[str, Any]] = []
        say = lambda *a, **kw: out.append(self._found(f, *a, **kw))  # noqa: E731

        watched.active += 1
        met = known.met(inside, (where, port))
        fresh = met is None if failed else met == t
        kind = "in" if inside else "failed" if failed else "out"
        if fresh and not (inside and (f["proto"] != "TCP" or port not in LOCAL_PORTS)) and len(watched.today[kind]) < 256:
            watched.today[kind].add(where)
            n, usual = len(watched.today[kind]), self._usual(watched, kind)
            if usual is not None and usual <= SETTLED_MAX and n >= BURST_MIN[kind] + BURST_TIMES * usual:
                say("lateral_recon" if inside or failed else "c2_beacon", "T1018" if inside else "T1595" if failed else "T1071", 70,
                    f"new_{kind}", f"This device tried {n} addresses {'on the local network ' if inside else ''}today that it "
                    f"had not used before; on its busiest recent day there were {usual}", {"new_addresses": n, "usual": usual}, about="")
        if inside:
            if failed and met is None and f["proto"] == "TCP" and port:
                ports = watched.ports.get(where) or array("H")  # a set of numbers would take ten times the memory
                watched.ports.put(where, ports)
                if len(ports) < 64 and port not in ports:
                    ports.append(port)
                if len(ports) >= SLOW_PORTS:
                    say("lateral_recon", "T1046", 74, "port_scan", f"This device tried {len(ports)} ports of one local address today without "
                        "an answer", {"unique_dst_ports": len(ports)}, about=dst)
            if f["proto"] == "TCP" and port in ADMIN_PORTS:
                self._admin(say, f, watched, where, port, fresh, failed)
            return out
        if failed:
            if met is None:
                self._dead(say, watched, where, port, ts)
            return out

        if port == 25 and fresh and not rules.learning and len(watched.mail) < 64:
            watched.mail.add(where)
            # Computers hand their mail to one server on another port; a real mail server has done this for days.
            if len(watched.mail) >= SLOW_MAIL and not self._mails(known):
                say("lateral_recon", "T1071.003", 72, "mail_burst", f"This device sent mail directly to {len(watched.mail)} new mail servers "
                    "today and never did so before, as devices that spread spam do", {"mail_servers": len(watched.mail)}, about="25")

        first = rules.network.get(where)
        if fresh and not rules.learning and first is not None:
            if f["proto"] in ("ICMP", "IPV6-ICMP"):
                if first == t and plain_ping(f):
                    self.pings.put((where, device), begun(f))
                elif plain_ping(f):
                    for call in self.firsts.get(device, ()):
                        if call[1] == where and 0 <= call[0] - begun(f) < KNOCK_SEC and self._seldom(call[2]):
                            out.append(self._pinged_found(self._earlier(f, call)))
                            break
            elif self._seldom(f) and 0 <= begun(f) - self.pings.get((where, device), math.inf) < KNOCK_SEC:
                out.append(self._pinged_found(f))
            if first == t:
                out += self._woken(f, where, device)
        if plain_ping(f):
            return out
        contact = watched.contacts.get(where)
        if contact is None:
            settled = self._usual(watched, "out")
            unusual_here = first is not None and first >= LEARN_SEC and t - first < DAY
            # For a settled device an address is news even when others use it.
            if not fresh or rules.learning or not (unusual_here or settled is not None and settled <= SETTLED):
                self._service(say, device, watched, where, port, up, down, begun(f))
                return out
            contact = _Contact(t, begun(f))
        watched.contacts.put(where, contact)
        if t - contact.first > WATCH or rules.network_moved or self._shared(where, device):
            if rules._common(where):  # by now a service in use here
                self._service(say, device, watched, where, port, up, down, begun(f))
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
                out.append(self._called_back(f, called[1]))
            # A mail server calls back the servers whose mail it has put off.
            if port != 25 or not self._mails(known):
                if self._knocked(f, where, device):
                    out.append(self._knocked_found(f))

        start = begun(f)
        visit = not contact.times or start - contact.times[-1] >= VISIT_GAP
        contact.hours |= 1 << max(0, min(int(WATCH // HOUR), int(start // HOUR) - int(contact.begun // HOUR)))
        if visit:
            contact.times.append(start)
            contact.sizes.append(up)
            if len(contact.times) > 32:
                del contact.times[0], contact.sizes[0]
            self._visits(say, watched, contact, provider)
            self._pool(say, watched, where, port, up, start)
        self._upload(say, watched, contact, device, where, dst, port, up, down, ts, provider)
        return out

    def _mails(self, known: Any) -> bool:
        """Whether this device has sent mail directly for days."""
        return any(p == 25 and self.rules.t - since >= DAY for (_, p), since in known.known.items())

    @staticmethod
    def _call(f: dict[str, Any], where: str) -> tuple[float, str, dict[str, Any]]:
        """What a finding needs of a connection."""
        return begun(f), where, {k: f[k] for k in ("src_ip", "dst_ip", "dst_port", "proto", "vlan_zone", "sni", "ja4") if k in f}

    @staticmethod
    def _earlier(f: dict[str, Any], call: tuple[float, str, dict[str, Any]]) -> dict[str, Any]:
        """The connection a finding is about, when this record is only what explains it."""
        return {**f, **call[2], "of": call[2]}

    def _seldom(self, f: dict[str, Any]) -> bool:
        """Whether few devices here use such a connection."""
        return f["proto"] == "TCP" and not self.rules._vouched(self.rules.port_users.get(f["dst_port"]))

    def _asked(self, device: str, f: dict[str, Any]) -> list[dict[str, Any]]:
        """Name lookups to a local device that is no name server. Someone who asks it all the time has a wrong setting."""
        last, start = self.asked.get(device, 0.0), begun(f)
        if f.get("pkts_in"):
            last = math.inf
        elif f.get("pkts_in") == 0 and last != math.inf:
            last = start if start - abs(last) > 600 else -start  # negative: one of several
        self.asked.put(device, last)
        call = next((c for c in self.firsts.get(device, ()) if 0 <= c[0] - last < WAKE_SEC), None)
        return [self._woken_found(self._earlier(f, call))] if call else []

    def _woken(self, f: dict[str, Any], where: str, device: str) -> list[dict[str, Any]]:
        """For a call to an address that is new here."""
        if self.rules.learning:
            return []
        asked = self.asked.get(device, 0.0)
        if asked > 0 and 0 <= begun(f) - asked < WAKE_SEC:
            return [self._woken_found(f)]
        self.firsts.put(device, [*self.firsts.get(device, ())[1 - FIRSTS:], self._call(f, where)])
        return []

    def _pinged_found(self, f: dict[str, Any]) -> dict[str, Any]:
        return self._found(f, "c2_beacon", "T1095", 72, "ping_first", "This device pinged an address nobody here had used, and within a minute "
                           f"opened a connection to it on port {f['dst_port']}, which few others here use", {})

    def _woken_found(self, f: dict[str, Any]) -> dict[str, Any]:
        return self._found(f, "c2_beacon", "T1205", 74, "lookup_wake", "This device is no name server. It got a name lookup, did not answer, "
                            f"and within seconds contacted a new outside address on port {f['dst_port']}, as a sleeping back door does", {})

    def _ping_answers(self, f: dict[str, Any], asked: bool) -> dict[str, Any]:
        """An honest answer to a ping repeats what it was sent (RFC 792), so all answers together are never larger."""
        extra = abs(f["bytes_in"] - f["bytes_out"])
        return self._found(f, "c2_beacon", "T1095", 78, "ping_answers", (
            "An outside address answered this device's pings" if asked else f"{f['dst_ip']} answered pings from this outside address") +
            f" with {extra} bytes more than it was sent. A real answer repeats what was sent, so these pings carry something else", {"extra_bytes": extra})

    def _knocked(self, f: dict[str, Any], where: str, device: str) -> bool:
        if f.get("app_proto") == "bittorrent":
            return False
        key = (where, device)
        knock = self.knocks.get(key)
        if knock is not None and 0 <= begun(f) - knock < KNOCK_SEC:
            return True
        self.calls.put(key, [*self.calls.get(key, ())[-3:], self._call(f, where)])
        return False

    def _called_back(self, f: dict[str, Any], port: int) -> dict[str, Any]:
        return self._found(f, "c2_beacon", "T1571", 80, "connect_back", "An outside address connected to this network, and soon after "
                           f"this device opened a connection back to it on port {f['dst_port']}", {"inbound_port": port})

    def _knocked_found(self, f: dict[str, Any]) -> dict[str, Any]:
        return self._found(f, "c2_beacon", "T1205", 80, "knock_back", "An outside address sent this device something it did not answer, and "
                           f"within a minute the device opened a connection to that address on port {f['dst_port']}, as a sleeping back door "
                           "does", {})

    def _admin(self, say: Callable[..., None], f: dict[str, Any], watched: _Watched, where: str, port: int, fresh: bool,
               failed: bool) -> None:
        """Ways into other local devices, looked for or tried so slowly that no hour stands out."""
        if fresh and len(watched.today["admin"]) < 256:
            watched.today["admin"].add(where)
            n, usual = len(watched.today["admin"]), self._usual(watched, "admin")
            if usual is not None and n >= ADMIN_MIN + ADMIN_TIMES * usual:
                say("lateral_recon", "T1021", 74, "new_admin", f"This device reached for remote administration or file sharing on {n} local "
                    f"addresses today that it had not used before; on its busiest recent day there were {usual}", {
                        "new_addresses": n, "usual": usual}, about="")
        if failed or port not in AUTH_PORTS or f["bytes_out"] > LOGIN_UP or f["bytes_in"] > LOGIN_DOWN or f["age"] > LOGIN_AGE:
            return
        watched.logins += 1
        usual = self._usual(watched, "logins")
        if usual is not None and watched.logins >= LOGINS_MIN + LOGINS_TIMES * usual:
            say("lateral_recon", "T1110", 72, "slow_logins", f"This device made {watched.logins} short connections to login services of "
                f"local devices today, as when passwords are tried slowly; on its busiest recent day there were {usual}", {
                    "connections": watched.logins, "usual": usual}, about=str(port))

    def _dead(self, say: Callable[..., None], watched: _Watched, where: str, port: int, ts: float) -> None:
        """Calls for a control server that is gone, too far apart for calls_dead_address."""
        calls = watched.dead.get(port) or []
        watched.dead.put(port, calls)
        if calls and ts - calls[-1][0] < VISIT_GAP:
            return
        calls.append((ts, where))
        del calls[:-DEAD_CALLS]
        if len(calls) < DEAD_CALLS or len({w for _, w in calls}) > DEAD_ADDRESSES:
            return
        gaps = _gaps(x for x, _ in calls)
        every, timing = _spread(gaps)
        if every >= 600 and timing < 0.35 and max(gaps) < 4 * every:
            say("c2_beacon", "T1071", 66, "calls_dead_address", f"This device has called for the same few addresses about every {every / 60:.0f} "
                "minutes and never got an answer", {"tries": len(calls), "addresses": len({w for _, w in calls}), "interval_sec": round(every)})

    def _service(self, say: Callable[..., None], device: str, watched: _Watched, where: str, port: int, up: int, down: int,
                 begun: float) -> None:
        """Changes in how a device uses a service that is in use here. Malware likes to hide behind one."""
        t = self.rules.t
        if self.rules.network_moved:
            return
        if up > 2 * down and (port < 1024 or port in WEB_PORTS):
            watched.sent += up
            usual = self._usual(watched, "sent")
            if usual is not None and watched.sent >= max(SENT_MIN, SENT_TIMES * usual, 1.2 * watched.sent_checked):
                watched.sent_checked = watched.sent
                most = 0
                if len(self.rules.devices) >= TRANSFER_MIN_DEVICES:  # in an office someone does this every day
                    most = max((day[KINDS.index("sent")] for d in self.devices.values() if d is not watched for day in d.past), default=0)
                if watched.sent <= most:
                    return
                say("exfil_asymmetry", "T1567", 66, "service_upload", f"This device sent {watched.sent / 1e6:.0f} MB to services in use here today; "
                    f"on its busiest recent day it was {usual / 1e6:.0f} MB", {"bytes_out": watched.sent, "usual": usual}, about="")
        size = math.log(max(1, up)) * 4
        for key in ((where, 0, int(size)), (where, 1, int(size + 0.5))):
            calls = watched.habits.get(key)
            if calls is None:
                watched.habits.put(key, array("d", (begun, begun)))
                continue
            watched.habits.put(key, calls)
            since = begun - calls[-1]
            if since < VISIT_GAP / 2:
                continue
            if since > PAUSE:
                calls[0] = math.inf
            calls.append(begun)
            n = len(calls) - 1
            if n < NONSTOP_CALLS:
                continue
            if n > HABIT_CALLS:
                del calls[1]
                n = HABIT_CALLS
            nonstop, span = begun - calls[0] >= DAY, begun - calls[1]
            gaps, every, timing = [], 0.0, math.inf
            if n == HABIT_CALLS and span >= HABIT_SPAN:
                gaps = [b - a for a, b in zip(calls[1:], calls[2:])]  # calls are in order
                every, timing = _spread(gaps)
            regular = every >= VISIT_GAP and timing <= 0.45
            if not regular and not nonstop:
                continue
            regulars = self.regulars.get(where) or {}
            self.regulars.put(where, regulars)
            if device not in regulars and len(regulars) < MANY_USE:
                began = t - (begun - calls[0] if nonstop else span)
                regulars[device] = 0.0 if began < self.regulars_from + LEARN_SEC else t
            # Programs that several devices run call their service like this; so did this one, if it began long ago.
            if len(regulars) > 1 or t - regulars.get(device, 0.0) > WATCH or not regulars[device]:
                continue
            if regular and timing < 0.3 and max(gaps) < 3 * every and min(gaps) > 0.15 * every:
                say("c2_beacon", "T1102", 60, "service_calls", f"This device has begun to call a service in use here about every {every / 60:.0f} "
                    f"minutes in the same way each time. {NEW_PROGRAM}", {"callbacks": n, "interval_sec": round(every), "spread": round(timing, 3)})
            elif begun - calls[0] >= NONSTOP_TELL:
                say("c2_beacon", "T1102", 60, "service_calls", "This device has begun to call a service in use here by day and by night, in the "
                    f"same way each time and never pausing for long. {NEW_PROGRAM}", {"callbacks": n, "hours": round((begun - calls[0]) / HOUR)})

    def _shared(self, where: str, device: str) -> bool:
        users = self.users.get(where) or []
        if device not in users and len(users) < MANY_USE:
            users = [*users, device]
        self.users.put(where, users)
        return len(users) >= MANY_USE

    @staticmethod
    def _usual(watched: _Watched, kind: str) -> int | None:
        """The most new addresses of this kind on one of the last days; None while there are too few days."""
        return watched.usual.get(kind)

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
            del parts[0]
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
                max(map(len, parts[:-cut])) < LONG_LABEL) or not (known := rules.devices.get(device)) or not known.answers:
            return []
        watched = self._watched(device)
        names = watched.zones.get(key) or {}
        watched.zones.put(key, names)
        below = rules._id(".".join(parts[:-cut]))
        names.pop(below, None)
        names[below] = f["ts"]
        while len(names) > DNS_NAMES + 4 or next(iter(names.values())) < f["ts"] - DAY:
            del names[next(iter(names))]
        if len(names) < DNS_NAMES:
            return []
        return [self._found(f, "dga_dns_tunnel", "T1071.004", 74, "dns_volume", f"{len(names)} different long names under {zone}, a domain "
                            "new to this network, within a day", {"dns_query": zone, "different_names": len(names)}, about=zone)]

    @staticmethod
    def _found(f: dict[str, Any], detector: str, mitre: str, score: int, behaviour: str, summary: str,
               evidence: dict[str, Any], about: str | None = None) -> dict[str, Any]:
        """The same shape as FlowRules uses; the same behaviour and subject count as one finding with its."""
        return {"detector": detector, "mitre_id": mitre, "score": score, "summary": summary, **({"of": f["of"]} if "of" in f else {}),
                "evidence": {"behaviour": behaviour, "watched": "days", **evidence},
                "about": f"{f['dst_ip']}|{f['dst_port']}" if about is None else about}

    # State ------------------------------------------------------------------------------------

    def save(self, write: Callable[[Path, str], None]) -> None:
        """Addresses and domains are stored as keyed hashes only, with the key that FlowRules keeps."""
        if self.state_path is None:
            return
        write(self.state_path, with_devices({
            "version": STATE_VERSION, "of": self._of(),
            "zones": [[k, round(first), users] for k, (first, users) in self.zones.items()],
            "users": list(self.users.items()), "spreads": [[*k, v] for k, v in self.spreads.items()],
            "regulars_from": round(self.regulars_from), "name_servers_from": round(self.name_servers_from),
            "name_servers": [[k, round(first), users] for k, (first, users) in self.name_servers.items()],
            "regulars": [[k, *(x for d, v in who.items() for x in (d, round(v)))] for k, who in self.regulars.items()],
        }, ([k, w.day, w.active, {kind: sorted(v) for kind, v in w.today.items()}, list(w.past), [w.logins, w.sent], [
            [c, round(x.first), round(x.since), round(x.begun), [round(v) for v in x.times], [round(v) for v in x.sizes],
             f"{x.hours:x}", x.up, x.down, x.count] for c, x in w.contacts.items()]] for k, w in self.devices.items())))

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
        self.regulars_from = min(number(st.get("regulars_from", now)), now)  # not in the state of 2.0
        self.name_servers_from = min(number(st.get("name_servers_from", now)), now)
        for key, first, users in st.get("name_servers", ()):
            self.name_servers.put(str(key), (min(number(first), now), [str(u) for u in users[:MANY_USE]]))
        for key, *who in st.get("regulars", ()):
            self.regulars.put(str(key), {str(d): min(number(v), now) for d, v in zip(who[:2 * MANY_USE:2], who[1::2], strict=False)})
        for key, day, active, new, past, *totals, contacts in st["devices"]:
            watched = _Watched(int(number(day, today)))
            watched.active = int(number(active))
            for kind, names in watched.today.items():
                names.update(str(v) for v in new.get(kind, ())[:256])
            if totals:  # not in the state of 2.0, whose days say nothing about the kinds added since
                watched.logins, watched.sent = (int(number(v)) for v in totals[0])
            watched.past.extend([*(int(number(v)) for v in counts), *[UNKNOWN] * (len(KINDS) - len(counts))]
                                for counts in past[-HISTORY_DAYS:] if 3 <= len(counts) <= len(KINDS))
            watched.compare()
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
