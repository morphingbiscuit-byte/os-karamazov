"""Puts findings about one device together, so the administrator reads one incident instead of many alerts,
and decides whether the evidence is good enough to block."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import itertools
import time
from typing import Any, Callable, Iterable

from flow_rules import Capped
from login_rules import TRIES, hunts
from marks import MODEL, Marks, _network, finding_key, size_field, size_of

QUIET_SEC = 86400.0        # an incident closes after a day without anything new
REPEAT_SEC = 7 * 86400.0   # the same finding again within this time only raises its count
REPEAT_WRITE_SEC = 300.0   # how often a raised count is written, to spare flash storage
SIZE_STEP = 1.5            # a repeat this much larger than what is stored is written at once
# A regular contact with a neighbouring address (/24 in IPv4, /64 in IPv6) on the same port is the same story when it
# was told for the same device or for this many others within REPEAT_SEC.
# Large transfers only count for the same device, and only while they do not grow by SIZE_STEP.
CONTACT_STORIES, PLACE_DEVICES = frozenset({"beacon", "lasting_contact", "steady_contact", "transfer"}), 3
# A quiet contact uses up nothing: the device's next finding elsewhere is still news. When many devices follow, that is
# told again at these numbers, because an outbreak looks like a new program at first.
MANY_FOLLOW = frozenset({8, 16, 32, 64})
# What the model says about a device as a whole, without naming a destination that explains it. A busy hour or an outage
# brings it for many devices within a day, so it is told in the same way. The day begins when a device is told and is not
# prolonged, or three noisy devices would hide all others for good; what still goes on after that day is news.
HABITS, HABIT_SEC = frozenset({"connections", "unanswered", "spread"}), 86400.0
LOGIN_PORTS = frozenset({21, 22, 23, 25, 110, 139, 143, 389, 445, 465, 587, 636, 993, 995, 1433, 3306, 3389, 5432, 5555, 5900, 5985, 5986})
# Guessing a password of the router or of a server inside is never a habit, whatever port its login page has.
INSIDE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10")))
CLOCK_SLACK = 3600.0       # events of different sources arrive slightly out of order

# What a finding is based on. Rules and the model read the same connections, so they agree too easily to
# confirm each other; the sources in CONFIRMING know something about the address or the file itself.
SOURCES = {
    "c2_beacon": "traffic", "lateral_recon": "traffic", "exfil_asymmetry": "traffic", "automated_recon": "traffic",
    "ml_adaptive_device": "traffic", "ml_zeroday_flow": "traffic",
    "threat_intel_domain": "threat list", "nrd_nod": "name", "dga_dns_tunnel": "name", "rogue_doh_dot": "name",
    "ja4_anomaly": "fingerprint", "ech_tls_downgrade": "fingerprint", "port_proto_mismatch": "fingerprint",
    "deception_canary": "decoy", "av_verdict": "antivirus", "ids_alert": "signature", "dpi_verdict": "packet inspection",
}
CONFIRMING = frozenset({"threat list", "antivirus", "signature"})
# Some behaviour needs no second opinion, because no ordinary program shows it and a wrong block would cost little.
# None of it depends on what kind of device it is or on what the model learned. See _proven.
OUTSIDE_LOGINS = frozenset({"outside_logins", "guessed_login"})
MADE_UP = "the address may be made up"
CONTROL = frozenset({"beacon", "lasting_contact", "moving_beacon", "knock_back", "connect_back", "ping_first", "lookup_wake"})
FAST_FLOOD = 1000  # unanswered connections in a minute, more than a web page can make a browser open
BLOCK_SCORE = 75   # a short block
SERVICE_PORTS = frozenset({53, 123, 853})


@dataclass(slots=True)
class Incident:
    id: str
    last: float
    behaviours: set[str] = field(default_factory=set)


@dataclass(slots=True)
class Verdict:
    incident: str
    news: str        # "incident", "escalation", "" (recorded, not worth a second notice) or "repeat"
    hold: str        # why this may not block, "" when it may
    row: int = 0     # for a repeat: the finding already stored
    count: int = 1
    write: bool = True
    silence: str = ""  # the false-alarm mark, or what marks taught, that keeps it quiet
    larger: str = ""   # for a repeat: the evidence that grew since the finding was stored


@dataclass(slots=True)
class _Seen:
    last: float
    row: int
    count: int
    written: float
    blocks: bool = False  # it was once good enough to block, so it may block again when the ban ran out
    told: float = 0.0     # when it became a finding of its own
    size: float = 0.0     # as the stored finding says
    acted: bool = False   # a block was asked for
    unsaid: float = 0.0   # a habit of many devices, listed at this time without a notice


def _told_key(f: Any) -> tuple[str, ...]:
    """The start-up summary is not enough: what goes on since then is told once more. A mark covers both."""
    return (*finding_key(f), "since the start") if f.evidence.get("since_start") is True else finding_key(f)


def _inside(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in INSIDE if net.version == addr.version)


def _place(f: Any, own: Callable[[str], bool]) -> tuple[str, str, int] | None:
    """A service has many addresses next to each other: what one does with one of them it will do with the next."""
    ev = f.evidence
    if ev.get("known_attack") is True or "resembles_ts" in ev:
        return None
    if f.detector == MODEL and (ev.get("behaviour") in HABITS or (
            ev.get("behaviour") == "repeated_login" and f.dst_port not in LOGIN_PORTS and (
                f.dst_port in SERVICE_PORTS or not own(f.dst_ip)))):
        return str(ev["behaviour"]), "", 0
    if ev.get("behaviour") not in CONTACT_STORIES:
        return None
    near = _network(f.dst_ip)
    return (str(ev["behaviour"]), near, f.dst_port) if near else None


def _group(f: Any, outside: bool) -> str:
    """Day-one findings, changes that hit the whole network and probes from the internet are each one story."""
    ev = f.evidence
    if ev.get("learning") is True and ev.get("known_attack") is not True:
        return "start-up"
    if ev.get("shared") is True:
        return "shared since the start"  # several devices use it: worth listing, not worth a notice
    if ev.get("behaviour") == "guessed_login":
        return f.dst_ip  # about the device that may have been entered, not one more probe
    # What goes on since the first day is no change, although right after that day most addresses still count as new.
    if ev.get("since_start") is not True and (ev.get("widespread") is True or ev.get("behaviour") == "network_change"):
        return "network change"
    return "internet" if outside else f.src_ip


class Incidents:
    def __init__(
        self,
        is_protected: Callable[[str], bool] = lambda _ip: False,
        known_destination: Callable[[str], bool] = lambda _ip: False,
        is_own: Callable[[str], bool] = _inside,
    ) -> None:
        self.is_protected, self.known_destination, self.is_own = is_protected, known_destination, is_own
        self.open: Capped = Capped(1024)
        self.seen: Capped = Capped(8192)
        self.places: Capped = Capped(2048)      # kind of contact, neighbourhood, port -> {device: (last time, size)}, size -1: not told
        self.pointing: Capped = Capped(4096)    # address -> {kind of evidence: last time}
        self.hunting: Capped = Capped(1024)     # device -> last time it tried remote administration on many outside addresses
        self.marks = Marks()
        self.marked_rows: dict[tuple[str, ...], int] = {}  # marked findings that are still stored
        self.attacks: frozenset[tuple[str, ...]] = frozenset()  # confirmed by the administrator
        self.attackers: frozenset[str] = frozenset()            # their destinations
        self.attacker_places: frozenset[str] = frozenset()      # and what lies next to them
        self.quiet: Capped = Capped(4096)       # findings kept quiet -> the same record as in seen
        self._run = f"{int(time.time()):x}"
        self._n = itertools.count(1)

    def judge(self, f: Any, target: str | None = None, outside: bool = False) -> Verdict:
        """target: the address a block would hit. outside: the finding is about an address on the internet."""
        target = f.dst_ip if target is None else target
        key, told_key = finding_key(f), _told_key(f)
        source, silence = SOURCES.get(f.detector, "other"), None if key in self.attacks else self.marks.covering(f)
        if silence is not None and silence.kind != "mark" and f.dst_ip in self.attackers:
            silence = None  # what others taught about this destination is wrong
        if f.evidence.get("unconfirmed") is not True and (silence is None or source not in CONFIRMING):  # quiet, but still evidence for something else
            self._note(target, source, f)
        if silence is None and not outside:
            self._harm(f)
        if silence is not None:
            old = self.quiet.get(key)
            if old is None:
                before = self.seen.get(told_key)
                row = 0
                if silence.kind == "mark":  # the label in the database is set a moment after the mark
                    row = self.marked_rows.get(key) or (before.row if before is not None and before.told <= silence.since else 0)
                old = _Seen(f.ts, row, before.count if before is not None and row else 0, 0.0)
            v = self._again(self.quiet.put(key, old), f, "marked as a false alarm" if silence.kind == "mark"
                            else "others like it were marked as false alarms")
            v.silence = silence.id
            return v
        old, mark = self.seen.get(told_key), self.marks.get(key)
        again = mark is not None and (old is None or old.told <= mark.ts)
        if again:  # the mark has ended or it outgrew the mark: a finding of its own, told once
            self.seen.pop(told_key, None)
            old = None
            f.evidence["marked_before"] = round(mark.ts)
            f.evidence["shown_again"] = "ended" if f.ts >= mark.ends else "larger"
        if old is not None and 0 < old.unsaid <= f.ts - HABIT_SEC and not self._many(f)[1]:
            self.seen.pop(told_key, None)
            old = None
        if old is not None and -CLOCK_SLACK <= f.ts - old.last < REPEAT_SEC:
            self.seen.move_to_end(told_key)
            self._told_nearby(f)  # it goes on, so it is remembered
            if not old.blocks and not self._hold(f, target):
                if not old.acted:
                    old.written, old.acted = 0.0, True  # act on it now, not at the next write
                if "block_reason" in f.evidence:
                    return self._again(old, f, "")  # decided anew each time: the sign it rests on may end or be marked
                old.blocks = True
            return self._again(old, f, self._never(f, target) if old.blocks else
                               MADE_UP if f.evidence.get("unconfirmed") is True else "needs a second kind of evidence")

        group = _group(f, outside)
        inc = self.open.get(group)
        if inc is None or not -CLOCK_SLACK <= f.ts - inc.last < QUIET_SEC:
            inc = Incident(f"{self._run}-{next(self._n)}", f.ts)
        self.open.put(group, inc)
        behaviour = str(f.evidence.get("behaviour") or f.detector)
        news = "" if f.evidence.get("shared") is True else "incident" if not inc.behaviours else "escalation" if (
            (behaviour not in inc.behaviours or again) and (group == f.src_ip or behaviour == "guessed_login") and f.evidence.get("slow") is not True) else ""
        quiet = self._told_nearby(f, bool(news) and group == f.src_ip) and not again
        if quiet:
            news = ""  # listed, but no notice of its own
        inc.last = max(inc.last, f.ts)
        if not quiet and len(inc.behaviours) < 64:
            inc.behaviours.add(behaviour)
        hold = self._hold(f, target)
        told = max(f.ts, mark.ts + 1.0) if mark is not None and again else f.ts  # after the mark, also for a late event
        self.seen.put(told_key, _Seen(f.ts, 0, 1, f.ts, not hold and "block_reason" not in f.evidence, told, size_of(f), not hold,
                                        f.ts if quiet and not (_place(f, self.is_own) or ("", ""))[1] else 0.0))
        return Verdict(inc.id, news, hold)

    def _told_nearby(self, f: Any, news: bool = False) -> bool:
        """Whether this contact was told for the same device, or for several others, at a neighbouring address.
        news: it is told now, if this says no."""
        place = _place(f, self.is_own)
        if place is None:
            return False
        near, known, told_before = self._many(f)
        mine = near.get(f.src_ip)
        if told_before or known:
            if mine is None:
                near[f.src_ip] = (f.ts, -1.0)
            elif place[1]:
                near[f.src_ip] = (max(f.ts, mine[0]), mine[1])
        elif news and (mine is not None or len(near) < 64):
            near[f.src_ip] = (f.ts, size_of(f))
        if near:
            self.places.put(place, near)
        return known

    def _many(self, f: Any) -> tuple[dict[str, tuple[float, float]], bool, bool]:
        """Devices with the same story, whether one more is no news, and whether this device was told itself."""
        place = _place(f, self.is_own) or ("", "", 0)
        keep = REPEAT_SEC if place[1] else HABIT_SEC
        near = {d: x for d, x in (self.places.get(place) or {}).items() if f.ts - x[0] < keep}
        size, mine, alone = size_of(f), near.get(f.src_ip), place[0] == "transfer"
        told_before = mine is not None and mine[1] >= 0 and not (alone and size > SIZE_STEP * mine[1])
        followed = not alone and sum(x[1] >= 0 for x in near.values()) >= PLACE_DEVICES and not (
            mine is None and len(near) + 1 in MANY_FOLLOW)
        known = (told_before or followed) and place[1] not in self.attacker_places and f.dst_ip not in self.attackers
        return near, known, told_before

    @staticmethod
    def _again(old: _Seen, f: Any, hold: str) -> Verdict:
        old.last = max(old.last, f.ts)
        old.count += 1
        size = size_of(f)
        write = not 0 <= f.ts - old.written < REPEAT_WRITE_SEC or size > SIZE_STEP * old.size > 0
        larger = ""
        if write:
            old.written = f.ts
            if size > old.size > 0:  # the administrator must see how large it is before marking it
                old.size, larger = size, size_field(f)
        return Verdict("", "repeat", hold, old.row, old.count, write, larger=larger)

    def use_marks(self, marks: Marks, rows: dict[tuple[str, ...], int]) -> None:
        """rows: where the marked findings are stored, for those that still are."""
        self.marks, self.marked_rows = marks, rows
        self.quiet.clear()

    def use_attacks(self, findings: list[Any]) -> None:
        self.attacks = frozenset(finding_key(f) for f in findings)
        self.attackers = frozenset(f.dst_ip for f in findings if f.dst_ip)
        self.attacker_places = frozenset(map(_network, self.attackers)) - {""}

    def stored(self, f: Any, row: int, silence: str = "") -> None:
        """Remember where a new finding was written, so repeats can update it."""
        old = self.quiet.get(finding_key(f)) if silence else self.seen.get(_told_key(f))
        if old is not None:
            old.row = row

    def restore(self, rows: Iterable[tuple[Any, ...]]) -> None:
        """(finding, row, count, incident, blocks, outside, target, first seen) of the last days, oldest first."""
        for f, row, count, incident, blocks, outside, target, *told in rows:
            source = SOURCES.get(f.detector, "other")
            # Findings of 1.4 and older were judged by other rules.
            if incident and f.evidence.get("unconfirmed") is not True and not (source in CONFIRMING and self.marks.covering(f)):
                self._note(target, source, f)
                if not outside and not self.marks.covering(f):
                    self._harm(f)
            self.seen.put(_told_key(f), _Seen(f.ts, row, count, 0.0, blocks and "block_reason" not in f.evidence,  # the mode may have changed
                                                told[0] if told else f.ts, size_of(f)))
            if incident:
                group = _group(f, outside)
                inc = self.open.get(group)
                if inc is None or inc.id != incident:
                    inc = self.open.put(group, Incident(incident, f.ts))
                inc.last = max(inc.last, f.ts)
                if self._told_nearby(f, group == f.src_ip):
                    self.seen[_told_key(f)].unsaid = 0.0 if (_place(f, self.is_own) or ("", ""))[1] else told[0] if told else f.ts
                else:
                    inc.behaviours.add(str(f.evidence.get("behaviour") or f.detector))

    # Blocking -----------------------------------------------------------------------------------

    def _note(self, target: str, source: str, f: Any) -> None:
        if not target or f.evidence.get("learning") is True:
            return
        if source == "antivirus" and f.evidence.get("exact") is not True:
            source = "file check"  # a guess from the shape of a file, not a known piece of malware
        self.pointing.put(target, self.pointing.get(target) or {})[source] = f.ts

    def _never(self, f: Any, target: str) -> str:
        """Reasons that hold whatever the evidence is."""
        if not target:
            return "no address to block"
        if f.evidence.get("learning") is True:
            return "still learning this network"
        if f.evidence.get("unconfirmed") is True:
            return MADE_UP
        if f.evidence.get("behaviour") in OUTSIDE_LOGINS and f.evidence.get("since_start") is True:
            return "has done so since the first day"
        if f.evidence.get("widespread") is True or f.evidence.get("behaviour") == "network_change":
            return "seen on many devices at once"
        if self.is_protected(target) or f.dst_port in SERVICE_PORTS:
            return "gateway, name or time server"
        if self.known_destination(target):
            return "address in ordinary use here"
        return ""

    def _hold(self, f: Any, target: str) -> str:
        never = self._never(f, target)
        if never:
            return never
        if SOURCES.get(f.detector) == "decoy" and target == f.src_ip:
            return ""  # nobody has a reason to touch a decoy
        if SOURCES.get(f.detector) == "threat list" and f.evidence.get("source") == "custom":
            return ""  # the administrator listed this domain by hand: an instruction, not a guess
        why = self._proven(f, target)
        if why:
            f.evidence["block_reason"], f.score = why, max(f.score, BLOCK_SCORE)
            return ""
        agree = {s for s, ts in self.pointing.get(target, {}).items() if abs(f.ts - ts) < QUIET_SEC}
        agree.discard("name")  # the lists judge the same server name, so this would count it twice
        return "" if len(agree) > 1 and agree & CONFIRMING else "needs a second kind of evidence"

    def _harm(self, f: Any) -> None:
        """Remember a device that attacks strangers: it tries remote administration all over the internet."""
        ev = f.evidence
        if ev.get("learning") is True or ev.get("widespread") is True or not f.src_ip or not f.dst_ip or self.is_own(f.dst_ip):
            return
        if hunts(f):
            self.hunting.put(f.src_ip, max(f.ts, self.hunting.get(f.src_ip, f.ts)))

    def _proven(self, f: Any, target: str) -> str:
        """Why this behaviour is enough for a block by itself, "" when it is not."""
        ev = f.evidence
        behaviour = ev.get("behaviour")
        if behaviour in OUTSIDE_LOGINS and target == f.src_ip and ev.get("by_this_address", ev.get("connections", TRIES)) >= TRIES:
            return "guesses passwords here"
        if target == f.src_ip and hunts(f):
            return "tries remote administration all over the internet"  # only when blocking own devices is switched on
        if target != f.dst_ip:
            return ""
        if behaviour == "flood" and ev.get("never_answered") is True and ev.get("calls", 0) >= FAST_FLOOD:
            return "target of a flood from here, never answered"
        # Not after a flood: one unanswered burst is too weak a sign against everything else a device does.
        if behaviour in CONTROL and ev.get("since_start") is not True and abs(f.ts - self.hunting.get(f.src_ip, -QUIET_SEC)) < QUIET_SEC:
            return "contact of a device that attacks others"
        return ""
