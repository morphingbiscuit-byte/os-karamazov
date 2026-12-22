"""Puts findings about one device together, so the administrator reads one incident instead of many alerts,
and decides whether the evidence is good enough to block."""

from __future__ import annotations

from dataclasses import dataclass, field
import itertools
import time
from typing import Any, Callable, Iterable

from flow_rules import Capped

QUIET_SEC = 86400.0        # an incident closes after a day without anything new
REPEAT_SEC = 7 * 86400.0   # the same finding again within this time only raises its count
REPEAT_WRITE_SEC = 300.0   # how often a raised count is written, to spare flash storage
MARK_GROWTH = 2            # a false-alarm mark covers up to this many times the addresses or ports of the marked finding
CLOCK_SLACK = 3600.0       # events of different sources arrive slightly out of order

# What a finding is based on. Rules and the model read the same connections, so they agree too easily to
# confirm each other; the sources in CONFIRMING know something about the address or the file itself.
SOURCES = {
    "c2_beacon": "traffic", "lateral_recon": "traffic", "exfil_asymmetry": "traffic", "ai_agent_recon": "traffic",
    "ml_adaptive_device": "traffic", "ml_zeroday_flow": "traffic",
    "threat_intel_domain": "threat list", "nrd_nod": "name", "dga_dns_tunnel": "name", "rogue_doh_dot": "name",
    "ja4_anomaly": "fingerprint", "ech_tls_downgrade": "fingerprint", "port_proto_mismatch": "fingerprint",
    "deception_canary": "decoy", "av_verdict": "antivirus", "ids_alert": "signature", "dpi_verdict": "packet inspection",
}
CONFIRMING = frozenset({"threat list", "antivirus", "signature"})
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


@dataclass(slots=True)
class _Seen:
    last: float
    row: int
    count: int
    written: float
    blocks: bool = False  # it was once good enough to block, so it may block again when the ban ran out


def finding_key(f: Any) -> tuple[str, ...]:
    """What makes two findings the same: rule, device and what it is about."""
    ev = f.evidence
    return (f.detector, f.src_ip, str(ev.get("behaviour") or ""),
            str(ev["about"] if "about" in ev else f"{f.dst_ip}|{f.dst_port}|{f.sni}"))


def reach(f: Any) -> int:
    """How many addresses or ports a scan or a spread has reached, 0 for findings without such a number."""
    return next((n for k in ("new_targets", "unique_hosts", "unique_dst_ports")
                 if type(n := f.evidence.get(k)) is int and n > 0), 0)


def excuses(marked: Iterable[tuple[Any, int]]) -> dict[tuple[str, ...], tuple[int, int]]:
    """(finding, row) marked as false alarms -> what stays quiet, with its row and reach. The widest one counts."""
    out: dict[tuple[str, ...], tuple[int, int]] = {}
    for f, row in marked:
        key = finding_key(f)
        if key not in out or reach(f) >= out[key][1]:
            out[key] = row, reach(f)
    return out


def _group(f: Any, outside: bool) -> str:
    """Day-one findings, changes that hit the whole network and probes from the internet are each one story."""
    ev = f.evidence
    if ev.get("learning") is True:
        return "start-up"
    if ev.get("widespread") is True or ev.get("behaviour") == "network_change":
        return "network change"
    return "internet" if outside else f.src_ip


class Incidents:
    def __init__(
        self,
        is_protected: Callable[[str], bool] = lambda _ip: False,
        known_destination: Callable[[str], bool] = lambda _ip: False,
    ) -> None:
        self.is_protected, self.known_destination = is_protected, known_destination
        self.open: Capped = Capped(1024)
        self.seen: Capped = Capped(8192)
        self.pointing: Capped = Capped(4096)    # address -> {kind of evidence: last time}
        self.excused: dict[tuple[str, ...], tuple[int, int]] = {}  # marked as false alarms -> (row, reach)
        self._run = f"{int(time.time()):x}"
        self._n = itertools.count(1)

    def judge(self, f: Any, target: str | None = None, outside: bool = False) -> Verdict:
        """target: the address a block would hit. outside: the finding is about an address on the internet."""
        target = f.dst_ip if target is None else target
        key = finding_key(f)
        row, reached = self.excused.get(key, (0, 0))
        old = self.seen.get(key)
        grown = key in self.excused and reach(f) > MARK_GROWTH * reached > 0
        if key in self.excused and not grown:
            if old is None or not old.row:
                old = self.seen.put(key, _Seen(f.ts, row, 1, 0.0))
            return self._again(old, f, "marked as a false alarm")
        if grown and old is not None and old.row == row:
            del self.seen[key]  # tell it once more, as a finding of its own
        self._note(target, SOURCES.get(f.detector, "other"), f)
        old = self.seen.get(key)
        if old is not None and -CLOCK_SLACK <= f.ts - old.last < REPEAT_SEC:
            self.seen.move_to_end(key)
            if not old.blocks and not self._hold(f, target):
                old.blocks, old.written = True, 0.0  # act on it now, not at the next write
            return self._again(old, f, self._never(f, target) if old.blocks else "needs a second kind of evidence")

        group = _group(f, outside)
        inc = self.open.get(group)
        if inc is None or not -CLOCK_SLACK <= f.ts - inc.last < QUIET_SEC:
            inc = Incident(f"{self._run}-{next(self._n)}", f.ts)
        self.open.put(group, inc)
        behaviour = str(f.evidence.get("behaviour") or f.detector)
        news = "incident" if not inc.behaviours else "escalation" if (
            (behaviour not in inc.behaviours or grown) and group == f.src_ip and f.evidence.get("slow") is not True) else ""
        inc.last = max(inc.last, f.ts)
        if len(inc.behaviours) < 64:
            inc.behaviours.add(behaviour)
        hold = self._hold(f, target)
        self.seen.put(key, _Seen(f.ts, 0, 1, f.ts, not hold))
        return Verdict(inc.id, news, hold)

    @staticmethod
    def _again(old: _Seen, f: Any, hold: str) -> Verdict:
        old.last = max(old.last, f.ts)
        old.count += 1
        write = not 0 <= f.ts - old.written < REPEAT_WRITE_SEC
        if write:
            old.written = f.ts
        return Verdict("", "repeat", hold, old.row, old.count, write)

    def stored(self, f: Any, row: int) -> None:
        """Remember where a new finding was written, so repeats can update it."""
        old = self.seen.get(finding_key(f))
        if old is not None:
            old.row = row

    def restore(self, rows: Iterable[tuple[Any, int, int, str, bool, bool, str]]) -> None:
        """(finding, row, count, incident, blocks, outside, target) of the last days, oldest first."""
        for f, row, count, incident, blocks, outside, target in rows:
            if incident and finding_key(f) not in self.excused:  # findings of 1.4 and older were judged by other rules
                self._note(target, SOURCES.get(f.detector, "other"), f)
            self.seen.put(finding_key(f), _Seen(f.ts, row, count, 0.0, blocks))  # the mode may have changed
            if incident:
                group = _group(f, outside)
                inc = self.open.get(group)
                if inc is None or inc.id != incident:
                    inc = self.open.put(group, Incident(incident, f.ts))
                inc.last = max(inc.last, f.ts)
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
        agree = {s for s, ts in self.pointing.get(target, {}).items() if abs(f.ts - ts) < QUIET_SEC}
        agree.discard("name")  # the lists judge the same server name, so this would count it twice
        return "" if len(agree) > 1 and agree & CONFIRMING else "needs a second kind of evidence"
