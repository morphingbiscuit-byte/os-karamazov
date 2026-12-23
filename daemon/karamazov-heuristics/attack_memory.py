"""Remembers how confirmed attacks behaved, so that the same behaviour is told earlier the next time.

A record can only make an alert earlier. It never hides one, it is no evidence of its own, and it never blocks.
The worst a wrong record can do is a few extra alerts a week. It holds no address: only the kind of behaviour,
the port where that matters, and a few rounded sizes or intervals.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any, Iterable, Sequence

DAY = 86400.0
FACTOR = 0.4               # share of the usual evidence that is enough when something behaves like a known attack
MAX_RECORDS, MAX_FORGOTTEN = 256, 1024
RECORD_MEMORY = 180 * DAY  # after the last time it matched
EARLY_MAX, EARLY_WINDOW = 3, 7 * DAY  # new early alerts for one record
# Behaviour -> how far each number may be off, as a power of two. Movement to other local devices is left out: in
# the simulator it caused most of the extra alerts.
TOLERANCE: dict[str, tuple[float, ...]] = {
    "beacon": (0.5, 0.5, 0.5), "lasting_contact": (0.7, 0.7), "calls_dead_address": (0.5,), "dns_volume": (0.5,),
    "upload": (1.0,), "host_sweep": (), "port_scan": (), "repeated_login": (),
}
WITH_PORT = frozenset({"lasting_contact", "calls_dead_address", "host_sweep", "repeated_login"})


def shape(*numbers: float) -> list[float]:
    return [round(math.log2(max(1.0, n)), 2) for n in numbers]


def median(ordered: Sequence[float]) -> float:
    """The middle of sorted values. The statistics module would load fractions and decimal, about 1 MB, for this."""
    half = len(ordered) // 2
    return ordered[half] if len(ordered) % 2 else (ordered[half - 1] + ordered[half]) / 2


def with_devices(state: dict[str, Any], devices: Iterable[list[Any]]) -> str:
    """The state as JSON, with "devices" last. They are written one at a time, which needs much less memory."""
    encode = json.JSONEncoder(separators=(",", ":")).encode
    return encode({**state, "devices": []})[:-2] + ",".join(map(encode, devices)) + "]}"


class AttackMemory:
    def __init__(self) -> None:
        self.records: dict[str, dict[str, Any]] = {}
        self.forgotten: dict[str, None] = {}

    def _match(self, kind: str, port: int, form: list[float]) -> tuple[str, dict[str, Any]] | None:
        for key, r in self.records.items():
            if r["kind"] == kind and (kind not in WITH_PORT or r["port"] == port) and all(
                    abs(a - b) <= far for a, b, far in zip(form, r["shape"], TOLERANCE[kind])):
                return key, r
        return None

    def learn(self, kind: str, port: int, form: Any, ts: float, t: float) -> bool:
        """A confirmed attack. ts: when it happened; t: the learning clock. False when there is nothing new in it."""
        if kind not in TOLERANCE or not isinstance(form, (list, tuple)) or len(form) != len(TOLERANCE[kind]) or not all(
                type(x) in (int, float) and 0 <= x < 64 for x in form):
            return False
        port = port if kind in WITH_PORT else 0
        key = hashlib.blake2b(f"{kind}|{port}|{list(form)}|{ts:.3f}".encode(), digest_size=6).hexdigest()
        if key in self.records or key in self.forgotten:
            return False
        same = self._match(kind, port, list(form))
        if same is not None:
            same[1]["last"] = t
            return False
        if len(self.records) >= MAX_RECORDS:
            del self.records[min(self.records, key=lambda k: self.records[k]["last"])]
        self.records[key] = {"kind": kind, "port": port, "shape": list(form), "ts": ts, "last": t, "early": []}
        return True

    def forget(self, keys: Iterable[str]) -> None:
        """Records that led to a false alarm. They do not come back, although the attack stays confirmed."""
        for key in keys:
            if self.records.pop(key, None) is not None:
                self.forgotten[key] = None
        while len(self.forgotten) > MAX_FORGOTTEN:
            del self.forgotten[next(iter(self.forgotten))]

    def forget_like(self, kind: str, port: int, form: Any, ts: float) -> None:
        """The administrator took back a confirmation, and may confirm it again."""
        if kind in TOLERANCE and isinstance(form, (list, tuple)):
            port = port if kind in WITH_PORT else 0
            for key in [k for k, r in self.records.items()
                        if r["kind"] == kind and r["port"] == port and r["shape"] == list(form) and r["ts"] == ts]:
                del self.records[key]

    def recall(self, kind: str, port: int, form: list[float], who: str, t: float) -> dict[str, Any] | None:
        """Evidence for an early alert, or None. who: device and subject, as repeats of one alert count once."""
        if not self.records:
            return None
        found = self._match(kind, port, form)
        if found is None:
            return None
        key, r = found
        if t - r["last"] >= RECORD_MEMORY:
            del self.records[key]
            return None
        r["early"] = [e for e in r["early"] if t - e[0] < EARLY_WINDOW]
        if who not in (e[1] for e in r["early"]):
            if len(r["early"]) >= EARLY_MAX:
                return None
            r["early"].append([t, who])
        r["last"] = t
        return {"resembles": key, "resembles_ts": r["ts"]}

    # State ------------------------------------------------------------------------------------

    def state(self) -> dict[str, Any]:
        return {"records": [[k, r["kind"], r["port"], r["shape"], r["ts"], round(r["last"]),
                             [[round(t), who] for t, who in r["early"]]] for k, r in self.records.items()],
                "forgotten": list(self.forgotten)}

    def load(self, state: dict[str, Any], t: float) -> None:
        """Raises on damage."""
        for key, kind, port, form, ts, last, early in state["records"][:MAX_RECORDS]:
            if len(form) != len(TOLERANCE[kind]) or not all(math.isfinite(x) and x >= 0 for x in (*form, ts, last)):
                raise ValueError("bad record")
            self.records[str(key)] = {"kind": kind, "port": int(port), "shape": [float(x) for x in form], "ts": float(ts),
                                      "last": min(float(last), t),
                                      "early": [[min(float(a), t), str(b)] for a, b in early[:EARLY_MAX]]}
        self.forgotten = dict.fromkeys(str(k) for k in state["forgotten"][:MAX_FORGOTTEN])
