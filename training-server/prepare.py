#!/usr/bin/env python3
"""Sort the fetched reports into known, open and held back. Runs on your own computer, never on the server.

  prepare.py ARCHIVE OUT      ARCHIVE is your copy of the server's archive folder. Needs numpy.

Known: routers with an invitation. Open: everyone else after 30 days. Held back: new routers, reports whose sums do not
agree and routers whose rows are copies of another's. Nothing is trained on those until someone has looked at them.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import struct
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "daemon" / "karamazov-ml"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import tidy  # noqa: E402
import training_share as ts  # noqa: E402

RECORD = struct.Struct(">IBI16sBI")  # length of the rest, kind, day, router, known, counter; see record() in main.go
WAIT_DAYS = 30
MOST_WRONG = 0.02   # share of rows whose sums do not agree
MOST_COPIED = 0.3   # share of telling rows that another router sent as well
TELLING = 8         # a row with fewer numbers that are not zero looks alike everywhere
ROWS = np.dtype([("flags", "u1"), ("rule", "u1"), ("behaviour", "u1"), ("weight", ">u2"), ("x", "u1", 25), ("z", "u1", 25)])


@dataclass
class Router:
    known: bool = False
    first: int = 1 << 30
    group: int = 0
    counters: set[int] = field(default_factory=set)
    rows: list[np.ndarray] = field(default_factory=list)
    rules: Counter = field(default_factory=Counter)
    why: str = ""


def read(archive: Path) -> tuple[dict[str, Router], int, dict[str, str]]:
    routers: dict[str, Router] = defaultdict(Router)
    gone = tidy.deleted(archive)
    last, sums = 0, {}
    for path in sorted(archive.glob("2*")):
        raw, at = path.read_bytes(), 0
        sums[path.name] = hashlib.sha256(raw).hexdigest()
        while at + RECORD.size <= len(raw):
            size, kind, day, number, known, counter = RECORD.unpack_from(raw, at)
            body, at = raw[at + RECORD.size:at + 4 + size], at + 4 + size
            name = number.hex()
            if at > len(raw) or name in gone:
                continue
            r, last = routers[name], max(last, day)
            r.known |= known == 1
            r.first = min(r.first, day)
            if kind != ts.REPORT or counter in r.counters:
                continue
            head = ts.HEAD.unpack_from(body)
            if head[0] != ts.FORMAT or len(body) != ts.HEAD.size + head[7] * ts.ROW.size + head[8] * ts.COUNT.size:
                raise ValueError(f"{path.name} holds something that the server does not store")
            r.counters.add(counter)
            r.group = head[6]
            r.rows.append(np.frombuffer(body, ROWS, head[7], ts.HEAD.size))
            for i in range(head[8]):
                rule, behaviour, *n = ts.COUNT.unpack_from(body, len(body) - (head[8] - i) * ts.COUNT.size)
                for what, v in zip(("fired", "told", "false", "confirmed", "blocked"), n):
                    r.rules[(rule, behaviour, what)] += v
    return {k: r for k, r in routers.items() if r.rows}, last, sums


def agrees(raw: np.ndarray) -> np.ndarray:
    """Whether the numbers of a row can stand side by side: no more failed connections than connections, and so on."""
    x = raw / ts.STEP
    top = (raw == 255).T  # cut off there, so nothing follows from this number, but from the others it does
    n, ext, local, new, _, fail, share, out, got, busy = range(10)
    count = lambda v: 2.0 ** v - 1  # noqa: E731
    near = 1 / ts.STEP
    ok = np.ones(len(x), bool)
    for small, large in ((ext, n), (local, n), (fail, n), (busy, n), (new, n), (11, fail), (23, busy)):
        ok &= (x[:, small] <= x[:, large] + near) | top[large]
    ok &= (np.abs(x[:, share] - 4 * count(x[:, fail]) / (count(x[:, n]) + 4)) < 0.4) | top[share] | top[fail] | top[n]
    ok &= (np.abs(x[:, 15] - np.maximum(0, x[:, out] - x[:, got])) <= 2 * near) | top[15] | top[out] | top[got]
    ok &= (count(x[:, ext]) + count(x[:, local]) <= 1.15 * count(x[:, n]) + 1) | top[n]
    return ok


def hold_back(routers: dict[str, Router], last: int) -> None:
    owners: dict[bytes, set[str]] = defaultdict(set)
    telling: dict[str, set[bytes]] = {}
    for name, r in routers.items():
        rows = np.concatenate(r.rows)
        good = rows[(rows["x"] > 0).sum(axis=1) >= TELLING]
        telling[name] = {a.tobytes() + b.tobytes() for a, b in zip(good["x"], good["z"])}
        for row in telling[name]:
            owners[row].add(name)
    for name, r in routers.items():
        rows = np.concatenate(r.rows)
        wrong = 1 - agrees(rows["x"].astype(float)).mean()
        copied = sum(len(owners[row]) > 1 for row in telling[name]) / max(1, len(telling[name]))
        if wrong > MOST_WRONG:
            r.why = f"the sums of {wrong:.0%} of its rows do not agree"
        elif copied > MOST_COPIED and len(telling[name]) >= 20:
            r.why = f"{copied:.0%} of its telling rows came from another router too"
        elif not r.known and last - r.first < WAIT_DAYS:
            r.why = f"first seen {last - r.first} days ago"


def table(routers: dict[str, Router], known: bool) -> dict[str, np.ndarray]:
    """What is trained on. Every router has the same total weight, however much it sent."""
    parts: dict[str, list[np.ndarray]] = defaultdict(list)
    for i, r in enumerate(v for v in routers.values() if not v.why and v.known == known):
        rows = np.concatenate(r.rows)
        label = rows["flags"] >> 2 & 3
        # A rule fired and nobody said what it was: unknown. And only you or someone you invited can say "harmless".
        use = (label == ts.NONE) | (label == ts.ATTACK) | (known & (label == ts.FALSE_ALARM))
        rows, label = rows[use], label[use]
        if not len(rows):
            continue
        weight = rows["weight"].astype(float)
        parts["long"].append(rows["flags"] & 1)
        parts["x"].append(rows["x"])
        parts["z"].append(rows["z"])
        parts["attack"].append(label == ts.ATTACK)
        parts["kind"].append(rows["behaviour"])
        parts["weight"].append(weight / weight.sum())
        parts["router"].append(np.full(len(rows), i))
        parts["group"].append(np.full(len(rows), r.group))
    return {k: np.concatenate(v) for k, v in parts.items()}


def main(archive: Path, out: Path) -> dict[str, object]:
    routers, last, sums = read(archive)
    hold_back(routers, last)
    out.mkdir(parents=True, exist_ok=True)
    listed = archive / tidy.SETS  # written first: tidy.py removes these files with the rows they were made of
    sets = {*(listed.read_text().splitlines() if listed.exists() else ()), str(out.resolve())}
    listed.write_text("".join(f"{s}\n" for s in sorted(sets)))
    for name, known in (("known", True), ("open", False)):
        path = out / f"{name}.npz"
        path.unlink(missing_ok=True)
        if data := table(routers, known):
            np.savez_compressed(path, **data)
    # In how many networks, not how often: one router that sends large numbers must not decide this.
    rules, from_known = Counter(), Counter()
    for r in routers.values():
        if not r.why:
            seen = [k for k, v in r.rules.items() if v]
            rules.update(seen)
            from_known.update(seen if r.known else ())
    kinds = sorted({k[:2] for k in rules}, key=lambda k: (-from_known[(*k, "false")], -rules[(*k, "false")], k))
    told = {
        "routers": {"known": sum(r.known and not r.why for r in routers.values()),
                    "open": sum(not r.known and not r.why for r in routers.values()), "held_back": sum(bool(r.why) for r in routers.values())},
        "held_back": {k: r.why for k, r in routers.items() if r.why},
        "rules_in_networks": [{"rule": ts.RULES[a] if a < len(ts.RULES) else "?", "behaviour": ts.BEHAVIOURS[b] if b < len(ts.BEHAVIOURS) else "?",
                   **{w: rules[(a, b, w)] for w in ("fired", "told", "false", "confirmed", "blocked")},
                   "false_at_known": from_known[(a, b, "false")]} for a, b in kinds],
        "learned_from": sums,  # so that a data set can be made again without a router that turned out to be fake
    }
    (out / "summary.json").write_text(json.dumps(told, indent=1) + "\n")
    return told


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    result = main(Path(sys.argv[1]), Path(sys.argv[2]))
    print(json.dumps({k: v for k, v in result.items() if k != "learned_from"}, indent=1))
