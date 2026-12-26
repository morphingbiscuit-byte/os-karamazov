#!/usr/bin/env python3
"""Train the two models and test them. Runs on your own computer; needs numpy and scikit-learn.

  train.py DATA               DATA is the folder that prepare.py wrote

One model learns from the known routers only, the other from known and open ones. A weak notice may be quieted only when
both call it ordinary, so data from strangers can bring back notices and cannot take one away. The routers of two test
groups are never trained on. This prints what the models noticed there, and "ship" is true only when every test passed.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier

CHECK_GROUPS = (0, 1)
FALSE_SHARE = 0.001  # ordinary rows that may be told
ATTACK_WEIGHT = 0.05
MOST_LOST = 0.10     # of the attack rows of one kind, against the model of the known routers
LEAST_KNOWN, LEAST_ALL, LEAST_ROWS = 10, 30, 20
PARTS = 5            # the open routers are left out in this many parts, one after the other


def load(path: Path) -> dict[str, np.ndarray]:
    if not path.exists():
        return {}
    with np.load(path, allow_pickle=False) as f:
        return {k: f[k] for k in f.files}


def pick(d: dict[str, np.ndarray], which: np.ndarray) -> dict[str, np.ndarray]:
    return {k: v[which] for k, v in d.items()}


def inputs(d: dict[str, np.ndarray]) -> np.ndarray:
    return np.column_stack([d["long"], d["z"]]).astype(np.float32)  # against its own past: works on other networks too


def fit(*parts: dict[str, np.ndarray]) -> HistGradientBoostingClassifier:
    x, y, w = (np.concatenate(v) for v in zip(*((inputs(p), p["attack"], p["weight"]) for p in parts if p)))
    w = w * len(w) / w.sum()
    w = np.where(y, w * ATTACK_WEIGHT * w.sum() / (w * y).sum(), w)
    return HistGradientBoostingClassifier(max_iter=150, learning_rate=0.08, max_leaf_nodes=15, min_samples_leaf=10, random_state=1).fit(
        x, y, sample_weight=w)


def told_rows(model: HistGradientBoostingClassifier, check: dict[str, np.ndarray]) -> np.ndarray:
    """Rows of the check routers that the model tells, at the level that ordinary rows rarely reach."""
    score = model.predict_proba(inputs(check))[:, 1]
    plain = ~check["attack"]
    order = np.argsort(-score[plain])
    passed = np.cumsum(check["weight"][plain][order]) > FALSE_SHARE * check["weight"][plain].sum()
    return score > score[plain][order][np.argmax(passed)]


def kinds(told: np.ndarray, check: dict[str, np.ndarray]) -> dict[int, float]:
    out = {}
    for kind in np.unique(check["kind"][check["attack"]]):
        rows = check["attack"] & (check["kind"] == kind)
        if rows.sum() >= LEAST_ROWS:
            out[int(kind)] = float(told[rows].mean())
    return out


def main(folder: Path) -> dict[str, object]:
    known, strangers = load(folder / "known.npz"), load(folder / "open.npz")
    count = lambda d: len(np.unique(d["router"])) if d else 0  # noqa: E731
    out: dict[str, object] = {"known_routers": count(known), "open_routers": count(strangers), "ship": False, "problems": []}
    problems: list[str] = out["problems"]  # type: ignore[assignment]
    if count(known) < LEAST_KNOWN or count(known) + count(strangers) < LEAST_ALL:
        problems.append(f"too few networks: {LEAST_KNOWN} known and {LEAST_ALL} in all are needed")
    held = np.isin(known["group"], CHECK_GROUPS) if known else np.zeros(0, bool)
    if not known or not known["attack"][held].any() or not known["attack"][~held].any():
        problems.append("the known routers need attacks both in the test groups and outside them")
        return out
    check, train = pick(known, held), pick(known, ~held)
    if strangers:  # a router of a test group stays out, whoever it belongs to
        strangers = pick(strangers, ~np.isin(strangers["group"], CHECK_GROUPS))
    trusted = told_rows(fit(train), check)
    everyone = told_rows(fit(train, strangers), check) if strangers and len(strangers["x"]) else trusted
    either = trusted | everyone
    a, b, c = (kinds(t, check) for t in (trusted, everyone, either))
    plain = ~check["attack"]
    out["noticed"] = {k: {"known": round(a[k], 3), "everyone": round(b[k], 3), "both_must_agree": round(c[k], 3)} for k in c}
    out["ordinary_rows_told"] = round(float(np.average(either[plain], weights=check["weight"][plain])), 5)
    if not c:
        problems.append(f"no attack kind has {LEAST_ROWS} rows in the test groups, so nothing was tested")
    for k in c:
        if b[k] < a[k] - MOST_LOST:
            problems.append(f"the open data hides attack kind {k}: {a[k]:.0%} becomes {b[k]:.0%}")
    untested = sorted({int(k) for k in np.unique(np.concatenate([p["kind"][p["attack"]] for p in (train, check)]))} - set(c))
    if untested:
        problems.append(f"attack kinds {untested} have fewer than {LEAST_ROWS} rows in the test groups, so nobody knows how well they are noticed")
    if strangers and len(strangers["x"]):
        out["without_part"] = []
        for part in range(PARTS):
            rest = pick(strangers, strangers["router"] % PARTS != part)
            if not len(rest["x"]) or len(rest["x"]) == len(strangers["x"]):
                continue
            without = kinds(told_rows(fit(train, rest), check), check)
            worst = max((without[k] - b[k] for k in without), default=0.0)
            out["without_part"].append(round(worst, 3))  # type: ignore[attr-defined]
            if worst > MOST_LOST:
                problems.append(f"without part {part} of the open routers, {worst:.0%} more of one attack kind is noticed: look at them")
    out["ship"] = not problems
    return out


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    print(json.dumps(main(Path(sys.argv[1])), indent=1))
