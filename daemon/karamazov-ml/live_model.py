#!/usr/bin/env python3
"""
Live use of .karamazovml models, and opt-in self-learning on this network's own traffic.

- LiveModel: the active model as the daemons see it. Re-read when the file changes (after a
  rollback or a promotion), verified every time, and kept as it was if the new file fails.
- Calibration: an Isolation Forest score only means something relative to the traffic it was
  fitted on, so each model carries its own flow cut-off, measured on benign traffic it never
  saw. Stored in calibration.json by model SHA-256. A model without one (the factory model)
  uses a conservative fixed cut-off, so it stays quiet rather than guess.
- FlowReservoir: a bounded, uniform sample of feature vectors from flows that no detector
  flagged. Sources are kept as salted hashes, never addresses, and no single source may fill
  more than a small share of it, so one busy or hostile host cannot define "normal".
- self_learn: fit a new Isolation Forest on that sample, keep the active file model (GBDT),
  calibrate on a held-out slice, and promote only through ModelManager's gates: under 5% false
  alarms on held-out benign traffic and at least 80% of planted anomalies caught. The old model
  becomes previous, so false-alarm feedback can still roll it back.

Pure standard library, Python 3.10+.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
from pathlib import Path
import random
import stat
import tempfile
import time
from typing import Any, Callable, Sequence

from train_karamazov_ml import (
    NUM_FEATURES,
    export_karamazovml,
    fit_iforest,
    load_and_verify_karamazovml,
    score_gbdt,
    score_iforest,
    share_with_folder_group,
)

LOGGER = logging.getLogger("karamazov-ml")

CALIBRATION_FILE = "calibration.json"
STATE_FILE = "self-learn.json"
RESERVOIR_FILE = "flow-reservoir.json"
CANDIDATE_FILE = "candidate.karamazovml"

# Used only when a model has no calibration: high enough that an uncalibrated model is quiet.
UNCALIBRATED_FLOW_CUTOFF = 0.78
CALIBRATION_QUANTILE = 0.995
CALIBRATION_MARGIN = 0.01

RESERVOIR_CAPACITY = 4096
RESERVOIR_SOURCE_SHARE = 0.02  # one source may hold at most 2% of the sample
MIN_LEARN_SAMPLES = 2000
MIN_LEARN_SPAN_SEC = 24 * 3600
LEARN_INTERVAL_SEC = 24 * 3600
# Feature positions that carry signal in flow vectors; anomalies are planted there.
INFORMATIVE_FEATURES = (1, 4, 11, 12, 13, 14, 15)
MAX_JSON_BYTES = 16 * 1024 * 1024  # a full sample takes about a tenth of this


def open_plain(path: Path) -> Any:
    """Open a file that another user may have made: only a regular file, never through a link, never waiting."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:  # 0: replaced since
        os.close(fd)
        raise OSError(f"{path} is not a plain file")
    return os.fdopen(fd, "rb")


def _read_json(path: Path) -> dict[str, Any]:
    """What a file of the engine holds, or nothing. Root reads these too, for the status command."""
    try:
        with open_plain(path) as fh:
            raw = fh.read(MAX_JSON_BYTES + 1)
        data = json.loads(raw) if len(raw) <= MAX_JSON_BYTES else None
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _number(value: Any) -> float:
    """A number from a file, or 0 when it is damaged."""
    ok = isinstance(value, (int, float)) and 0 <= value < 1e15
    return float(value) if ok else 0.0


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            share_with_folder_group(fh.fileno(), path.parent)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _clean_vector(vec: Sequence[Any]) -> list[float] | None:
    if len(vec) != NUM_FEATURES:
        return None
    out: list[float] = []
    for v in vec:
        try:
            f = float(v)
        except (TypeError, ValueError, OverflowError):
            return None
        if not math.isfinite(f):
            return None
        out.append(min(1.0, max(0.0, f)))
    return out


# ------------------------------------------------------------------ calibration

def load_calibration(model_dir: Path) -> dict[str, dict[str, float]]:
    data = _read_json(Path(model_dir) / CALIBRATION_FILE)
    return {k: v for k, v in data.items() if isinstance(v, dict)}


def save_calibration(model_dir: Path, sha256_hex: str, flow_cutoff: float, samples: int) -> None:
    data = load_calibration(model_dir)
    data[sha256_hex] = {"flow_cutoff": round(float(flow_cutoff), 6), "samples": int(samples),
                        "calibrated_at": int(time.time())}
    # Keep the newest few entries: active, previous, and a little history.
    newest = sorted(data.items(), key=lambda kv: _number(kv[1].get("calibrated_at")), reverse=True)[:8]
    _atomic_write_text(Path(model_dir) / CALIBRATION_FILE, json.dumps(dict(newest), indent=1, sort_keys=True) + "\n")


def calibrate_flow_cutoff(model: dict, benign: Sequence[Sequence[float]]) -> float:
    """Cut-off just above the 99.5th percentile of scores on benign flows the model never saw."""
    scores = sorted(score_iforest(model, v) for v in benign)
    if not scores:
        raise ValueError("No benign vectors to calibrate on")
    idx = min(len(scores) - 1, max(0, int(math.ceil(CALIBRATION_QUANTILE * len(scores))) - 1))
    return min(1.0, scores[idx] + CALIBRATION_MARGIN)


# ------------------------------------------------------------------ live model

class LiveModel:
    """The active model for scoring; re-verified and reloaded when its file changes."""

    def __init__(
        self,
        model_path: str | os.PathLike[str],
        *,
        check_interval_sec: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.model_path = Path(model_path)
        self.model_dir = self.model_path.parent
        self.check_interval_sec = float(check_interval_sec)
        self._clock = clock
        self._next_check = 0.0
        self._stamp: tuple[int, int] | None = None
        self.model: dict | None = None
        self.flow_cutoff = UNCALIBRATED_FLOW_CUTOFF
        self.calibrated = False

    def _refresh(self) -> None:
        now = self._clock()
        if now < self._next_check:
            return
        self._next_check = now + self.check_interval_sec
        try:
            st = self.model_path.stat()
        except OSError:
            return  # keep what we have; the watchdog reports a missing model
        stamp = (st.st_mtime_ns, st.st_size)
        if stamp == self._stamp:
            return
        try:
            model = load_and_verify_karamazovml(self.model_path)
        except (ValueError, OSError) as exc:
            LOGGER.error("Keeping the current model: %s failed verification (%s)", self.model_path, exc)
            self._stamp = stamp
            return
        self.model = model
        self._stamp = stamp
        entry = load_calibration(self.model_dir).get(model["sha256_hex"], {})
        cutoff = entry.get("flow_cutoff") if isinstance(entry, dict) else None
        if isinstance(cutoff, (int, float)) and 0.0 < float(cutoff) <= 1.0:
            self.flow_cutoff, self.calibrated = float(cutoff), True
        else:
            self.flow_cutoff, self.calibrated = UNCALIBRATED_FLOW_CUTOFF, False
        LOGGER.info("Loaded model %s (flow cut-off %.3f, %s)", model["sha256_hex"][:12], self.flow_cutoff,
                    "calibrated on this network" if self.calibrated else "uncalibrated")

    def flow_score(self, vec: Sequence[float]) -> tuple[float, float] | None:
        """(anomaly score, cut-off for this model), or None without a usable model."""
        self._refresh()
        if self.model is None:
            return None
        return float(score_iforest(self.model, vec)), self.flow_cutoff

    def file_probability(self, vec: Sequence[float]) -> float:
        """GBDT malware probability for the file scanner; 0.0 without a usable model."""
        self._refresh()
        if self.model is None:
            return 0.0
        return float(score_gbdt(self.model, vec))


# ------------------------------------------------------------------ reservoir

class FlowReservoir:
    """Uniform sample of benign flow vectors with a per-source cap, persisted as JSON."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        capacity: int = RESERVOIR_CAPACITY,
        source_share: float = RESERVOIR_SOURCE_SHARE,
        rng: random.Random | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = Path(path)
        self.capacity = max(16, int(capacity))
        self.per_source_max = max(4, int(self.capacity * float(source_share)))
        self._rng = rng or random.Random()
        self._clock = clock
        self.vectors: list[list[float]] = []
        self.sources: list[str] = []
        self.seen = 0
        self.first_ts = 0.0
        self.last_ts = 0.0
        self.salt = os.urandom(16).hex()
        self._per_source: dict[str, int] = {}
        self.dirty = False
        self._load()

    def _load(self) -> None:
        data = _read_json(self.path)
        vecs, srcs = data.get("vectors"), data.get("sources")
        if not (isinstance(vecs, list) and isinstance(srcs, list) and len(vecs) == len(srcs)):
            return
        for v, s in zip(vecs[: self.capacity], srcs[: self.capacity]):
            clean = _clean_vector(v) if isinstance(v, list) else None
            if clean is not None and isinstance(s, str):
                self.vectors.append(clean)
                self.sources.append(s)
                self._per_source[s] = self._per_source.get(s, 0) + 1
        self.seen = max(len(self.vectors), int(_number(data.get("seen"))))
        self.first_ts = _number(data.get("first_ts"))
        self.last_ts = _number(data.get("last_ts"))
        salt = data.get("salt")
        if isinstance(salt, str) and len(salt) == 32 and salt.isascii():
            self.salt = salt

    def _source_key(self, source: str) -> str:
        return hashlib.sha256((self.salt + "|" + str(source)).encode("utf-8")).hexdigest()[:16]

    def add(self, vec: Sequence[float], source: str) -> bool:
        clean = _clean_vector(vec)
        if clean is None:
            return False
        key = self._source_key(source)
        if self._per_source.get(key, 0) >= self.per_source_max:
            return False
        now = self._clock()
        if not self.first_ts:
            self.first_ts = now
        self.last_ts = now
        self.seen += 1
        if len(self.vectors) < self.capacity:
            self.vectors.append(clean)
            self.sources.append(key)
        else:
            slot = self._rng.randrange(self.seen)  # Algorithm R: every flow equally likely to stay
            if slot >= self.capacity:
                return False
            old = self.sources[slot]
            self._per_source[old] -= 1
            if self._per_source[old] <= 0:
                del self._per_source[old]
            self.vectors[slot] = clean
            self.sources[slot] = key
        self._per_source[key] = self._per_source.get(key, 0) + 1
        self.dirty = True
        return True

    def save(self) -> None:
        data = {"vectors": [[round(x, 5) for x in v] for v in self.vectors], "sources": self.sources,
                "seen": self.seen, "first_ts": self.first_ts, "last_ts": self.last_ts, "salt": self.salt}
        _atomic_write_text(self.path, json.dumps(data, separators=(",", ":")))
        self.dirty = False

    def span_sec(self) -> float:
        return max(0.0, self.last_ts - self.first_ts)


# ------------------------------------------------------------------ self-learning

def plant_anomalies(benign: Sequence[Sequence[float]], rng: random.Random, count: int = 200) -> list[list[float]]:
    """Canaries: real benign flows with three informative features pushed to extremes."""
    out: list[list[float]] = []
    for i in range(count):
        v = list(benign[i % len(benign)])
        for idx in rng.sample(INFORMATIVE_FEATURES, 3):
            v[idx] = min(1.0, 0.85 + rng.random() * 0.15)
        out.append(v)
    return out


def _read_state(model_dir: Path) -> dict[str, Any]:
    return _read_json(Path(model_dir) / STATE_FILE)


def self_learn(
    model_dir: str | os.PathLike[str],
    *,
    reservoir_path: str | os.PathLike[str] | None = None,
    now: float | None = None,
    min_samples: int = MIN_LEARN_SAMPLES,
    min_span_sec: float = MIN_LEARN_SPAN_SEC,
    interval_sec: float = LEARN_INTERVAL_SEC,
    seed: int | None = None,
    manager_factory: Callable[[Path], Any] | None = None,
) -> dict[str, Any]:
    """One learning attempt. Returns a status dict and records it in self-learn.json."""
    model_dir = Path(model_dir)
    now = time.time() if now is None else float(now)
    state = _read_state(model_dir)
    last = _number(state.get("last_attempt"))
    if last and 0 <= now - last < interval_sec:  # a clock that was ahead does not stop learning
        return {"status": "not_due", "next_in_sec": int(interval_sec - (now - last)),
                "last": state.get("last_result", {})}

    reservoir = FlowReservoir(reservoir_path or model_dir / RESERVOIR_FILE)
    result: dict[str, Any] = {"samples": len(reservoir.vectors), "span_hours": round(reservoir.span_sec() / 3600, 1)}
    if len(reservoir.vectors) < min_samples or reservoir.span_sec() < min_span_sec:
        # Not an attempt: try again next cycle without waiting a whole interval.
        result.update(status="collecting", needs_samples=int(min_samples),
                      needs_hours=round(min_span_sec / 3600, 1))
        return result

    rng = random.Random(seed if seed is not None else int(now))
    data = [list(v) for v in reservoir.vectors]
    rng.shuffle(data)
    n = len(data)
    train, cal, hold = data[: int(n * 0.7)], data[int(n * 0.7): int(n * 0.85)], data[int(n * 0.85):]

    if manager_factory is None:
        from model_manager import ModelManager  # noqa: PLC0415

        def manager_factory(d: Path) -> Any:
            return ModelManager(model_dir=d)

    manager = manager_factory(model_dir)
    candidate = model_dir / CANDIDATE_FILE
    try:
        active = manager.get_active_model()
        forest = fit_iforest(train, num_trees=32, subsample_size=min(256, len(train)), max_depth=8,
                             seed=rng.randrange(1 << 30))
        gbdt = {"trees": active["gbdt_trees"], "base_score": active["header"]["gbdt_base_score"]}
        export_karamazovml(forest, gbdt, candidate)
        cand_model = load_and_verify_karamazovml(candidate)
        cutoff = calibrate_flow_cutoff(cand_model, cal)
        canaries = plant_anomalies(hold, rng)
        promoted = manager.promote_candidate(
            candidate, shadow_benign_vectors=hold, shadow_malicious_vectors=canaries,
            mode="iforest", score_threshold=cutoff,
        )
        save_calibration(model_dir, promoted["sha256"], cutoff, len(cal))
        result.update(status="promoted", sha256=promoted["sha256"], flow_cutoff=round(cutoff, 4),
                      false_alarm_rate=round(promoted["benign_fp_rate"], 4),
                      anomaly_recall=round(promoted["malicious_recall"], 4))
        LOGGER.info("Self-learning promoted model %s (cut-off %.3f, recall %.2f)",
                    promoted["sha256"][:12], cutoff, promoted["malicious_recall"])
    except ValueError as exc:
        result.update(status="rejected", reason=str(exc)[:200])
        LOGGER.warning("Self-learning kept the current model: %s", exc)
    finally:
        try:
            candidate.unlink()
        except OSError:
            pass
    _atomic_write_text(model_dir / STATE_FILE,
                       json.dumps({"last_attempt": now, "last_result": result}, indent=1, sort_keys=True) + "\n")
    return result


def self_learning_status(model_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """What the UI and health check show: is it collecting, when did it last learn, with what result."""
    model_dir = Path(model_dir)
    state = _read_state(model_dir)
    res = FlowReservoir(model_dir / RESERVOIR_FILE)
    return {"samples": len(res.vectors), "span_hours": round(res.span_sec() / 3600, 1),
            "last_attempt": state.get("last_attempt"), "last_result": state.get("last_result", {})}
