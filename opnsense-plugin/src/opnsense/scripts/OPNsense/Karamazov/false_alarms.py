#!/usr/bin/env python3
"""False-alarm feedback and the automatic model rollback it drives.

The admin marks findings as false alarms on the Threats page. Each mark, and every watchdog
cycle, measures the machine-learning findings per zone since the active model was installed:
how many per minute, and what share the admin marked false. ModelManager.record_window_metrics
decides whether that window breaches its limits and, if so, switches back to the previous model.

Guards against flapping: only findings raised since the active model was installed count, at
least MIN_FALSE_ALARMS marks are needed before the false-alarm share is judged, and after a
rollback nothing is rolled back again for COOLDOWN_SEC.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger("karamazov.false_alarms")

DEFAULT_DB_PATH = Path("/var/db/karamazov/karamazov.db")
DEFAULT_MODEL_DIR = Path("/var/db/karamazov/models")
ML_DETECTOR_PREFIX = "ml_"
# Has its own alert budget and no older version to go back to.
ADAPTIVE_DETECTOR = "ml_adaptive_device"
WINDOW_SEC = 3600
MIN_FALSE_ALARMS = 3
COOLDOWN_SEC = 3600
STATE_FILE = "auto-rollback.json"


def _summary_cache(db_path: Path) -> Path:
    # Same name query_db uses; a mark changes the false-alarm total, so the cache must go.
    return db_path.with_name(db_path.name + ".summary.json")


def mark(db_path: Path, finding_id: int, value: bool = True) -> dict[str, Any]:
    """Set or clear the false-alarm flag on one finding."""
    if not isinstance(finding_id, int) or isinstance(finding_id, bool) or finding_id <= 0:
        return {"ok": False, "error": "Finding id must be a positive integer"}
    if not db_path.is_file():
        return {"ok": False, "error": "No telemetry database yet"}
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(findings);").fetchall()}
        if "false_alarm" not in cols:
            return {"ok": False, "error": "The telemetry database predates false-alarm marks; restart the "
                                          "heuristics engine once to upgrade it"}
        cur = conn.execute("UPDATE findings SET false_alarm = ? WHERE id = ?;", (1 if value else 0, finding_id))
        conn.commit()
        if cur.rowcount == 0:
            return {"ok": False, "error": f"No finding with id {finding_id}"}
    finally:
        conn.close()
    try:
        _summary_cache(db_path).unlink()
    except OSError:
        pass
    return {"ok": True, "id": finding_id, "false_alarm": bool(value)}


def zone_windows(db_path: Path, since_ts: float, now: float) -> list[dict[str, Any]]:
    """Per zone: ML findings since since_ts, how many were marked false, rate per minute and share."""
    if not db_path.is_file():
        return []
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    try:
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(findings);").fetchall()}
        if "false_alarm" not in cols:
            return []
        rows = conn.execute(
            """
            SELECT vlan_zone, COUNT(*), COALESCE(SUM(false_alarm), 0)
            FROM findings
            WHERE ts >= ? AND ts <= ? AND detector LIKE ? ESCAPE '\\' AND detector != ?
            GROUP BY vlan_zone;
            """,
            (float(since_ts), float(now), ML_DETECTOR_PREFIX.replace("_", "\\_") + "%", ADAPTIVE_DETECTOR),
        ).fetchall()
    finally:
        conn.close()
    minutes = max(1.0, (now - since_ts) / 60.0)
    out = []
    for zone, count, false_count in rows:
        count, false_count = int(count), int(false_count)
        out.append({
            "zone": str(zone),
            "ml_findings": count,
            "false_alarms": false_count,
            "alerts_per_min": round(count / minutes, 3),
            "false_alarm_pct": round(100.0 * false_count / count, 2) if count else 0.0,
        })
    return out


def _load_state(model_dir: Path) -> dict[str, Any]:
    try:
        data = json.loads((model_dir / STATE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_state(model_dir: Path, state: dict[str, Any]) -> None:
    path = model_dir / STATE_FILE
    tmp = ""
    try:
        # Runs as root in a folder that a service user can write to: never follow a planted link.
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, path)
    except OSError as exc:
        if tmp:
            Path(tmp).unlink(missing_ok=True)
        LOGGER.error("Could not record the automatic rollback: %s", exc)


def evaluate(
    cfg: dict[str, Any],
    *,
    db_path: Path = DEFAULT_DB_PATH,
    model_dir: Path = DEFAULT_MODEL_DIR,
    now: float | None = None,
    manager_factory: Callable[[Path], Any] | None = None,
) -> dict[str, Any]:
    """Check the ML windows and roll the model back when one breaches the limits."""
    general = cfg.get("general", {}) if isinstance(cfg.get("general"), dict) else {}
    if general.get("mlAutoRollback", True) is not True:
        return {"checked": False, "reason": "automatic rollback is turned off"}
    ts = time.time() if now is None else float(now)
    state = _load_state(model_dir)
    last = float(state.get("last_rollback_ts", 0) or 0)
    if ts - last < COOLDOWN_SEC:
        return {"checked": False, "reason": "a rollback happened in the last hour"}
    try:
        installed = (model_dir / "active.karamazovml").stat().st_mtime
    except OSError:
        installed = 0.0
    since = max(ts - WINDOW_SEC, installed, last)
    windows = zone_windows(db_path, since, ts)
    if not windows:
        return {"checked": True, "rollback": None, "windows": []}

    if manager_factory is None:
        from model_manager import ModelManager  # noqa: PLC0415

        manager_factory = ModelManager
    mgr = manager_factory(model_dir)
    for win in windows:
        # One stray mark must not throw a model away: judge the share only with enough marks.
        fp_pct = win["false_alarm_pct"] if win["false_alarms"] >= MIN_FALSE_ALARMS else 0.0
        if fp_pct == 0.0 and win["alerts_per_min"] <= float(getattr(mgr, "fp_hard_cap_per_min", 50)):
            continue
        event = mgr.record_window_metrics(win["zone"], win["alerts_per_min"], fp_pct)
        if event.get("rollback_triggered"):
            _save_state(model_dir, {"last_rollback_ts": ts, "zone": win["zone"], "reason": event.get("reason", "")})
            LOGGER.warning("Rolled the ML model back after false alarms in zone %s: %s",
                           win["zone"], event.get("reason", ""))
            return {"checked": True, "rollback": event, "windows": windows}
    return {"checked": True, "rollback": None, "windows": windows}
