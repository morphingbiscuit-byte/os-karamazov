#!/usr/bin/env python3
"""False-alarm marks, the "Silenced" list, and the automatic model rollback that marks drive.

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
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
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


def _marks_module() -> Any:
    """marks.py of the behaviour engine, which reads what is written here."""
    try:
        import marks  # noqa: PLC0415
    except ImportError:
        here = Path(__file__).resolve()
        for folder in (Path(os.environ.get("KARAMAZOV_LIBEXEC_DIR") or "/usr/local/libexec/karamazov") / "karamazov-heuristics",
                       here.parent.parent / "heuristics",  # OpenWrt
                       *(p / "daemon" / "karamazov-heuristics" for p in here.parents[6:7])):
            if (folder / "marks.py").is_file():
                sys.path.append(str(folder))
                break
        import marks  # noqa: PLC0415
    return marks


def _marks_path(db_path: Path, model_dir: Path | None) -> Path:
    """Beside the models, which survive a reboot also on a router. Without a model folder: beside the database."""
    return (model_dir or db_path.parent) / _marks_module().MARKS_FILE


def _stored(conn: sqlite3.Connection, where: str, params: tuple[Any, ...] = ()) -> list[tuple[int, Any]]:
    """(row, finding) with the fields that marks.py looks at."""
    fields = ("detector", "src_ip", "dst_ip", "dst_port", "sni", "vlan_zone", "summary")
    out = []
    for row, evidence, *rest in conn.execute(f"SELECT id, evidence_json, {', '.join(fields)} FROM findings WHERE {where};", params):
        try:
            data = json.loads(evidence)
        except ValueError:
            data = {}
        out.append((int(row), SimpleNamespace(**dict(zip(fields, rest)), evidence=data if isinstance(data, dict) else {})))
    return out


def _forget_summary(db_path: Path) -> None:
    try:
        _summary_cache(db_path).unlink()
    except OSError:
        pass


def mark(db_path: Path, finding_id: int, value: bool = True, *, model_dir: Path | None = None,
         now: float | None = None) -> dict[str, Any]:
    """Mark one finding as a false alarm, or take the mark back. The answer says what is quiet now, and until when."""
    if not isinstance(finding_id, int) or isinstance(finding_id, bool) or finding_id <= 0:
        return {"ok": False, "error": "Finding id must be a positive integer"}
    if not db_path.is_file():
        return {"ok": False, "error": "No telemetry database yet"}
    ts = time.time() if now is None else float(now)
    out: dict[str, Any] = {"ok": True, "id": finding_id, "false_alarm": bool(value)}
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(findings);").fetchall()}
        if "false_alarm" not in cols:
            return {"ok": False, "error": "The telemetry database predates false-alarm marks; restart the "
                                          "heuristics engine once to upgrade it"}
        found = _stored(conn, "id = ?", (finding_id,))
        if not found:
            return {"ok": False, "error": f"No finding with id {finding_id}"}
        finding = found[0][1]
        kz = _marks_module()
        key = kz.finding_key(finding)

        def change(marks: Any) -> None:
            before = set(marks.learned)
            if value:
                new = marks.add(finding, ts)
                out["silence"] = kz.describe(marks._silence(new))
                out["learned"] = [kz.describe(s) for k, s in marks.learned.items() if k not in before]
            elif key in marks.marks:
                marks.remove(marks.marks[key].id, ts)

        try:
            kz.change(_marks_path(db_path, model_dir), change)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": f"The mark could not be saved: {exc}"}
        # Taking back a mark takes it back for every row about the same thing.
        rows = [finding_id] if value else [finding_id] + [r for r, f in _stored(conn, "false_alarm = 1") if kz.finding_key(f) == key]
        conn.executemany("UPDATE findings SET false_alarm = ? WHERE id = ?;", [(1 if value else 0, r) for r in rows])
        if value and "confirmed" in cols:  # not both; 2 makes the engine forget what it learned from it
            conn.execute("UPDATE findings SET confirmed = 2 WHERE id = ? AND confirmed = 1;", (finding_id,))
        conn.commit()
    finally:
        conn.close()
    _forget_summary(db_path)
    return out


def confirm(db_path: Path, finding_id: int, value: bool = True, *, model_dir: Path | None = None) -> dict[str, Any]:
    """Confirm one finding as a real attack, or take that back. Confirming takes back a false-alarm mark."""
    if value:
        cleared = mark(db_path, finding_id, False, model_dir=model_dir)
        if not cleared["ok"]:
            return cleared
    elif not isinstance(finding_id, int) or isinstance(finding_id, bool) or finding_id <= 0 or not db_path.is_file():
        return {"ok": False, "error": "No such finding"}
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        if "confirmed" not in {str(r[1]) for r in conn.execute("PRAGMA table_info(findings);")}:
            return {"ok": False, "error": "The telemetry database is from an older version; restart the heuristics "
                                          "engine once to upgrade it"}
        new = "1" if value else "2 * (confirmed > 0)"  # 2: taken back
        found = conn.execute(f"UPDATE findings SET confirmed = {new} WHERE id = ?;", (finding_id,)).rowcount
        conn.commit()
    finally:
        conn.close()
    _forget_summary(db_path)
    return {"ok": True, "id": finding_id, "confirmed": bool(value)} if found else {
        "ok": False, "error": f"No finding with id {finding_id}"}


def silenced(db_path: Path, *, model_dir: Path | None = None, now: float | None = None) -> dict[str, Any]:
    """What is kept quiet right now by marks, and by what several marks taught."""
    kz = _marks_module()
    ts = time.time() if now is None else float(now)
    try:
        marks = kz.Marks.load(_marks_path(db_path, model_dir))
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"The false-alarm marks cannot be read: {exc}", "items": []}
    items = [{**kz.describe(s), "hidden": 0, "last_ts": 0.0} for s in marks.in_force(ts)]
    by_id = {i["id"]: i for i in items}
    if items and db_path.is_file():
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            for evidence, repeats, last in conn.execute(
                    "SELECT evidence_json, repeats, last_ts FROM findings WHERE action = 'silenced' ORDER BY id DESC LIMIT 5000;"):
                item = by_id.get(json.loads(evidence).get("silenced_by"))
                if item is not None:
                    item["hidden"] += int(repeats)
                    item["last_ts"] = max(item["last_ts"], float(last))
        except (sqlite3.Error, ValueError, AttributeError) as exc:
            LOGGER.warning("Could not count the silenced findings: %s", exc)
        finally:
            conn.close()
    return {"ok": True, "count": len(items), "items": items}


def unsilence(db_path: Path, silence_id: str, *, model_dir: Path | None = None, now: float | None = None) -> dict[str, Any]:
    """Take back one entry of the "Silenced" list. Works without the finding, which may be gone after a reboot."""
    kz = _marks_module()
    try:
        gone = kz.change(_marks_path(db_path, model_dir),
                         lambda marks: marks.remove(silence_id, time.time() if now is None else float(now)))
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"The change could not be saved: {exc}"}
    if gone is None:
        return {"ok": False, "error": "Nothing is silenced under this id"}
    if gone.kind == "mark" and db_path.is_file():
        conn = sqlite3.connect(str(db_path), timeout=5.0)
        try:
            key = gone.marks[0].key
            conn.executemany("UPDATE findings SET false_alarm = 0 WHERE id = ?;",
                             [(r,) for r, f in _stored(conn, "false_alarm = 1") if kz.finding_key(f) == key])
            conn.commit()
        except sqlite3.Error as exc:  # it is no longer silenced; only the label on the finding stays
            LOGGER.warning("Could not clear the false-alarm label: %s", exc)
        finally:
            conn.close()
        _forget_summary(db_path)
    return {"ok": True, "id": silence_id, "kind": gone.kind}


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
