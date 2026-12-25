#!/usr/bin/env python3
"""Offline and live-compatible self-test and watchdog verifier for Karamazov NGFW."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
from pathlib import Path
import signal
import sqlite3
import sys
import time
from collections.abc import Callable
from typing import Any

_HERE = Path(__file__).resolve()
_REPO_CANDIDATE = _HERE.parents[6] if len(_HERE.parents) > 6 else _HERE.parent
for _candidate in (
    Path("/usr/local/libexec/karamazov"),
    Path("/usr/local/libexec/karamazov/karamazov-ml"),
    Path("/usr/local/libexec/karamazov/karamazov-enforcer"),
    _REPO_CANDIDATE / "daemon" / "karamazov-ml",
    _REPO_CANDIDATE / "daemon" / "karamazov-enforcer",
):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from drop_root import drop_root  # noqa: E402
from model_manager import ModelManager  # noqa: E402
from train_karamazov_ml import load_and_verify_karamazovml  # noqa: E402

LOGGER = logging.getLogger("karamazov-watchdog")

DEFAULT_CONFIG_PATH = Path("/usr/local/etc/karamazov/karamazov.json")
DEFAULT_PROTECTED_NETS_PATH = Path("/usr/local/etc/karamazov/protected-nets.conf")
DEFAULT_CLAMD_CONF_PATH = Path("/usr/local/etc/karamazov/clamd.conf")
DEFAULT_SURICATA_CONF_PATH = Path("/usr/local/etc/suricata/conf.d/karamazov.yaml")
DEFAULT_MODEL_DIR = Path("/var/db/karamazov/models")
DEFAULT_FEEDS_DIR = Path("/var/db/karamazov/feeds")
DEFAULT_DB_PATH = Path("/var/db/karamazov/karamazov.db")
# The watchdog reads the whole database this often, and at every cycle while something is wrong.
DEEP_CHECK_SEC = 3600


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _unreadable(path: Path) -> bool:
    """True when the file may be there, but this user is not allowed to look."""
    try:
        with path.open("rb"):
            return False
    except PermissionError:
        return True
    except OSError:
        return False


def _check_config_files(
    config_path: Path,
    protected_nets_path: Path,
    clamd_conf_path: Path,
    suricata_conf_path: Path,
) -> dict[str, Any]:
    errors: list[str] = []
    details: dict[str, Any] = {}

    if not config_path.is_file():
        errors.append(f"Missing config: {config_path}")
    else:
        try:
            parsed = json.loads(config_path.read_text(encoding="utf-8"))
            if not isinstance(parsed, dict):
                errors.append("karamazov.json root must be object")
            else:
                details["mode"] = parsed.get("general", {}).get("mode", "unknown")
        except (OSError, ValueError, RecursionError) as exc:
            errors.append(f"Invalid karamazov.json: {exc}")

    if not protected_nets_path.is_file():
        errors.append(f"Missing protected-nets.conf: {protected_nets_path}")
    else:
        nets: list[str] = []
        for idx, raw in enumerate(protected_nets_path.read_text(encoding="utf-8").splitlines(), start=1):
            tok = raw.split("#", 1)[0].strip()
            if not tok:
                continue
            try:
                nets.append(str(ipaddress.ip_network(tok, strict=False)))
            except ValueError as exc:
                errors.append(f"Invalid CIDR in protected-nets.conf line {idx}: {exc}")
        if "127.0.0.0/8" not in nets:
            errors.append("protected-nets.conf missing immutable 127.0.0.0/8")
        details["protected_nets_count"] = len(nets)

    if not clamd_conf_path.is_file():
        errors.append(f"Missing clamd.conf: {clamd_conf_path}")
    else:
        clam_txt = clamd_conf_path.read_text(encoding="utf-8")
        # AlertOLE2Macros is the current name; OLE2BlockMacros is the deprecated alias older configs use.
        if "AlertOLE2Macros yes" not in clam_txt and "OLE2BlockMacros yes" not in clam_txt:
            errors.append("clamd.conf missing 'AlertOLE2Macros yes'")
        if "AlertMacros" in clam_txt:
            errors.append("clamd.conf contains forbidden 'AlertMacros'")

    if _unreadable(suricata_conf_path):
        # The watchdog runs without root. The self-test of the web UI reads this file before it gives up root.
        details["not_checked"] = [str(suricata_conf_path)]
    elif not suricata_conf_path.is_file():
        errors.append(f"Missing Suricata override: {suricata_conf_path}")
    else:
        suri_txt = suricata_conf_path.read_text(encoding="utf-8")
        if "eve-log" not in suri_txt:
            errors.append("karamazov.yaml missing eve-log section")

    return {"ok": len(errors) == 0, "errors": errors, "details": details}


def _check_models(model_dir: Path) -> dict[str, Any]:
    errors: list[str] = []
    verified: dict[str, str] = {}
    for fname in ("active.karamazovml", "factory-default.karamazovml"):
        mpath = model_dir / fname
        if not mpath.is_file():
            errors.append(f"Missing ML model: {mpath}")
            continue
        try:
            info = load_and_verify_karamazovml(mpath)
            verified[fname] = str(info["sha256_hex"])
        except Exception as exc:  # noqa: BLE001
            errors.append(f"ML model verification failed for {mpath}: {exc}")
    return {"ok": len(errors) == 0, "errors": errors, "verified_sha256": verified}


def _check_feeds_and_yarc(feeds_dir: Path, scanning: bool = True) -> dict[str, Any]:
    errors: list[str] = []
    yarc_path = feeds_dir / "karamazov-compiled.yarc"
    hashes: dict[str, str] = {}
    if not scanning:
        pass  # nothing reads it
    elif not yarc_path.is_file():
        errors.append(f"Missing compiled YARA bundle: {yarc_path}")
    elif yarc_path.stat().st_size == 0:
        errors.append(f"Empty compiled YARA bundle: {yarc_path}")
    else:
        hashes["karamazov-compiled.yarc"] = _sha256_file(yarc_path)

    meta_path = feeds_dir / "feeds_metadata.json"
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(meta, dict):
                hashes["feeds_metadata.json"] = _sha256_file(meta_path)
        except (OSError, ValueError, RecursionError) as exc:
            errors.append(f"Corrupt feeds_metadata.json: {exc}")

    return {"ok": len(errors) == 0, "errors": errors, "hashes": hashes}


def _scanning_wanted(config_path: Path) -> bool:
    """False when files are not scanned: turned off, or a lite package without the scanner."""
    from karamazovctl import installed_components  # noqa: PLC0415

    if "av" not in installed_components():
        return False
    try:
        general = json.loads(config_path.read_text(encoding="utf-8"))["general"]
        return general.get("enabled") is not False and general.get("modules", {}).get("antivirus", True) is not False
    except (OSError, ValueError, RecursionError, KeyError, TypeError, AttributeError):
        return True


def _findings_wanted(config_path: Path) -> bool:
    """False when the settings switch off the engine that makes the database, so that a missing one is no fault."""
    try:
        general = json.loads(config_path.read_text(encoding="utf-8"))["general"]
        return general.get("enabled") is not False and general.get("modules", {}).get("heuristics", True) is not False
    except (OSError, ValueError, RecursionError, KeyError, TypeError, AttributeError):
        return True


def _check_sqlite_db(db_path: Path, *, wanted: bool = True, deep: bool = True) -> dict[str, Any]:
    """`deep` reads the whole file, up to 250 MB; without it only that the database opens is checked."""
    errors: list[str] = []
    if not db_path.is_file():
        if not wanted:
            return {"ok": True, "errors": [], "details": {"not_checked": "behaviour checks are turned off"}}
        errors.append(f"Missing SQLite DB: {db_path}")
        return {"ok": False, "errors": errors}
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=3.0)
        try:
            if deep:
                row = conn.execute("PRAGMA integrity_check;").fetchone()
                status = row[0] if row else "unknown"
                if status != "ok":
                    errors.append(f"SQLite integrity_check failed: {status}")
            else:
                conn.execute("SELECT MAX(id) FROM findings;").fetchone()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        errors.append(f"SQLite error: {exc}")
    return {"ok": len(errors) == 0, "errors": errors}


def run_self_test(
    config_path: Path = DEFAULT_CONFIG_PATH,
    protected_nets_path: Path = DEFAULT_PROTECTED_NETS_PATH,
    clamd_conf_path: Path = DEFAULT_CLAMD_CONF_PATH,
    suricata_conf_path: Path = DEFAULT_SURICATA_CONF_PATH,
    model_dir: Path = DEFAULT_MODEL_DIR,
    feeds_dir: Path = DEFAULT_FEEDS_DIR,
    db_path: Path = DEFAULT_DB_PATH,
    offline: bool = False,
    config_result: dict[str, Any] | None = None,
    deep: bool = True,
) -> dict[str, Any]:
    """Run integrity verification checks across configs, .karamazovml, .yarc, and SQLite."""
    cfg_res = config_result or _check_config_files(
        config_path=config_path,
        protected_nets_path=protected_nets_path,
        clamd_conf_path=clamd_conf_path,
        suricata_conf_path=suricata_conf_path,
    )
    ml_res = _check_models(model_dir=model_dir)
    feeds_res = _check_feeds_and_yarc(feeds_dir, _scanning_wanted(config_path))
    db_res = _check_sqlite_db(db_path, wanted=_findings_wanted(config_path), deep=deep)

    checks = {
        "config": cfg_res,
        "ml_models": ml_res,
        "yarc_feeds": feeds_res,
        "sqlite": db_res,
    }
    overall_ok = all(bool(section["ok"]) for section in checks.values())
    return {
        "ok": overall_ok,
        "offline": bool(offline),
        "timestamp": time.time(),
        "checks": checks,
    }


def check_memory_estimate(config_path: Path, rss_mb: Callable[[], int | None] | None = None) -> dict[str, Any]:
    """Compare what the daemons really use with the memory estimate, and log when it is exceeded.

    The estimate (general.memoryCapMb) is for sizing; nothing is restarted for going over it.
    """
    try:
        cfg = json.loads(Path(config_path).read_text(encoding="utf-8"))
        budget = int(cfg.get("general", {}).get("memoryCapMb", 4096))
    except (OSError, ValueError, TypeError, AttributeError):
        return {"checked": False}
    if rss_mb is None:
        from health import _karamazov_rss_mb as rss_mb  # noqa: PLC0415
    used = rss_mb()
    if used is None:
        return {"checked": False, "estimate_mb": budget}
    over = used > budget
    if over:
        LOGGER.warning("Karamazov daemons use %d MiB, above the %d MiB memory estimate", used, budget)
    return {"checked": True, "used_mb": used, "estimate_mb": budget, "over_estimate": over}


def check_false_alarms(config_path: Path, db_path: Path, model_dir: Path) -> dict[str, Any]:
    """Each cycle, roll the ML model back if a zone's false alarms or alert rate breach the limits."""
    try:
        cfg = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"checked": False, "reason": "settings unreadable"}
    if not isinstance(cfg, dict):
        return {"checked": False, "reason": "settings unreadable"}
    import false_alarms  # noqa: PLC0415

    try:
        return false_alarms.evaluate(cfg, db_path=Path(db_path), model_dir=Path(model_dir))
    except (OSError, ValueError, sqlite3.Error) as exc:
        LOGGER.error("False-alarm rollback check failed: %s", exc)
        return {"checked": False, "reason": str(exc)}


def check_self_learning(config_path: Path, model_dir: Path) -> dict[str, Any]:
    """When self-learning is on, try at most once a day to fit and promote a model for this network."""
    try:
        cfg = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "off", "reason": "settings unreadable"}
    general = cfg.get("general", cfg) if isinstance(cfg, dict) else {}
    if not isinstance(general, dict) or general.get("mlSelfLearning") is not True:
        return {"status": "off"}
    import live_model  # noqa: PLC0415

    try:
        return live_model.self_learn(Path(model_dir))
    except (OSError, ValueError) as exc:
        LOGGER.error("Self-learning failed: %s", exc)
        return {"status": "error", "reason": str(exc)[:200]}


def run_watchdog_once(
    *,
    config_path: Path = DEFAULT_CONFIG_PATH,
    protected_nets_path: Path = DEFAULT_PROTECTED_NETS_PATH,
    clamd_conf_path: Path = DEFAULT_CLAMD_CONF_PATH,
    suricata_conf_path: Path = DEFAULT_SURICATA_CONF_PATH,
    model_dir: Path = DEFAULT_MODEL_DIR,
    feeds_dir: Path = DEFAULT_FEEDS_DIR,
    db_path: Path = DEFAULT_DB_PATH,
    consecutive_failures: int = 0,
    rollback_threshold: int = 3,
    rss_mb: Callable[[], int | None] | None = None,
    deep: bool = True,
) -> dict[str, Any]:
    """Run one watchdog cycle: verify integrity, log failures, and roll back ML on breach."""
    memory = check_memory_estimate(config_path, rss_mb)
    false_alarm_check = check_false_alarms(config_path, db_path, model_dir)
    self_learning = check_self_learning(config_path, model_dir)
    report = run_self_test(
        config_path=config_path,
        protected_nets_path=protected_nets_path,
        clamd_conf_path=clamd_conf_path,
        suricata_conf_path=suricata_conf_path,
        model_dir=model_dir,
        feeds_dir=feeds_dir,
        db_path=db_path,
        offline=False,
        deep=deep,
    )
    if report["ok"]:
        return {
            "ok": True,
            "consecutive_failures": 0,
            "alert_triggered": False,
            "ml_rollback_triggered": False,
            "memory": memory,
            "false_alarms": false_alarm_check,
            "self_learning": self_learning,
            "report": report,
        }

    failures = int(consecutive_failures) + 1
    failing_sections = [k for k, v in report["checks"].items() if not v.get("ok")]
    LOGGER.critical(
        "Karamazov watchdog self-test failed (%d consecutive): sections=%s",
        failures,
        ",".join(failing_sections),
    )

    ml_rollback_triggered = False
    if not report["checks"]["ml_models"]["ok"]:
        try:
            mgr = ModelManager(model_dir=model_dir)
            mgr.rollback(target="previous")
            ml_rollback_triggered = True
            LOGGER.warning("Watchdog triggered automatic ML model rollback")
        except Exception as exc:  # noqa: BLE001
            LOGGER.error("Watchdog ML rollback failed: %s", exc)

    alert_triggered = failures >= max(1, int(rollback_threshold))
    if alert_triggered:
        LOGGER.critical("Karamazov watchdog reached failure threshold (%d); operator intervention required", failures)

    return {
        "ok": False,
        "consecutive_failures": failures,
        "alert_triggered": alert_triggered,
        "ml_rollback_triggered": ml_rollback_triggered,
        "memory": memory,
        "false_alarms": false_alarm_check,
        "self_learning": self_learning,
        "report": report,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Karamazov NGFW self-test verifier")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    parser.add_argument("--protected-nets", default=str(DEFAULT_PROTECTED_NETS_PATH))
    parser.add_argument("--clamd-conf", default=str(DEFAULT_CLAMD_CONF_PATH))
    parser.add_argument("--suricata-conf", default=str(DEFAULT_SURICATA_CONF_PATH))
    parser.add_argument("--model-dir", default=str(DEFAULT_MODEL_DIR))
    parser.add_argument("--feeds-dir", default=str(DEFAULT_FEEDS_DIR))
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH))
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--interval", type=int, default=60)
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )

    config_result = None
    if not args.watch:
        config_result = _check_config_files(Path(args.config), Path(args.protected_nets),
                                            Path(args.clamd_conf), Path(args.suricata_conf))
    drop_root()

    if args.watch:
        interval = max(10, min(3600, int(args.interval)))
        stop = False

        def _stop(_sig: int, _frame: Any) -> None:
            nonlocal stop
            stop = True

        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)
        consecutive = 0
        next_deep = time.monotonic()
        while not stop:
            deep = consecutive > 0 or time.monotonic() >= next_deep
            if deep:
                next_deep = time.monotonic() + DEEP_CHECK_SEC
            res = run_watchdog_once(
                config_path=Path(args.config),
                protected_nets_path=Path(args.protected_nets),
                clamd_conf_path=Path(args.clamd_conf),
                suricata_conf_path=Path(args.suricata_conf),
                model_dir=Path(args.model_dir),
                feeds_dir=Path(args.feeds_dir),
                db_path=Path(args.db),
                consecutive_failures=consecutive,
                deep=deep,
            )
            consecutive = int(res["consecutive_failures"])
            # In short steps: Python goes back to sleep after a signal, and a stop must not wait for the next cycle.
            wake = time.monotonic() + interval
            while not stop and time.monotonic() < wake:
                time.sleep(0.5)
        return 0

    report = run_self_test(
        config_path=Path(args.config),
        protected_nets_path=Path(args.protected_nets),
        clamd_conf_path=Path(args.clamd_conf),
        suricata_conf_path=Path(args.suricata_conf),
        model_dir=Path(args.model_dir),
        feeds_dir=Path(args.feeds_dir),
        db_path=Path(args.db),
        offline=bool(args.offline),
        config_result=config_result,
    )
    print(json.dumps(report, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
