#!/usr/bin/env python3
"""Read-only parameterized SQLite WAL query helper for OPNsense Karamazov UI & SSE."""

from __future__ import annotations

import argparse
from functools import lru_cache
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import time
from typing import Any

DEFAULT_DB_PATH = Path("/var/db/karamazov/karamazov.db")
DEFAULT_FEEDS_DIR = Path("/var/db/karamazov/feeds")
ETC_DIR = Path(os.environ.get("KARAMAZOV_ETC_DIR") or "/usr/local/etc/karamazov")

MAX_LIMIT = 1000
MAX_OFFSET = 100000
MAX_SQLITE_INT64 = 9223372036854775807
MIN_SQLITE_INT64 = -9223372036854775808
# Rows also change in place: a finding seen again may have been blocked by now.
SUMMARY_CACHE_SEC = 60


def _strip_surrogates(value: Any) -> str:
    """Strip lone UTF-16 surrogates (0xD800..0xDFFF) before SQLite binding or JSON output."""
    if value is None:
        return ""
    s = value if isinstance(value, str) else str(value)
    return s.encode("utf-8", "ignore").decode("utf-8")


def _open_readonly_db(db_path: Path) -> sqlite3.Connection | None:
    if not db_path.is_file():
        return None
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# Leaves out mere hints of the device model. Quotes inside a value are escaped, so no name or address can look like this.
TOLD = """evidence_json NOT LIKE '%"hint":true%'"""
# Actions recorded by stages that block by construction (an inline drop or a pf table entry).
DIRECT_BLOCK_ACTIONS = ("ban", "drop_rst")


def _columns(conn: sqlite3.Connection) -> set[str]:
    return {str(r[1]) for r in conn.execute("PRAGMA table_info(findings);").fetchall()}


def _generation(conn: sqlite3.Connection) -> list[int]:
    """Cheap change key for the findings table: inserts move MAX(id), pruning moves MIN(id).

    Both are primary-key lookups, so checking it costs nothing next to the full-table summary.
    """
    row = conn.execute("SELECT COALESCE(MIN(id), 0), COALESCE(MAX(id), 0) FROM findings;").fetchone()
    return [int(row[0]), int(row[1])] if row else [0, 0]


def _summary_cache_path(db_path: Path) -> Path:
    return db_path.with_name(db_path.name + ".summary.json")


def _read_cache(path: Path, generation: list[int]) -> dict[str, Any] | None:
    try:
        if not 0 <= time.time() - path.stat().st_mtime < SUMMARY_CACHE_SEC:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("generation") != generation:
        return None
    counts = data.get("counts")
    return counts if isinstance(counts, dict) else None


def _write_cache(path: Path, generation: list[int], counts: dict[str, Any]) -> None:
    # On OpenWrt this runs as root in a folder that a service user can write to: never follow a planted link.
    tmp = ""
    try:
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"generation": generation, "counts": counts}, fh)
        os.replace(tmp, path)
    except OSError:
        if tmp:
            Path(tmp).unlink(missing_ok=True)


def query_summary(db_path: Path, feeds_dir: Path) -> dict[str, Any]:
    """Return high-level threat and feed summary counts using parameterized queries.

    The table-wide counts are cached beside the database and reused until a finding is added
    or pruned, for at most a minute, so several open dashboards polling every few seconds do not each rescan history.
    """
    summary: dict[str, Any] = {
        "ok": True,
        "total_findings": 0,
        "high_severity": 0,
        "medium_severity": 0,
        "blocked_actions": 0,
        "failed_blocks": 0,
        "false_alarms": 0,
        "would_block": 0,
        "by_zone": {},
        "top_detectors": [],
        "feeds": query_feeds(feeds_dir),
    }
    conn = _open_readonly_db(db_path)
    if conn is None:
        return summary
    try:
        # One read transaction so the generation, totals and breakdowns share a snapshot.
        conn.execute("BEGIN")
        generation = _generation(conn)
        cache_path = _summary_cache_path(db_path)
        cached = _read_cache(cache_path, generation)
        if cached is not None:
            summary.update(cached)
            summary["cached"] = True
            return summary

        cols = _columns(conn)
        if "enforced" in cols:
            # A block counts once the enforcer acknowledged it. Older rows (enforced = -1) only
            # count when their action was a block by construction.
            blocked_sql = (
                "COALESCE(SUM(CASE WHEN enforced = 1 OR (enforced = -1 AND action IN (?, ?)) "
                "THEN 1 ELSE 0 END), 0)"
            )
            failed_sql = "COALESCE(SUM(CASE WHEN enforced = 0 THEN 1 ELSE 0 END), 0)"
        else:
            blocked_sql = "COALESCE(SUM(CASE WHEN action IN (?, ?) THEN 1 ELSE 0 END), 0)"
            failed_sql = "0"
        told = TOLD if "evidence_json" in cols else "1"
        false_sql = "COALESCE(SUM(false_alarm), 0)" if "false_alarm" in cols else "0"
        row = conn.execute(
            f"""
            SELECT
                COUNT(*) AS total_cnt,
                COALESCE(SUM(CASE WHEN score >= ? THEN 1 ELSE 0 END), 0) AS high_cnt,
                COALESCE(SUM(CASE WHEN score >= ? AND score < ? THEN 1 ELSE 0 END), 0) AS med_cnt,
                {blocked_sql} AS blk_cnt,
                {failed_sql} AS failed_cnt,
                {false_sql} AS false_cnt,
                COALESCE(SUM(CASE WHEN action LIKE 'monitor_would_ban%' THEN 1 ELSE 0 END), 0) AS would_cnt
            FROM findings WHERE action != 'silenced' AND {told};
            """,
            (70, 40, 70, *DIRECT_BLOCK_ACTIONS),
        ).fetchone()
        counts: dict[str, Any] = {}
        if row is not None:
            counts["total_findings"] = int(row["total_cnt"])
            counts["high_severity"] = int(row["high_cnt"])
            counts["medium_severity"] = int(row["med_cnt"])
            counts["blocked_actions"] = int(row["blk_cnt"])
            counts["failed_blocks"] = int(row["failed_cnt"])
            counts["false_alarms"] = int(row["false_cnt"])
            counts["would_block"] = int(row["would_cnt"])

        zone_rows = conn.execute(
            f"SELECT vlan_zone, COUNT(*) AS cnt FROM findings WHERE action != 'silenced' AND {told} GROUP BY vlan_zone ORDER BY cnt DESC LIMIT ?;",
            (20,),
        ).fetchall()
        counts["by_zone"] = {str(r["vlan_zone"]): int(r["cnt"]) for r in zone_rows}

        det_rows = conn.execute(
            f"SELECT detector, COUNT(*) AS cnt FROM findings WHERE action != 'silenced' AND {told} GROUP BY detector ORDER BY cnt DESC LIMIT ?;",
            (10,),
        ).fetchall()
        counts["top_detectors"] = [
            {"detector": str(r["detector"]), "count": int(r["cnt"])} for r in det_rows
        ]
        summary.update(counts)
        _write_cache(cache_path, generation, counts)
        return summary
    finally:
        conn.close()


def _findings_select_columns(conn: sqlite3.Connection) -> str:
    """Build column list safely supporting both migrated and legacy findings schemas."""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(findings);").fetchall()}
    snippet_expr = "evidence_snippet" if "evidence_snippet" in cols else "'' AS evidence_snippet"
    hash_expr = "evidence_hash" if "evidence_hash" in cols else "'' AS evidence_hash"
    false_expr = "false_alarm" if "false_alarm" in cols else "0 AS false_alarm"
    confirmed_expr = "confirmed" if "confirmed" in cols else "0 AS confirmed"
    enforced_expr = "enforced" if "enforced" in cols else "-1 AS enforced"
    new = [name if name in cols else f"{empty} AS {name}"
           for name, empty in (("incident", "''"), ("repeats", "1"), ("last_ts", "0"))]
    return (
        "id, ts, detector, mitre_id, score, src_ip, dst_ip, dst_port, "
        "proto, vlan_zone, sni, ja4, summary, action, evidence_json, "
        f"{snippet_expr}, {hash_expr}, {false_expr}, {confirmed_expr}, {enforced_expr}, {', '.join(new)}"
    )


def _block_held(evidence_json: Any) -> str:
    """Why a finding that scored high enough was not allowed to block, or ""."""
    if "block_held" not in str(evidence_json):
        return ""
    try:
        evidence = json.loads(evidence_json)
        return _strip_surrogates(str(evidence.get("block_held") or ""))[:80]
    except (ValueError, AttributeError):
        return ""


def _shown_again(evidence_json: Any) -> dict[str, Any]:
    """For a finding that came back after a false-alarm mark: when it was marked, and why it is back."""
    if "shown_again" not in str(evidence_json):
        return {}
    try:
        evidence = json.loads(evidence_json)
        return {"marked_before": int(evidence["marked_before"]),
                "shown_again": "ended" if evidence["shown_again"] == "ended" else "larger"}
    except (ValueError, TypeError, KeyError):
        return {}


# Addresses that no block is for. IPv6 on the internet is 2000::/3 only.
_NOT_OUTSIDE = tuple(map(ipaddress.ip_network, (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3")))
_IPV6_OUTSIDE = ipaddress.ip_network("2000::/3")
# Findings whose source is the attacker outside (flow_rules.py, login_rules.py).
_FROM_OUTSIDE = frozenset({"outside_scan", "outside_logins", "guessed_login", "slow_outside_logins", "shared_outside_logins"})


def _networks(words: Any) -> set[Any]:
    out = set()
    for word in words:
        try:
            out.add(ipaddress.ip_network(str(word).strip(), strict=False))
        except ValueError:
            continue
    return out


def _settings(etc: Path) -> dict[str, Any]:
    try:
        data = json.loads((etc / "heuristics.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


@lru_cache(maxsize=8)
def own_networks(etc: Path) -> tuple[frozenset[Any], bool]:
    """What belongs to the owner or is never blocked, from the files the services read, and whether own devices may be blocked."""
    settings = _settings(etc)
    nets: set[Any] = set()
    for name in ("protected-nets.conf", "ips.home"):  # the second one is there on OpenWrt only
        try:
            text = (etc / name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        nets |= _networks(re.split(r"[\s,]+", re.sub(r"#.*", "", text)))
    zones = settings.get("zones")
    for zone in [{"networks": settings.get("own_networks")}, *(zones if isinstance(zones, list) else [])]:
        listed = zone.get("networks") if isinstance(zone, dict) else None
        nets |= _networks(listed if isinstance(listed, list) else [])
    # A wider one means "everything", not a network of one's own.
    return frozenset(n for n in nets if n.prefixlen >= (8 if n.version == 4 else 16)), settings.get("allow_internal_ban") is True


@lru_cache(maxsize=1)
def interface_networks() -> frozenset[Any]:
    """The firewall's own addresses now, and its IPv6 networks. OPNsense writes only fixed addresses into its files."""
    try:
        text = subprocess.run(["/sbin/ifconfig"], capture_output=True, text=True, timeout=5, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return frozenset()
    found = re.findall(r"^\s+inet ([0-9.]+) ", text, re.M)
    found += [f"{ip}/{size}" for ip, size in re.findall(r"^\s+inet6 ([0-9a-f:]+) prefixlen (\d+)", text, re.M)]
    return frozenset(_networks(found))


def _address(raw: Any) -> Any:
    try:
        ip = ipaddress.ip_address(str(raw))
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip  # ::ffff:203.0.113.5


def _within(ip: Any, nets: Any) -> bool:
    return any(ip.version == n.version and ip in n for n in nets)


def block_target(src: Any, dst: Any, behaviour: str = "", etc: Path | None = None) -> str:
    """The address a block for this finding is for, on both platforms: the stranger, whichever side started. "" if nobody can tell."""
    own, inside_too = own_networks(etc or ETC_DIR)
    known = [ip for ip in map(_address, (dst, src)) if ip is not None]
    outside = [ip for ip in known if (not _within(ip, _NOT_OUTSIDE) if ip.version == 4 else ip in _IPV6_OUTSIDE) and not _within(ip, own)]
    if len(outside) == 2:  # one of the two is a device that no zone covers
        outside = [ip for ip in outside if not _within(ip, interface_networks())]
    if len(outside) == 2:
        # Offering nothing is better than offering the owner's own device.
        return str(outside[1]) if behaviour in _FROM_OUTSIDE else ""
    if outside:
        return str(outside[0])
    source = _address(src)
    if inside_too and source is not None and source.is_private and not source.is_loopback:
        return str(source)  # between two devices of the owner: the one that did it
    return ""


def _behaviour(evidence_json: Any) -> str:
    if "behaviour" not in str(evidence_json):
        return ""
    try:
        return str(json.loads(evidence_json).get("behaviour") or "")
    except (ValueError, AttributeError, RecursionError):
        return ""


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    row = dict(row)
    return {
        "id": int(row["id"]),
        "ts": float(row["ts"]),
        "detector": _strip_surrogates(row["detector"]),
        "mitre_id": _strip_surrogates(row["mitre_id"]),
        "score": int(row["score"]),
        "src_ip": _strip_surrogates(row["src_ip"]),
        "dst_ip": _strip_surrogates(row["dst_ip"]),
        "dst_port": int(row["dst_port"]),
        "proto": _strip_surrogates(row["proto"]),
        "vlan_zone": _strip_surrogates(row["vlan_zone"]),
        "sni": _strip_surrogates(row["sni"]),
        "ja4": _strip_surrogates(row["ja4"]),
        "summary": _strip_surrogates(row["summary"]),
        "action": _strip_surrogates(row["action"]),
        "evidence_json": _strip_surrogates(row["evidence_json"]),
        "evidence_snippet": _strip_surrogates(row.get("evidence_snippet", "")),
        "evidence_hash": _strip_surrogates(row.get("evidence_hash", "")),
        "false_alarm": bool(row.get("false_alarm", 0)),
        "confirmed": row.get("confirmed", 0) == 1,
        "enforced": int(row.get("enforced", -1)),
        "incident": _strip_surrogates(row.get("incident", "")),
        "repeats": int(row.get("repeats", 1)),
        "last_ts": max(float(row["ts"]), float(row.get("last_ts", 0))),
        # A later sighting may have been blocked after all; the reason is about the first one.
        "block_held": "" if str(row["action"]).startswith(("kill_ban", "monitor_would_ban"))
        else _block_held(row["evidence_json"]),
        "hint": '"hint":true' in str(row["evidence_json"]),
        "block_target": block_target(row["src_ip"], row["dst_ip"], _behaviour(row["evidence_json"])),
        **_shown_again(row["evidence_json"]),
    }


def _parse_int_arg(raw: Any, default: int) -> int:
    if raw is None or isinstance(raw, bool):
        return default
    if isinstance(raw, int):
        return max(MIN_SQLITE_INT64, min(MAX_SQLITE_INT64, raw))
    s = _strip_surrogates(raw).strip()
    if not s:
        return default
    if len(s) > 32:
        if s[0] in "+-" and s[1:].isdigit():
            return MIN_SQLITE_INT64 if s[0] == "-" else MAX_SQLITE_INT64
        if s.isdigit():
            return MAX_SQLITE_INT64
        return default
    try:
        val = int(s)
    except ValueError:
        return default
    return max(MIN_SQLITE_INT64, min(MAX_SQLITE_INT64, val))


def query_events(
    db_path: Path,
    limit: int | str = 100,
    offset: int | str = 0,
    zone: str = "",
    detector: str = "",
    min_score: int | str = 0,
    search: str = "",
) -> dict[str, Any]:
    """Query findings with strictly parameterized SQL filters.

    Returns max_id, the newest finding id in the table, so a live view can load this page and
    then stream from that id without a gap. With a text search the exact total is skipped (a
    miss would scan history twice); one extra row tells whether a next page exists.
    """
    safe_limit = max(1, min(MAX_LIMIT, _parse_int_arg(limit, 100)))
    safe_offset = max(0, min(MAX_OFFSET, _parse_int_arg(offset, 0)))
    safe_min_score = max(0, min(100, _parse_int_arg(min_score, 0)))
    zone_clean = _strip_surrogates(zone).strip()
    detector_clean = _strip_surrogates(detector).strip()
    search_clean = _strip_surrogates(search).strip()

    conn = _open_readonly_db(db_path)
    if conn is None:
        return {"ok": True, "total": 0, "total_exact": True, "has_more": False, "max_id": 0,
                "limit": safe_limit, "offset": safe_offset, "items": []}

    # Kept quiet by what marks taught: only the "Silenced" list counts these.
    clauses: list[str] = ["action != 'silenced'", "score >= ?"]
    params: list[Any] = [safe_min_score]

    if zone_clean:
        clauses.append("vlan_zone = ?")
        params.append(zone_clean[:32])
    if detector_clean:
        clauses.append("detector = ?")
        params.append(detector_clean[:64])
    if search_clean:
        like_pat = f"%{_escape_like(search_clean[:128])}%"
        clauses.append("(src_ip LIKE ? ESCAPE '\\' OR dst_ip LIKE ? ESCAPE '\\' OR sni LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\')")
        params.extend([like_pat, like_pat, like_pat, like_pat])

    where_sql = " AND ".join(clauses)
    count_sql = "SELECT COUNT(*) AS cnt FROM findings WHERE " + where_sql + ";"

    try:
        # One read transaction so the total and the returned page agree.
        conn.execute("BEGIN")
        select_cols = _findings_select_columns(conn)
        data_sql = (
            "SELECT " + select_cols + " "
            "FROM findings WHERE " + where_sql + " ORDER BY id DESC LIMIT ? OFFSET ?;"
        )
        max_row = conn.execute("SELECT COALESCE(MAX(id), 0) AS m FROM findings;").fetchone()
        max_id = int(max_row["m"]) if max_row else 0
        rows = conn.execute(data_sql, tuple(params + [safe_limit + 1, safe_offset])).fetchall()
        has_more = len(rows) > safe_limit
        rows = rows[:safe_limit]
        if search_clean:
            total: int | None = None
        else:
            total = int(conn.execute(count_sql, tuple(params)).fetchone()["cnt"])
        return {
            "ok": True,
            "total": total,
            "total_exact": total is not None,
            "has_more": has_more,
            "max_id": max_id,
            "limit": safe_limit,
            "offset": safe_offset,
            "items": [_row_to_dict(r) for r in rows],
        }
    finally:
        conn.close()


STREAM_BATCH = 100


def latest_id(db_path: Path) -> int:
    """Newest finding id, or 0 for an empty or missing database (a primary-key lookup)."""
    conn = _open_readonly_db(db_path)
    if conn is None:
        return 0
    try:
        row = conn.execute("SELECT COALESCE(MAX(id), 0) FROM findings;").fetchone()
        return int(row[0]) if row else 0
    except sqlite3.Error:
        return 0
    finally:
        conn.close()


def query_stream_once(db_path: Path, since_id: int = 0, limit: int = 100) -> dict[str, Any]:
    """Return findings newer than since_id ordered ascending."""
    safe_since = min(MAX_SQLITE_INT64, max(0, _parse_int_arg(since_id, 0)))
    safe_limit = max(1, min(MAX_LIMIT, _parse_int_arg(limit, 100)))
    conn = _open_readonly_db(db_path)
    if conn is None:
        return {"ok": True, "last_id": safe_since, "items": []}
    try:
        select_cols = _findings_select_columns(conn)
        rows = conn.execute(
            f"SELECT {select_cols} FROM findings WHERE id > ? AND action != 'silenced' ORDER BY id ASC LIMIT ?;",
            (safe_since, safe_limit),
        ).fetchall()
        items = [_row_to_dict(r) for r in rows]
        last_id = items[-1]["id"] if items else safe_since
        return {"ok": True, "last_id": last_id, "items": items}
    finally:
        conn.close()


FEEDS_MANIFEST_PATH = Path(__file__).resolve().with_name("feeds_manifest.json")
_CATALOG_TEXT_FIELDS = ("id", "name", "license", "homepage", "description", "target")


def feed_catalog(records: dict[str, Any], manifest_path: Path = FEEDS_MANIFEST_PATH) -> list[dict[str, Any]]:
    """Every shipped feed with its licence and how the last update went for it."""
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        feeds = manifest.get("feeds", []) if isinstance(manifest, dict) else []
    except (OSError, ValueError, RecursionError):
        feeds = []
    out: list[dict[str, Any]] = []
    for feed in feeds:
        if not isinstance(feed, dict) or not feed.get("id"):
            continue
        rec = records.get(str(feed["id"]), {}) if isinstance(records, dict) else {}
        rec = rec if isinstance(rec, dict) else {}
        item = {k: _strip_surrogates(feed.get(k, ""))[:300] for k in _CATALOG_TEXT_FIELDS}
        item["enabled"] = feed.get("enabled") is True
        item["opt_in"] = feed.get("opt_in") is True
        item["status"] = _strip_surrogates(rec.get("status", "not_used"))[:32]
        for key in ("entries", "fetched_at", "age_sec"):
            if isinstance(rec.get(key), int):
                item[key] = rec[key]
        if rec.get("error"):
            item["error"] = _strip_surrogates(rec["error"])[:200]
        out.append(item)
    return out


def query_feeds(feeds_dir: Path) -> dict[str, Any]:
    """Read feeds_metadata.json safely, plus the catalogue with licences and per-feed state."""
    meta_path = feeds_dir / "feeds_metadata.json"
    data: dict[str, Any] = {}
    if meta_path.is_file():
        try:
            loaded = json.loads(meta_path.read_text(encoding="utf-8"))
            data = loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError, RecursionError) as exc:
            return {"ok": False, "error": str(exc), "catalog": feed_catalog({})}
    base = {"active_feed_count": 0, "suricata_rule_count": 0, "feeds": {}}
    merged = {"ok": True, **base, **data}
    merged["catalog"] = feed_catalog(merged.get("feeds", {}))
    return merged


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Karamazov NGFW read-only SQLite query helper")
    sub = parser.add_subparsers(dest="command", required=True)

    p_sum = sub.add_parser("summary")
    p_sum.add_argument("--db", default=str(DEFAULT_DB_PATH))
    p_sum.add_argument("--feeds-dir", default=str(DEFAULT_FEEDS_DIR))

    p_ev = sub.add_parser("events")
    p_ev.add_argument("--db", default=str(DEFAULT_DB_PATH))
    p_ev.add_argument("--limit", default="100")
    p_ev.add_argument("--offset", default="0")
    p_ev.add_argument("--zone", default="")
    p_ev.add_argument("--detector", default="")
    p_ev.add_argument("--min-score", default="0")
    p_ev.add_argument("--search", default="")

    p_st = sub.add_parser("stream")
    p_st.add_argument("--db", default=str(DEFAULT_DB_PATH))
    p_st.add_argument("--since-id", default="0")
    p_st.add_argument("--duration", type=int, default=55)

    p_fd = sub.add_parser("feeds")
    p_fd.add_argument("--feeds-dir", default=str(DEFAULT_FEEDS_DIR))

    args = parser.parse_args(argv)

    from drop_root import drop_root  # noqa: PLC0415 - OpenWrt uses the functions above, not this entry point

    drop_root()

    if args.command == "summary":
        print(json.dumps(query_summary(Path(args.db), Path(args.feeds_dir)), sort_keys=True))
        return 0

    if args.command == "events":
        res = query_events(
            db_path=Path(args.db),
            limit=args.limit,
            offset=args.offset,
            zone=args.zone,
            detector=args.detector,
            min_score=args.min_score,
            search=args.search,
        )
        print(json.dumps(res, sort_keys=True))
        return 0

    if args.command == "stream":
        cursor = max(0, _parse_int_arg(args.since_id, 0))
        if cursor == 0:
            # A fresh live view: start at the newest finding instead of replaying all history
            # through the rate-limited stream. Pages load history with the events query.
            cursor = latest_id(Path(args.db))
        deadline = time.monotonic() + max(1, min(60, int(args.duration)))
        # An SSE comment first: EventSource only reports "open" once a byte arrives,
        # so an idle stream would otherwise look stuck on "connecting".
        print(": stream open\n", flush=True)
        next_keepalive = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            batch = query_stream_once(Path(args.db), since_id=cursor, limit=STREAM_BATCH)
            for item in batch["items"]:
                cursor = max(cursor, int(item["id"]))
                print(f"data: {json.dumps(item, separators=(',', ':'))}\n", flush=True)
            if time.monotonic() >= next_keepalive:
                print(": keepalive\n", flush=True)
                next_keepalive = time.monotonic() + 15.0
            if len(batch["items"]) < STREAM_BATCH:
                time.sleep(1.0)  # caught up; a full batch means more is waiting
        return 0

    if args.command == "feeds":
        print(json.dumps(query_feeds(Path(args.feeds_dir)), sort_keys=True))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
