#!/usr/bin/env python3
"""Dual EVE ingestion, bounded SQLite WAL telemetry store, and HeuristicEngine."""

from __future__ import annotations

import argparse
from collections import deque
import ipaddress
import json
import logging
import os
from pathlib import Path
import select
import signal
import socket
import sqlite3
import sys
import threading
import time
from typing import Any, Callable

from detectors import (
    DETECTOR_GROUPS,
    Finding,
    HeuristicDetectors,
    sanitize_evidence,
    sanitize_telemetry_text,
)
from flow_rules import STATE_FILE as FLOW_RULES_FILE
from incidents import REPEAT_SEC, SOURCES, Incidents
from marks import MARKS_FILE, Marks, change, finding_key
from responder import GraduatedResponder
from sources import normalize_dpid_event
from intel import DomainIntel
from zones import ZoneMap

LOGGER = logging.getLogger("karamazov-heuristics.engine")

DEFAULT_EVE_SOCK = Path("/var/run/karamazov/eve.sock")
DEFAULT_EVE_JSON = Path("/var/log/suricata/eve.json")
# karamazov-dpid connects here and writes one JSON line per policy hit.
DEFAULT_DPI_SOCK = Path("/var/run/karamazov/dpi.sock")
DEFAULT_DB_PATH = Path("/var/db/karamazov/karamazov.db")
DEFAULT_MAX_DB_BYTES = 250 * 1024 * 1024
RESERVOIR_SAVE_INTERVAL_SEC = 600.0
DB_RETRY_SEC = 300.0
FIRST_RULES_SAVE_SEC = 600.0
RULES_SAVE_INTERVAL_SEC = 6 * 3600.0  # flash wear on routers
MARKS_READ_INTERVAL_SEC = 10.0  # one look at the time stamp of a file
SILENCED = "silenced"           # action of a finding that only the "Silenced" list shows
MAX_EVE_LINE_BYTES = 65536
MAX_UNIX_CLIENTS = 16
IDLE_WAIT_SEC = 1.0  # longest sleep while every source is a socket that wakes the engine itself


_decode = json.JSONDecoder().decode


def _consume_buffer_lines(
    buf: bytearray,
    skipping_oversized: bool,
    pending: deque[dict[str, Any]],
    max_line_bytes: int = MAX_EVE_LINE_BYTES,
) -> bool:
    """Parse newline-delimited JSON objects from buf, cleanly skipping oversized lines."""
    start, end = 0, len(buf)
    while start < end:
        newline = buf.find(b"\n", start)
        if newline < 0:
            if skipping_oversized or end - start > max_line_bytes:
                start, skipping_oversized = end, True
            break
        if skipping_oversized:  # the rest of a line that was too long
            skipping_oversized = False
        elif start < newline <= start + max_line_bytes:
            try:
                parsed = _decode(buf[start:newline].decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    pending.append(parsed)
            except (ValueError, RecursionError):
                pass
        start = newline + 1
    del buf[:start]
    return skipping_oversized


def _from_a_stream(event: dict[str, Any]) -> bool:
    return event.get("event_type") != "av"


def _is_stream(state: list[Any]) -> bool:
    """state: what is left of the last line, whether a line is skipped, and what the last event came from, if there was one."""
    return bool(state[0]) and b'"av"' not in state[0] if state[2] is None else state[2]


class UnixEveListener:
    """Non-blocking Unix stream socket listener for Suricata EVE JSON lines."""

    def __init__(
        self,
        sock_path: str | os.PathLike[str] = DEFAULT_EVE_SOCK,
        bind_socket: bool = True,
    ) -> None:
        self.sock_path = Path(sock_path)
        self.bind_socket = bind_socket
        self._server: Any = None
        self._clients: dict[Any, list[Any]] = {}
        self._pending: deque[dict[str, Any]] = deque()
        self._available = False
        self._start()

    def _start(self) -> None:
        if not self.bind_socket:
            self._available = self.sock_path.exists()
            return
        if not self.sock_path.parent.is_dir():
            self._available = False
            return
        try:
            if self.sock_path.exists():
                self.sock_path.unlink()
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(self.sock_path))
            try:
                os.chmod(self.sock_path, 0o660)
            except OSError:
                pass
            srv.listen(MAX_UNIX_CLIENTS)
            srv.setblocking(False)
            self._server = srv
            self._available = True
        except OSError as exc:
            LOGGER.info("Unix EVE socket unavailable (%s); using file tailer", exc)
            self._available = False

    @property
    def available(self) -> bool:
        return self._available

    @property
    def has_active_stream(self) -> bool:
        """Whether somebody is delivering events. The file scanner, which hands over one verdict and leaves, does not count."""
        return any(_is_stream(state) for state in self._clients.values()) or any(map(_from_a_stream, self._pending))

    def filenos(self) -> list[int]:
        """What to watch for new clients and new lines."""
        return [s.fileno() for s in (self._server, *self._clients) if s is not None and s.fileno() >= 0]

    def poll_events(self, max_events: int = 256) -> list[dict[str, Any]]:
        if not self._available or self._server is None:
            return []

        while len(self._clients) < MAX_UNIX_CLIENTS:
            try:
                conn, _ = self._server.accept()
                conn.setblocking(False)
                self._clients[conn] = [bytearray(), False, None]
            except BlockingIOError:
                break
            except OSError:
                break

        closed: list[Any] = []
        for conn, state in list(self._clients.items()):
            buf, skipping_oversized = state[0], bool(state[1])
            while len(self._pending) < max_events:
                try:
                    chunk = conn.recv(32768)
                except BlockingIOError:
                    break
                except OSError:
                    closed.append(conn)
                    break
                if not chunk:
                    closed.append(conn)
                    break
                buf.extend(chunk)
                before = len(self._pending)
                skipping_oversized = _consume_buffer_lines(buf, skipping_oversized, self._pending)
                if len(self._pending) > before:
                    state[2] = _from_a_stream(self._pending[-1])
            state[1] = skipping_oversized

        for conn in closed:
            self._clients.pop(conn, None)
            try:
                conn.close()
            except OSError:
                pass

        events: list[dict[str, Any]] = []
        while self._pending and len(events) < max_events:
            events.append(self._pending.popleft())
        return events

    def close(self) -> None:
        for conn in list(self._clients):
            try:
                conn.close()
            except OSError:
                pass
        self._clients.clear()
        self._pending.clear()
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
        if self.bind_socket and self.sock_path.exists():
            try:
                self.sock_path.unlink()
            except OSError:
                pass
        self._available = False


class RotatingJsonFileTailer:
    """Inode-tracked tailer for rotating/truncated Suricata eve.json files."""

    def __init__(self, file_path: str | os.PathLike[str] = DEFAULT_EVE_JSON) -> None:
        self.file_path = Path(file_path)
        self._fh: Any = None
        self._dev: int = -1
        self._ino: int = -1
        self._offset: int = 0
        self._buf: bytearray = bytearray()
        self._skipping_oversized: bool = False
        self._pending: deque[dict[str, Any]] = deque()

    def _close_handle(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None

    def skip_to_end(self) -> None:
        """Leave out what the file holds now. A file that appears later is read from its start."""
        self.close()
        self._skipping_oversized = False
        try:
            st = os.stat(self.file_path)
        except OSError:
            self._dev = self._ino = -1
            self._offset = 0
            return
        self._dev, self._ino, self._offset = int(st.st_dev), int(st.st_ino), st.st_size

    def _drain_current_handle(self, max_lines: int = 256) -> None:
        if self._fh is None:
            return
        while len(self._pending) < max_lines:
            chunk = self._fh.read(65536)
            if not chunk:
                break
            self._offset += len(chunk)
            self._buf.extend(chunk)
            self._skipping_oversized = _consume_buffer_lines(
                self._buf, self._skipping_oversized, self._pending
            )

    def poll_events(self, max_events: int = 256) -> list[dict[str, Any]]:
        if len(self._pending) >= max_events:
            return self._pop_pending(max_events)

        try:
            st = os.stat(self.file_path)
        except FileNotFoundError:
            if self._fh is not None:  # renamed by the log rotation, and the new file is not there yet
                self._drain_current_handle(max_lines=max_events)
                return self._pop_pending(max_events)
            self._dev = -1
            self._ino = -1
            self._offset = 0
            self._buf.clear()
            self._skipping_oversized = False
            return self._pop_pending(max_events)
        except OSError:
            return self._pop_pending(max_events)

        cur_dev = int(st.st_dev)
        cur_ino = int(st.st_ino)

        if self._fh is None:
            try:
                self._fh = self.file_path.open("rb")
                if self._offset > 0 and (cur_dev, cur_ino) == (self._dev, self._ino):
                    self._fh.seek(self._offset)
                else:
                    self._dev = cur_dev
                    self._ino = cur_ino
                    self._offset = 0
                    self._buf.clear()
                    self._skipping_oversized = False
            except OSError:
                return self._pop_pending(max_events)
        elif (cur_dev, cur_ino) != (self._dev, self._ino):
            # Read the old file to its end before switching.
            self._drain_current_handle(max_lines=max_events)
            if len(self._pending) >= max_events:
                return self._pop_pending(max_events)
            self._close_handle()
            try:
                self._fh = self.file_path.open("rb")
            except OSError:
                self._dev = -1
                self._ino = -1
                self._offset = 0
                self._buf.clear()
                self._skipping_oversized = False
                return self._pop_pending(max_events)
            self._dev = cur_dev
            self._ino = cur_ino
            self._offset = 0
            self._buf.clear()
            self._skipping_oversized = False

        if st.st_size < self._offset:
            # File truncated in-place.
            self._fh.seek(0)
            self._offset = 0
            self._buf.clear()
            self._skipping_oversized = False

        self._drain_current_handle(max_lines=max_events)
        return self._pop_pending(max_events)

    def _pop_pending(self, max_events: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        while self._pending and len(out) < max_events:
            out.append(self._pending.popleft())
        return out

    def close(self) -> None:
        self._close_handle()
        self._pending.clear()
        self._buf.clear()


class DualEveReader:
    """Prefers eve.sock stream and seamlessly falls back to inode-tracked eve.json."""

    def __init__(
        self,
        sock_path: str | os.PathLike[str] = DEFAULT_EVE_SOCK,
        eve_json_path: str | os.PathLike[str] = DEFAULT_EVE_JSON,
        bind_socket: bool = True,
    ) -> None:
        self.listener = UnixEveListener(sock_path=sock_path, bind_socket=bind_socket)
        self.tailer = RotatingJsonFileTailer(file_path=eve_json_path)
        self.tailer.skip_to_end()

    @property
    def active_source(self) -> str:
        if self.listener.has_active_stream:
            return "unix_socket"
        return "file_tail"

    def poll_events(self, max_events: int = 256) -> list[dict[str, Any]]:
        sock_events = self.listener.poll_events(max_events=max_events)
        if self.listener.has_active_stream or any(map(_from_a_stream, sock_events)):
            self.tailer.skip_to_end()  # the same events are in the file; do not read them again when the stream ends
            return sock_events
        return sock_events + self.tailer.poll_events(max_events=max_events - len(sock_events))

    def filenos(self) -> list[int]:
        return self.listener.filenos()

    @property
    def must_poll(self) -> bool:
        """True while events may come from eve.json, which cannot wake anyone up."""
        return not self.listener.has_active_stream and self.tailer.file_path.exists()

    def close(self) -> None:
        self.listener.close()
        self.tailer.close()


class NormalizedListener:
    """A UnixEveListener whose lines are converted (karamazov-dpid telemetry, say)."""

    def __init__(self, listener: UnixEveListener, normalize: Callable[[Any], dict[str, Any] | None]) -> None:
        self.listener = listener
        self.normalize = normalize

    @property
    def has_active_stream(self) -> bool:
        return self.listener.has_active_stream

    def filenos(self) -> list[int]:
        return self.listener.filenos()

    def poll_events(self, max_events: int = 256) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for raw in self.listener.poll_events(max_events=max_events):
            ev = self.normalize(raw)
            if ev is not None:
                out.append(ev)
        return out

    def close(self) -> None:
        self.listener.close()


class CombinedReader:
    """The EVE reader plus extra sources (DPI telemetry), polled in turn so none starves."""

    def __init__(self, primary: DualEveReader, extras: list[Any]) -> None:
        self.primary = primary
        self.extras = list(extras)

    @property
    def active_source(self) -> str:
        names = [self.primary.active_source]
        if any(getattr(x, "has_active_stream", False) for x in self.extras):
            names.append("dpi_socket")
        return "+".join(names)

    def poll_events(self, max_events: int = 256) -> list[dict[str, Any]]:
        share = max(1, max_events // (1 + len(self.extras)))
        events = self.primary.poll_events(max_events=share)
        for extra in self.extras:
            events.extend(extra.poll_events(max_events=share))
        return events

    def filenos(self) -> list[int]:
        return self.primary.filenos() + [fd for extra in self.extras for fd in extra.filenos()]

    @property
    def must_poll(self) -> bool:
        return self.primary.must_poll

    def close(self) -> None:
        self.primary.close()
        for extra in self.extras:
            extra.close()


def wait_for_events(reader: Any, poll_interval: float) -> None:
    """Sleep until a source has something, then `poll_interval` more so that lines arrive in batches.

    An idle engine wakes once a second instead of twenty times.
    """
    fds = reader.filenos() if hasattr(reader, "filenos") else []
    if fds and not reader.must_poll:
        try:
            if not select.select(fds, [], [], IDLE_WAIT_SEC)[0]:
                return
        except (OSError, ValueError):
            pass
    time.sleep(poll_interval)


def build_reader(cfg: dict[str, Any]) -> DualEveReader | CombinedReader:
    """EVE socket/file, plus the DPI daemon's telemetry socket unless dpi_sock is "" in the config."""
    reader = DualEveReader(
        sock_path=str(cfg.get("eve_sock", DEFAULT_EVE_SOCK)),
        eve_json_path=str(cfg.get("eve_json", DEFAULT_EVE_JSON)),
        bind_socket=True,
    )
    dpi_sock = cfg.get("dpi_sock", str(DEFAULT_DPI_SOCK))
    if not dpi_sock:
        return reader
    dpi = NormalizedListener(UnixEveListener(sock_path=str(dpi_sock), bind_socket=True), normalize_dpid_event)
    return CombinedReader(reader, [dpi])


class TelemetryDB:
    """Bounded SQLite WAL findings database with strict telemetry sanitization."""

    def __init__(self, db_path: str | os.PathLike[str] = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=5.0,
            check_same_thread=False,
        )
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                detector TEXT NOT NULL,
                mitre_id TEXT NOT NULL,
                score INTEGER NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER NOT NULL,
                proto TEXT NOT NULL,
                vlan_zone TEXT NOT NULL,
                sni TEXT NOT NULL,
                ja4 TEXT NOT NULL,
                summary TEXT NOT NULL,
                action TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                evidence_snippet TEXT NOT NULL DEFAULT '',
                evidence_hash TEXT NOT NULL DEFAULT ''
            );
            """
        )
        existing_cols = {
            row[1] for row in self._conn.execute("PRAGMA table_info(findings);").fetchall()
        }
        if "evidence_snippet" not in existing_cols:
            self._conn.execute(
                "ALTER TABLE findings ADD COLUMN evidence_snippet TEXT NOT NULL DEFAULT '';"
            )
        if "evidence_hash" not in existing_cols:
            self._conn.execute(
                "ALTER TABLE findings ADD COLUMN evidence_hash TEXT NOT NULL DEFAULT '';"
            )
        # Result of a ban attempt: 1 the enforcer acknowledged it, 0 it was attempted and failed,
        # -1 no ban was attempted (or the row predates this column).
        if "enforced" not in existing_cols:
            self._conn.execute(
                "ALTER TABLE findings ADD COLUMN enforced INTEGER NOT NULL DEFAULT -1;"
            )
        # Set by the admin from the Threats page ("Mark as false alarm"); feeds model rollback.
        if "false_alarm" not in existing_cols:
            self._conn.execute(
                "ALTER TABLE findings ADD COLUMN false_alarm INTEGER NOT NULL DEFAULT 0;"
            )
        # Set by the admin ("Real attack"): 1 confirmed, 2 taken back. A finding is one or the other, never both.
        if "confirmed" not in existing_cols:
            self._conn.execute("ALTER TABLE findings ADD COLUMN confirmed INTEGER NOT NULL DEFAULT 0;")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_confirmed ON findings(id) WHERE confirmed > 0;")
        # 1.5.0: which incident a finding belongs to, how often it was seen, and when last.
        for column, kind in (("incident", "TEXT NOT NULL DEFAULT ''"), ("repeats", "INTEGER NOT NULL DEFAULT 1"),
                             ("last_ts", "REAL NOT NULL DEFAULT 0")):
            if column not in existing_cols:
                self._conn.execute(f"ALTER TABLE findings ADD COLUMN {column} {kind};")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_marked ON findings(id) WHERE false_alarm = 1;")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_ts ON findings(ts);")
        # Threat-page filters and dashboard group-bys read these; without them each is a full scan.
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_zone ON findings(vlan_zone, id);")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_detector ON findings(detector, id);")
        self._conn.commit()

    def _total_db_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.db_path}{suffix}")
            if p.exists():
                try:
                    total += p.stat().st_size
                except OSError:
                    pass
        return total

    def insert_finding(self, finding: Finding, action: str = "alert", enforced: bool | None = None,
                       incident: str = "") -> int:
        """Insert a sanitized Finding using parameterized SQL.

        enforced is the outcome of a ban attempt (True acknowledged, False failed); None when
        the decision did not try to ban.
        """
        clean_evidence = sanitize_evidence(finding.evidence)
        evidence_json = json.dumps(clean_evidence, separators=(",", ":"), ensure_ascii=True)
        row = (
            float(finding.ts),
            sanitize_telemetry_text(finding.detector, max_len=64),
            sanitize_telemetry_text(finding.mitre_id, max_len=32),
            int(max(0, min(100, finding.score))),
            sanitize_telemetry_text(finding.src_ip, max_len=64),
            sanitize_telemetry_text(finding.dst_ip, max_len=64),
            int(max(0, min(65535, finding.dst_port))),
            sanitize_telemetry_text(finding.proto, max_len=16),
            sanitize_telemetry_text(finding.vlan_zone, max_len=32),
            sanitize_telemetry_text(finding.sni, max_len=256),
            sanitize_telemetry_text(finding.ja4, max_len=128),
            sanitize_telemetry_text(finding.summary, max_len=256),
            sanitize_telemetry_text(action, max_len=32),
            evidence_json,
            sanitize_telemetry_text(finding.evidence_snippet, max_len=256),
            sanitize_telemetry_text(finding.evidence_hash, max_len=64),
            -1 if enforced is None else (1 if enforced else 0),
            sanitize_telemetry_text(incident, max_len=32),
            float(finding.ts),
        )
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO findings (
                    ts, detector, mitre_id, score, src_ip, dst_ip, dst_port,
                    proto, vlan_zone, sni, ja4, summary, action, evidence_json,
                    evidence_snippet, evidence_hash, enforced, incident, last_ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                row,
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def update_repeat(self, row_id: int, count: int, last_ts: float, action: str = "",
                      enforced: bool | None = None, larger: Finding | None = None, field: str = "") -> bool:
        """Record that a stored finding was seen again; False when it was deleted meanwhile.

        larger: the finding as it is now, when the number in field grew."""
        with self._lock:
            if larger is not None and (row := self._conn.execute(
                    "SELECT evidence_json FROM findings WHERE id = ?;", (int(row_id),)).fetchone()):
                evidence = json.loads(row[0])
                evidence[field] = larger.evidence[field]
                self._conn.execute(
                    "UPDATE findings SET summary = ?, score = MAX(score, ?), evidence_json = ? WHERE id = ?;",
                    (larger.summary, larger.score, json.dumps(evidence, separators=(",", ":")), int(row_id)))
            cur = self._conn.execute("UPDATE findings SET repeats = MAX(repeats, ?), last_ts = MAX(last_ts, ?) WHERE id = ?;",
                               (int(count), float(last_ts), int(row_id)))
            if action:
                self._conn.execute("UPDATE findings SET action = ?, enforced = ? WHERE id = ?;",
                                   (sanitize_telemetry_text(action, max_len=32), -1 if enforced is None else int(enforced), int(row_id)))
            self._conn.commit()
            return cur.rowcount > 0

    def _findings(self, where: str, params: tuple[Any, ...], limit: int, when: str = "MAX(ts, last_ts)"
                  ) -> list[tuple[Finding, int, int, str, str, float]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT detector, mitre_id, score, src_ip, dst_ip, dst_port, proto, vlan_zone, sni, ja4, summary, "
                f"{when}, evidence_json, id, repeats, incident, action, ts FROM findings "
                f"WHERE {where} ORDER BY id DESC LIMIT ?;", (*params, limit)).fetchall()
        out = []
        for r in reversed(rows):
            try:
                evidence = json.loads(r[12])
            except ValueError:
                evidence = {}
            out.append((Finding(*r[:12], evidence=evidence), int(r[13]), int(r[14]), str(r[15]), str(r[16]), float(r[17])))
        return out

    def recent_findings(self, since_ts: float, limit: int = 8192) -> list[tuple[Finding, int, int, str, str, float]]:
        """(finding as last seen, row id, count, incident, action, first seen), oldest first."""
        return self._findings("MAX(ts, last_ts) >= ?", (float(since_ts),), limit)

    def marked_false(self, limit: int = 4096) -> list[tuple[Finding, int, int, str, str, float]]:
        """Findings the administrator marked as false alarms."""
        return self._findings("false_alarm = 1", (), limit)

    def confirmed(self, value: int = 1, limit: int = 4096) -> list[Finding]:
        """Findings the administrator confirmed as attacks (1), or whose confirmation was taken back (2)."""
        return [f for f, *_ in self._findings("confirmed > 0 AND confirmed = ?", (value,), limit, "ts")]

    def _delete_oldest(self, count: int) -> None:
        """Delete count rows, the oldest of the most frequent kinds of finding first.

        A flood of one kind therefore removes its own rows, not the evidence of something else.
        Findings that led to a block and the marks of the administrator go last.
        """
        kept = "(false_alarm = 1 OR confirmed = 1 OR action LIKE 'kill_ban%')"
        kinds = sorted(self._conn.execute(f"SELECT COUNT(*), detector FROM findings WHERE NOT {kept} GROUP BY detector;"),
                       reverse=True)
        left = min(count, sum(n for n, _ in kinds))
        level = next((lvl for i in range(1, len(kinds) + 1)  # what each kind may keep
                      if (lvl := -(-(sum(n for n, _ in kinds[:i]) - left) // i)) >= (kinds[i][0] if i < len(kinds) else 0)), 0)
        for n, detector in kinds:
            if (drop := min(left, n - level)) <= 0:
                break
            self._conn.execute(f"DELETE FROM findings WHERE id IN (SELECT id FROM findings WHERE detector = ? AND NOT {kept} "
                               "ORDER BY id LIMIT ?);", (detector, drop))
            left -= drop
            count -= drop
        if count > 0:
            self._conn.execute("DELETE FROM findings WHERE id IN (SELECT id FROM findings ORDER BY id LIMIT ?);", (count,))
        self._conn.commit()

    def enforce_size_cap(
        self,
        max_bytes: int = DEFAULT_MAX_DB_BYTES,
        max_rows: int | None = None,
    ) -> int:
        """Prune rows (see _delete_oldest) to satisfy max_rows and max_bytes, then checkpoint WAL."""
        pruned = 0
        with self._lock:
            if max_rows is not None and max_rows >= 0:
                total_rows = int(self._conn.execute("SELECT COUNT(*) FROM findings;").fetchone()[0])
                excess = total_rows - int(max_rows)
                if excess > 0:
                    self._delete_oldest(excess)
                    pruned += excess

            # Checkpoint WAL before evaluating byte cap so uncheckpointed WAL frames
            # do not trigger premature row deletion.
            if self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()[0]:
                return pruned  # somebody reads: the files cannot shrink now, whatever is deleted

            if max_bytes > 0 and self._total_db_bytes() > max_bytes:
                try:
                    self._conn.execute("VACUUM;")
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                except sqlite3.OperationalError as exc:
                    LOGGER.warning("SQLite VACUUM skipped: %s", exc)
                while self._total_db_bytes() > max_bytes:
                    total_rows = int(
                        self._conn.execute("SELECT COUNT(*) FROM findings;").fetchone()[0]
                    )
                    if total_rows == 0:
                        break
                    batch = max(1, min(total_rows, max(100, total_rows // 4)))
                    self._delete_oldest(batch)
                    pruned += batch
                    try:
                        self._conn.execute("VACUUM;")
                        if self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()[0]:
                            break
                    except sqlite3.OperationalError as exc:
                        LOGGER.warning("SQLite VACUUM skipped during pruning: %s", exc)
                        break
        return pruned

    def rollback(self) -> None:
        with self._lock:
            try:
                self._conn.rollback()
            except sqlite3.Error:
                pass

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except sqlite3.Error:
                pass
            self._conn.close()


def open_findings_db(path: Path) -> TelemetryDB | None:
    """The findings database. A damaged one (a power cut, say) is set aside; without any, detection still runs."""
    for attempt in range(2):
        db = None
        try:
            db = TelemetryDB(db_path=path)
            db.marked_false()
            db.recent_findings(0.0)
            return db
        except (sqlite3.Error, OSError) as exc:
            if db is not None:
                db.close()
            if attempt or isinstance(exc, (sqlite3.OperationalError, OSError)):  # full, locked or not writable
                LOGGER.error("No findings database (%s); findings are judged but not stored until it can be opened", exc)
                return None
            LOGGER.error("The findings database is damaged (%s); kept as %s.damaged, a new one starts", exc, path.name)
            try:
                for suffix in ("-wal", "-shm"):
                    Path(f"{path}{suffix}").unlink(missing_ok=True)
                os.replace(path, f"{path}.damaged")
            except OSError as err:
                LOGGER.error("Could not set the damaged findings database aside: %s", err)
    return None


class HeuristicEngine:
    """Orchestrates DualEveReader, HeuristicDetectors, TelemetryDB, and GraduatedResponder."""

    def __init__(
        self,
        detectors: HeuristicDetectors | None = None,
        responder: GraduatedResponder | None = None,
        db: TelemetryDB | None = None,
        reader: DualEveReader | CombinedReader | None = None,
        max_db_bytes: int = DEFAULT_MAX_DB_BYTES,
        prune_interval: int = 500,
        maintenance_interval: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
        reservoir_save_interval: float = RESERVOIR_SAVE_INTERVAL_SEC,
        is_protected: Callable[[str], bool] = lambda _ip: False,
        marks_path: Path | None = None,
        db_path: Path | None = None,
        block_behaviour: bool = False,
        share: Any = None,
    ) -> None:
        self.detectors = detectors or HeuristicDetectors()
        self.share = share  # training_share.Collector when the user agreed to share training data
        self._confirmed: tuple[list[Any], list[Any]] = ([], [])  # and what was taken back
        self.responder = responder or GraduatedResponder()
        zones = getattr(self.detectors, "zone_map", None)
        if zones is not None:
            self.responder.is_inside = zones.is_own
        self.db = db
        self.db_path = db_path  # to try again when there is no database yet
        self.reader = reader
        self.max_db_bytes = int(max_db_bytes)
        self.prune_interval = max(1, int(prune_interval))
        self._inserts_since_prune = 0
        # Hourly size check even when no findings arrive (hourly pruning).
        self.maintenance_interval = max(1.0, float(maintenance_interval))
        self._clock = clock
        self._last_batch_size = 0
        self.event_errors = 0
        self.db_errors = 0
        # Routers on flash storage save less often (heuristics.json ml.reservoir_save_sec).
        self.reservoir_save_interval = max(60.0, float(reservoir_save_interval))
        self._next_reservoir_save = clock() + self.reservoir_save_interval
        self._next_rules_save = clock() + FIRST_RULES_SAVE_SEC
        self._next_marks_read = 0.0
        self.marks_path = marks_path or (db.db_path.with_name(MARKS_FILE) if isinstance(db, TelemetryDB) else None)
        self._marks_stamp: tuple[int, ...] | None = None
        self._released_at = 0.0
        self.incidents = Incidents(is_protected, self.detectors.flow_rules.known_destination, self.detectors.is_inside,
                                   block_behaviour)
        self._take_over_marks()
        self.read_marks()
        self.read_attacks()
        if db is not None:
            self.incidents.restore(
                (f, row, count, incident, action.startswith(("kill_ban", "monitor_would_ban")), self._outside(f),
                 self.responder.ban_target(f), told)
                for f, row, count, incident, action, told in db.recent_findings(time.time() - REPEAT_SEC) if action != SILENCED)

    def _outside(self, finding: Finding) -> bool:
        return bool(finding.src_ip) and not self.detectors.is_inside(finding.src_ip)

    def _take_over_marks(self) -> None:
        """Marks of 1.5 and older were kept in the findings database only. They last a week from now."""
        if self.db is None or self.marks_path is None or self.marks_path.exists():
            return
        try:
            old = [f for f, *_ in self.db.marked_false()]
            if old:
                change(self.marks_path, lambda marks: [marks.add(f, time.time()) for f in old])
        except (OSError, ValueError, sqlite3.Error) as exc:
            LOGGER.warning("Could not take over the false-alarm marks of the older version: %s", exc)

    def read_marks(self) -> None:
        """Take in the false-alarm marks when the administrator changed them."""
        if self.marks_path is None:
            return
        try:
            st = self.marks_path.stat()
            stamp = (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            stamp = (0,)
        if stamp != self._marks_stamp:
            before = self.incidents.marks.marks
            try:
                marks = Marks.load(self.marks_path)
                rows = {finding_key(f): row for f, row, *_ in self.db.marked_false()} if self.db is not None else {}
            except (OSError, ValueError) as exc:
                LOGGER.warning("Could not read the false-alarm marks: %s", exc)
                marks, rows = Marks(), {}
            except sqlite3.Error as exc:
                self._db_failed("read the marked findings", exc)
                rows = {}
            self._marks_stamp, self._released_at = stamp, 0.0
            self.incidents.use_marks(marks, rows)
            for mark in marks.marks.values():
                if mark != before.get(mark.key):
                    LOGGER.info("False-alarm mark: %s %s of %s is quiet until %s", mark.rule, mark.behaviour, mark.device,
                                time.strftime("%Y-%m-%d %H:%M", time.localtime(mark.ends)))
        if self._clock() >= self._released_at:  # marks also end without a change of the file
            self._released_at = self._clock() + 600.0
            self.detectors.flow_rules.clear(self.incidents.marks.released(time.time()))

    def read_attacks(self) -> None:
        """Findings the administrator confirmed as attacks. They beat every false-alarm mark on the same thing."""
        if self.db is None:
            return
        try:
            attacks, taken_back, marked = self.db.confirmed(), self.db.confirmed(2), self.db.marked_false()
        except sqlite3.Error as exc:
            self._db_failed("read the confirmed attacks", exc)
            return
        rules = self.detectors.flow_rules
        self._confirmed = [finding_key(f) for f in attacks], [finding_key(f) for f in taken_back]
        self.incidents.use_attacks(attacks)
        rules.memory.forget(str(f.evidence["resembles"]) for f, *_ in marked if "resembles" in f.evidence)
        rules.confirm(attacks, taken_back)

    def save_flow_rules(self) -> None:
        """Persist which destinations are usual here."""
        try:
            self.detectors.flow_rules.save(_atomic_write_text)
        except OSError as exc:
            LOGGER.warning("Could not save the usual destinations: %s", exc)

    def save_ml_reservoir(self) -> None:
        """Persist the self-learning sample, if learning is on and it changed."""
        reservoir = getattr(self.detectors, "ml_reservoir", None)
        if reservoir is None or not reservoir.dirty:
            return
        try:
            reservoir.save()
        except OSError as exc:
            LOGGER.warning("Could not save the self-learning sample: %s", exc)

    def save_adaptive(self, only_if_due: bool = False) -> None:
        """Persist what the adaptive model learned; a failed save is retried at the next interval."""
        adaptive = getattr(self.detectors, "adaptive", None)
        if adaptive is None or (only_if_due and not adaptive.save_due()):
            return
        try:
            adaptive.save()
            if self.share is not None:
                self.share.save()
        except Exception as exc:  # noqa: BLE001 - a full disk must not end detection
            LOGGER.warning("Could not save the adaptive model: %s", exc)

    def _share_finding(self, finding: Finding, told: bool, blocked: bool) -> None:
        if self.share is None:
            return
        device = finding.dst_ip if self._outside(finding) else finding.src_ip
        self.share.finding(device, finding.detector, str(finding.evidence.get("behaviour") or ""), finding_key(finding), told, blocked)

    def process_event(self, event: dict[str, Any]) -> list[Finding]:
        """Score one telemetry event, dispatch graduated responses, and persist findings."""
        if self._clock() >= self._next_marks_read:
            self._next_marks_read = self._clock() + MARKS_READ_INTERVAL_SEC
            self.read_marks()
            self.read_attacks()
            if self.share is not None:
                try:
                    self.share.tick(self.incidents.marks.marks, *self._confirmed)
                except OSError as exc:
                    LOGGER.warning("Could not store the training data: %s", exc)
        findings = self.detectors.process_event(event)
        for finding in findings:
            verdict = self.incidents.judge(finding, self.responder.ban_target(finding), self._outside(finding))
            repeat = verdict.news == "repeat"
            if not verdict.hold and SOURCES.get(finding.detector) == "traffic" and "block_reason" not in finding.evidence:
                self.detectors.flow_rules.remember(finding)  # a list, a signature or a virus match agrees
            if repeat and not verdict.write:
                self._share_finding(finding, False, False)
                continue
            if verdict.hold and finding.score >= self.responder.short_ban_threshold:
                finding.evidence["block_held"] = verdict.hold
            decision = self.responder.handle_finding(finding, hold=verdict.hold, ship=not repeat)
            self._share_finding(finding, not repeat and not verdict.silence, decision.get("enforced") is True)
            if self.db is None:
                continue
            action = str(decision.get("action", "alert"))
            if action == "disabled":
                continue  # the admin does not want to hear about this zone
            # Only ban decisions carry an outcome worth counting; alerts and monitor-mode
            # decisions are not block attempts.
            attempted = action.startswith("kill_ban")
            enforced = decision.get("enforced") is True if attempted else None
            would = attempted or action.startswith("monitor_would_ban")
            try:
                if repeat and verdict.row and self.db.update_repeat(
                        verdict.row, verdict.count, finding.ts, action if would else "", enforced,
                        finding if verdict.larger else None, verdict.larger):
                    continue
                if verdict.silence:
                    finding.evidence["silenced_by"], action, enforced = verdict.silence, SILENCED, None
                row = self.db.insert_finding(finding, action=action, enforced=enforced, incident=verdict.incident)
            except sqlite3.Error as exc:  # the decision above stands; the next findings still get theirs
                self._db_failed("store a finding", exc)
                continue
            self.incidents.stored(finding, row, verdict.silence)
            self._inserts_since_prune += 1
            if self._inserts_since_prune >= self.prune_interval:
                self._inserts_since_prune = 0
                self._trim_db()
        return findings

    def _db_failed(self, what: str, exc: sqlite3.Error) -> None:
        """A full or damaged disk must not end detection."""
        self.db_errors += 1
        if self.db_errors <= 5 or self.db_errors % 1000 == 0:
            LOGGER.warning("Could not %s (%d so far): %s", what, self.db_errors, exc)
        self.db.rollback()
        if type(exc) is sqlite3.DatabaseError and self.db_path is not None:  # damaged; run_loop opens another one
            try:
                self.db.close()
            except sqlite3.Error:
                pass
            self.db = None

    def _trim_db(self) -> None:
        try:
            self.db.enforce_size_cap(max_bytes=self.max_db_bytes)
        except sqlite3.Error as exc:
            self._db_failed("trim the findings database", exc)

    def poll_once(self, max_events: int = 256) -> list[Finding]:
        """Ingest one batch from DualEveReader and process all events."""
        if self.reader is None:
            return []
        all_findings: list[Finding] = []
        events = self.reader.poll_events(max_events=max_events)
        self._last_batch_size = len(events)
        for event in events:
            try:
                all_findings.extend(self.process_event(event))
            except Exception:  # noqa: BLE001 - one bad event must not end detection
                self.event_errors += 1
                if self.event_errors <= 10 or self.event_errors % 1000 == 0:
                    LOGGER.exception("Skipped an event that could not be processed (%d so far)", self.event_errors)
        return all_findings

    def run_loop(
        self,
        poll_interval: float = 0.05,
        stop_event: threading.Event | None = None,
    ) -> None:
        """Continuously poll EVE reader until stop_event is set."""
        next_maintenance = self._clock() + self.maintenance_interval
        next_open = self._clock() + DB_RETRY_SEC
        while stop_event is None or not stop_event.is_set():
            self._last_batch_size = 0
            self.poll_once()
            now = self._clock()
            if self.db is None and self.db_path is not None and now >= next_open:
                next_open = now + DB_RETRY_SEC
                self.db = open_findings_db(self.db_path)
                if self.db is not None:
                    LOGGER.warning("The findings database can be used now; findings are stored again")
            if self.db is not None and now >= next_maintenance:
                next_maintenance = now + self.maintenance_interval
                self._trim_db()
            if now >= self._next_reservoir_save:
                self._next_reservoir_save = now + self.reservoir_save_interval
                self.save_ml_reservoir()
            if now >= self._next_rules_save:
                self._next_rules_save = now + RULES_SAVE_INTERVAL_SEC
                self.save_flow_rules()
            self.save_adaptive(only_if_due=True)
            # Sleep only when the reader had nothing; a busy batch with no findings is not idle.
            if self._last_batch_size == 0:
                wait_for_events(self.reader, poll_interval)


DEFAULT_HEURISTICS_CONFIG = Path(os.environ.get("KARAMAZOV_ETC_DIR") or "/usr/local/etc/karamazov") / "heuristics.json"
OPENWRT_RESOLVERS = Path("/tmp/resolv.conf.d/resolv.conf.auto")  # the provider's, behind dnsmasq
PROTECTED_NETS_FILE = DEFAULT_HEURISTICS_CONFIG.parent / "protected-nets.conf"
DEFAULT_MODEL_PATH = Path("/var/db/karamazov/models/active.karamazovml")
_ML_MODULE_DIRS = (
    Path(os.environ.get("KARAMAZOV_LIBEXEC_DIR") or "/usr/local/libexec/karamazov") / "karamazov-ml",
    Path(__file__).resolve().parent.parent / "karamazov-ml",
)


def _atomic_write_text(path: Path, text: str) -> None:
    _import_live_model()._atomic_write_text(path, text)


def protected_addresses(cfg: dict[str, Any], resolv_conf: Path = Path("/etc/resolv.conf")) -> Callable[[str], bool]:
    """Addresses a behaviour finding may not block: this network's own servers and the resolvers in use.

    The enforcer refuses the protected networks again by itself; this check lets the finding say so.
    """
    nets: list[Any] = []
    lines = [str(cfg.get("dns_resolver_ip", "") or "")]
    for path in (PROTECTED_NETS_FILE, resolv_conf, OPENWRT_RESOLVERS):
        try:
            lines += path.read_text(encoding="utf-8", errors="replace").splitlines()[:4096]
        except OSError:
            continue
    for line in lines:
        token = line.split("#", 1)[0].replace("nameserver", " ").strip().split("%", 1)[0]
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue

    def is_protected(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr.version == net.version and addr in net for net in nets)

    return is_protected


def _import_live_model() -> Any:
    for candidate in _ML_MODULE_DIRS:
        if candidate.is_dir() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))
    import live_model  # noqa: PLC0415

    return live_model


def build_ml_hooks(cfg: dict[str, Any]) -> tuple[Any, Any]:
    """(flow scorer, self-learning reservoir or None) from heuristics.json "ml"."""
    ml_cfg = cfg.get("ml", {}) if isinstance(cfg.get("ml"), dict) else {}
    if ml_cfg.get("enabled", True) is False:
        return None, None
    model_path = Path(str(ml_cfg.get("model_path") or DEFAULT_MODEL_PATH))
    try:
        live_model = _import_live_model()
    except ImportError as exc:
        LOGGER.warning("Anomaly model unavailable (%s); behaviour checks run without it", exc)
        return None, None
    model = live_model.LiveModel(model_path)
    reservoir = None
    if ml_cfg.get("self_learning", False) is True:
        reservoir = live_model.FlowReservoir(model_path.parent / live_model.RESERVOIR_FILE)
    return model.flow_score, reservoir


def build_adaptive_model(cfg: dict[str, Any], zone_map: ZoneMap) -> Any:
    """The per-device model that keeps learning, or None when it is off or cannot start."""
    ml_cfg = cfg.get("ml", {}) if isinstance(cfg.get("ml"), dict) else {}
    if ml_cfg.get("enabled", True) is False or ml_cfg.get("adaptive", False) is not True:
        return None
    # A catch-all such as 0.0.0.0/0 in a zone must not turn the whole internet into local devices.
    local = [net for zone in zone_map.zones.values() for net in zone.networks if net.prefixlen >= 8]

    def is_local(ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr.version == net.version and addr in net for net in local)

    try:
        _import_live_model()  # puts the ml directory on the path
        import adaptive_model  # noqa: PLC0415

        return adaptive_model.AdaptiveModel(
            Path(str(ml_cfg.get("model_path") or DEFAULT_MODEL_PATH)).parent / adaptive_model.STATE_FILE,
            is_local=is_local,
            max_hosts=_cfg_int(ml_cfg, "adaptive_max_hosts", 256, 16, 1024),
            max_known=256,
        )
    except Exception as exc:  # noqa: BLE001 - the other checks run without it
        LOGGER.warning("Adaptive model unavailable (%s: %s); the other checks run without it", type(exc).__name__, exc)
        return None


def build_share(cfg: dict[str, Any], adaptive: Any) -> Any:
    """What collects training data when the user agreed to share it. Otherwise nothing, and earlier rows are deleted."""
    ml_cfg = cfg.get("ml", {}) if isinstance(cfg.get("ml"), dict) else {}
    folder = Path(str(ml_cfg.get("model_path") or DEFAULT_MODEL_PATH)).parent
    try:
        _import_live_model()
        import training_share  # noqa: PLC0415

        if adaptive is not None and ml_cfg.get("share_training", False) is True:
            return training_share.Collector(folder, adaptive)
        training_share.discard(folder)
    except Exception as exc:  # noqa: BLE001 - detection runs without it
        LOGGER.warning("Sharing of training data unavailable (%s: %s)", type(exc).__name__, exc)
    return None


def _load_heuristics_config(config_path: Path) -> dict[str, Any]:
    if not config_path.is_file():
        return {}
    try:
        parsed = json.loads(config_path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (OSError, ValueError, RecursionError) as exc:
        LOGGER.warning("Failed to parse %s (%s); using defaults", config_path, exc)
        return {}


def _cfg_int(section: Any, key: str, default: int, lo: int, hi: int) -> int:
    """Read an int from a config dict, falling back to default and clamping to [lo, hi]."""
    raw = section.get(key, default) if isinstance(section, dict) else default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


def _split_tokens(raw: Any) -> list[str]:
    if not isinstance(raw, str):
        return []
    return [tok for tok in raw.replace(",", " ").split() if tok]


def build_detectors_from_config(cfg: dict[str, Any]) -> HeuristicDetectors:
    """Build HeuristicDetectors from heuristics.json (Web UI detector toggles and tuning)."""
    detectors_cfg = cfg.get("detectors", {}) if isinstance(cfg.get("detectors"), dict) else {}
    disabled: set[str] = set()
    sensitivity: dict[str, int] = {}
    for group in DETECTOR_GROUPS:
        entry = detectors_cfg.get(group)
        if not isinstance(entry, dict):
            continue
        if entry.get("enabled", True) is False:
            disabled.add(group)
        if "sensitivity" in entry:
            sensitivity[group] = _cfg_int(entry, "sensitivity", 50, 1, 100)

    tuning = cfg.get("tuning", {}) if isinstance(cfg.get("tuning"), dict) else {}
    kwargs: dict[str, Any] = {
        "disabled_groups": disabled,
        "group_sensitivity": sensitivity,
        "beacon_min_callbacks": _cfg_int(tuning, "beacon_min_callbacks", 10, 5, 60),
        "recon_port_threshold": _cfg_int(tuning, "recon_port_threshold", 15, 5, 500),
        "recon_host_threshold": _cfg_int(tuning, "recon_host_threshold", 8, 3, 500),
        "nxdomain_burst": _cfg_int(tuning, "nxdomain_burst", 25, 5, 120),
        "exfil_ratio": _cfg_int(tuning, "exfil_ratio", 5, 2, 100),
        "exfil_threshold_bytes": _cfg_int(
            tuning, "exfil_threshold_bytes", 10 * 1024 * 1024, 1024 * 1024, 10240 * 1024 * 1024
        ),
        "nod_novelty_window_sec": _cfg_int(tuning, "nod_window_sec", 3600, 60, 7 * 86400),
    }

    dns_ip = str(cfg.get("dns_resolver_ip", "") or "").strip()
    if dns_ip:
        kwargs["configured_dns_ips"] = {dns_ip}
    if "canary_ports" in cfg:
        ports: set[int] = set()
        for tok in _split_tokens(cfg.get("canary_ports")):
            if tok.isdigit() and 1 <= int(tok) <= 65535:
                ports.add(int(tok))
        kwargs["canary_ports"] = ports
    allow = _split_tokens(cfg.get("dns_allowlist"))
    if allow:
        kwargs["dns_allowlist"] = allow[:256]
    kwargs["zone_map"] = ZoneMap.from_config(cfg)
    # Threat feed domains plus the Rules page list; both files are optional and re-read on change.
    kwargs["domain_intel"] = DomainIntel()
    scorer, reservoir = build_ml_hooks(cfg)
    kwargs["ml_scorer"] = scorer
    kwargs["ml_sample_sink"] = reservoir.add if reservoir is not None else None
    kwargs["adaptive"] = build_adaptive_model(cfg, kwargs["zone_map"])
    ml_cfg = cfg.get("ml", {}) if isinstance(cfg.get("ml"), dict) else {}
    if kwargs["adaptive"] is not None and reservoir is None:
        # Both judge the same flows. In simulated attacks the forest found nothing the device model missed.
        kwargs["ml_scorer"] = None
    kwargs["flow_rules_state"] = Path(str(ml_cfg.get("model_path") or DEFAULT_MODEL_PATH)).parent / FLOW_RULES_FILE
    kwargs["max_rule_devices"] = _cfg_int(ml_cfg, "adaptive_max_hosts", 256, 16, 1024)
    kwargs["max_tracked_hosts"] = max(512, 8 * kwargs["max_rule_devices"])  # grows with the memory that the device limit was chosen for
    detectors = HeuristicDetectors(**kwargs)
    detectors.ml_reservoir = reservoir  # type: ignore[attr-defined]
    return detectors


def build_responder_from_config(cfg: dict[str, Any]) -> GraduatedResponder:
    """Build GraduatedResponder from heuristics.json (zones, thresholds, ban lengths, syslog)."""
    thresholds = cfg.get("thresholds", {}) if isinstance(cfg.get("thresholds"), dict) else {}
    # Same ranges as the model; keep alert <= short block <= long block even if the file is hand-edited.
    alert = _cfg_int(thresholds, "alert", 40, 1, 100)
    ban_short = max(alert, _cfg_int(thresholds, "ban_short", 70, 1, 100))
    ban_long = max(ban_short, _cfg_int(thresholds, "ban_long", 90, 1, 100))
    zone_map = ZoneMap.from_config(cfg)
    return GraduatedResponder(
        zone_modes=zone_map.modes,
        default_mode=zone_map.default_mode,
        alert_threshold=alert,
        short_ban_threshold=ban_short,
        long_ban_threshold=ban_long,
        short_ban_ttl=_cfg_int(cfg, "short_ban_ttl", 900, 60, 86400),
        long_ban_ttl=_cfg_int(cfg, "long_ban_ttl", 86400, 3600, 30 * 86400),
        allow_internal_ban=cfg.get("allow_internal_ban", False) is True,
        crowdsec_push=cfg.get("crowdsec_push", True) is not False,
        enforcer_sock=str(cfg.get("enforcer_sock", "/var/run/karamazov/enforcer.sock")),
        syslog_host=str(cfg.get("syslog_server_ip", "") or ""),
        syslog_port=_cfg_int(cfg, "syslog_port", 514, 1, 65535),
        # Missing or unknown global mode is treated as monitor: blocking needs an explicit "enforce".
        global_mode=str(cfg.get("mode", "monitor") or "monitor"),
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for karamazov-heuristics daemon."""
    parser = argparse.ArgumentParser(description="Karamazov NGFW behavioral heuristic engine")
    parser.add_argument("--config", default=str(DEFAULT_HEURISTICS_CONFIG))
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    cfg = _load_heuristics_config(Path(args.config))
    responder = build_responder_from_config(cfg)
    db_path = Path(str(cfg.get("db_path", DEFAULT_DB_PATH)))
    db = open_findings_db(db_path)
    reader = build_reader(cfg)
    ml_cfg = cfg.get("ml", {}) if isinstance(cfg.get("ml"), dict) else {}
    detectors = build_detectors_from_config(cfg)
    engine = HeuristicEngine(
        detectors=detectors,
        share=build_share(cfg, getattr(detectors, "adaptive", None)),
        marks_path=Path(str(ml_cfg.get("model_path") or DEFAULT_MODEL_PATH)).parent / MARKS_FILE,
        responder=responder,
        db=db,
        db_path=db_path,
        reader=reader,
        max_db_bytes=_cfg_int(cfg, "max_db_bytes", DEFAULT_MAX_DB_BYTES, 1024 * 1024, DEFAULT_MAX_DB_BYTES),
        reservoir_save_interval=_cfg_int(cfg.get("ml", {}), "reservoir_save_sec", int(RESERVOIR_SAVE_INTERVAL_SEC), 60, 86400),
        is_protected=protected_addresses(cfg),
        block_behaviour=cfg.get("block_behaviour", False) is True,
    )

    stop_event = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    try:
        if args.once:
            engine.poll_once()
        else:
            engine.run_loop(stop_event=stop_event)
    finally:
        engine.save_ml_reservoir()
        engine.save_adaptive()
        engine.save_flow_rules()
        reader.close()
        if engine.db is not None:
            engine.db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
