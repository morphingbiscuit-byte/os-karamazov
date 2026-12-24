"""What the tests read from the database of findings; the product itself reads it with query_db.py."""

from __future__ import annotations

from typing import Any

from engine import TelemetryDB


def _rows(db: TelemetryDB, query: str, *values: Any) -> list[dict[str, Any]]:
    cur = db._conn.execute(query, values)
    return [dict(zip([c[0] for c in cur.description], row)) for row in cur.fetchall()]


def count_findings(db: TelemetryDB) -> int:
    return _rows(db, "SELECT COUNT(*) AS n FROM findings")[0]["n"]


def recent_findings(db: TelemetryDB, limit: int = 100) -> list[dict[str, Any]]:
    """The newest first."""
    return _rows(db, "SELECT * FROM findings ORDER BY id DESC LIMIT ?", limit)
