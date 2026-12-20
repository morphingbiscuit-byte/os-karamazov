"""Domain blocklists for the heuristics engine: threat feeds plus the admin's own list.

A listed domain also covers its subdomains. Files are re-read when they change (feed updates
swap them every few hours), checked at most once per `recheck_sec`.
"""

from __future__ import annotations

from pathlib import Path
import re
import time
from typing import Callable

DEFAULT_FEED_DOMAINS = Path("/var/db/karamazov/feeds/karamazov-domains.txt")
DEFAULT_CUSTOM_DOMAINS = Path("/var/db/karamazov/custom/domains.txt")
MAX_DOMAINS_PER_FILE = 2_000_000
MAX_FILE_BYTES = 128 * 1024 * 1024

SOURCE_CUSTOM = "custom"
SOURCE_FEED = "feed"

_DOMAIN_RE = re.compile(r"^(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")


def load_domain_file(path: Path) -> frozenset[str]:
    """Read one domain per line; invalid lines are ignored. A missing file is an empty list."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
            return frozenset()
        out: set[str] = set()
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                dom = raw.split("#", 1)[0].strip().lower().rstrip(".")
                if dom and _DOMAIN_RE.match(dom):
                    out.add(dom)
                    if len(out) >= MAX_DOMAINS_PER_FILE:
                        break
        return frozenset(out)
    except OSError:
        return frozenset()


class DomainIntel:
    """Match a host name against the custom list first, then the feed list."""

    def __init__(
        self,
        feed_path: Path | None = DEFAULT_FEED_DOMAINS,
        custom_path: Path | None = DEFAULT_CUSTOM_DOMAINS,
        *,
        recheck_sec: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._paths = {SOURCE_CUSTOM: custom_path, SOURCE_FEED: feed_path}
        self._sets: dict[str, frozenset[str]] = {SOURCE_CUSTOM: frozenset(), SOURCE_FEED: frozenset()}
        self._mtimes: dict[str, float | None] = {SOURCE_CUSTOM: None, SOURCE_FEED: None}
        self._recheck_sec = max(0.0, float(recheck_sec))
        self._clock = clock
        self._next_check = float("-inf")
        self.refresh()

    @classmethod
    def from_sets(cls, *, custom: set[str] | frozenset[str] = frozenset(), feed: set[str] | frozenset[str] = frozenset()) -> "DomainIntel":
        intel = cls(None, None)
        intel._sets = {SOURCE_CUSTOM: frozenset(custom), SOURCE_FEED: frozenset(feed)}
        return intel

    def refresh(self) -> None:
        for source, path in self._paths.items():
            if path is None:
                continue
            try:
                mtime: float | None = path.stat().st_mtime
            except OSError:
                mtime = None
            if mtime != self._mtimes[source]:
                self._sets[source] = load_domain_file(path) if mtime is not None else frozenset()
                self._mtimes[source] = mtime

    def _maybe_refresh(self) -> None:
        now = self._clock()
        if now >= self._next_check:
            self._next_check = now + self._recheck_sec
            self.refresh()

    def __len__(self) -> int:
        return sum(len(s) for s in self._sets.values())

    def match(self, host: str) -> tuple[str, str] | None:
        """Return (source, listed_domain) for the host or its closest listed parent, else None."""
        self._maybe_refresh()
        name = (host or "").strip().lower().rstrip(".")
        if not name or not any(self._sets.values()):
            return None
        labels = name.split(".")
        candidates = [".".join(labels[i:]) for i in range(len(labels) - 1)]
        for source in (SOURCE_CUSTOM, SOURCE_FEED):
            listed = self._sets[source]
            for cand in candidates:
                if cand in listed:
                    return source, cand
        return None
