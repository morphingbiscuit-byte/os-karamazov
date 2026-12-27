#!/usr/bin/env python3
"""
Checks that stop a bad feed download from hurting the network.

- Entries that must never be blocked: reserved address space a feed has no business listing,
  the big public DNS resolvers, and domains whose blocking would break ordinary use (listing
  docs.google.com or a parent such as google.com). A malicious subdomain of a shared platform,
  such as evil.blogspot.com, is still allowed through.
- A last good copy per feed. When a feed fails to download, fails validation, or suddenly
  shrinks by more than half, its previous entries stay in use (up to a staleness limit) instead
  of silently disappearing from the merged blocklist.

Pure standard library, Python 3.10+.
"""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any, Iterable

# own_addresses.py lies beside the enforcer: in the sources, on OPNsense and on OpenWrt.
_HERE = Path(__file__).resolve()
for _dir in (_HERE.parents[min(6, len(_HERE.parents) - 1)] / "daemon/karamazov-enforcer", Path("/usr/local/libexec/karamazov"),
             _HERE.parent.parent / "enforcer"):
    sys.path.append(str(_dir))
from own_addresses import own_networks  # noqa: E402

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Reserved space not already covered by update_feeds' protected sets.
GUARD_BOGONS: tuple[IPNetwork, ...] = tuple(ipaddress.ip_network(n) for n in (
    "240.0.0.0/4",       # reserved
    "198.18.0.0/15",     # benchmarking
    "192.0.0.0/24",      # IETF protocol assignments
    "192.88.99.0/24",    # deprecated 6to4 relay anycast
))

# Public resolvers: listing one blocks DNS for every client that uses it.
GUARD_RESOLVERS: tuple[IPNetwork, ...] = tuple(ipaddress.ip_network(n) for n in (
    "1.1.1.1/32", "1.0.0.1/32", "1.1.1.2/32", "1.0.0.2/32", "1.1.1.3/32", "1.0.0.3/32",
    "8.8.8.8/32", "8.8.4.4/32",
    "9.9.9.9/32", "149.112.112.112/32", "9.9.9.10/32", "149.112.112.10/32", "9.9.9.11/32",
    "208.67.222.222/32", "208.67.220.220/32", "208.67.222.123/32", "208.67.220.123/32",
    "94.140.14.14/32", "94.140.15.15/32", "94.140.14.15/32", "94.140.15.16/32",
    "76.76.2.0/32", "76.76.10.0/32", "185.228.168.9/32", "185.228.169.9/32",
    "2606:4700:4700::1111/128", "2606:4700:4700::1001/128",
    "2001:4860:4860::8888/128", "2001:4860:4860::8844/128",
    "2620:fe::fe/128", "2620:fe::9/128", "2620:119:35::35/128", "2620:119:53::53/128",
))

GUARD_DOMAINS_FILE = Path(__file__).resolve().with_name("guard_domains.txt")

# Names under which anybody can register or get a site: co.uk, com.au, github.io. Blocking one blocks all of them.
_PUBLIC_SUFFIX_RE = re.compile(r"(?:ac|co|com|edu|go|gob|gouv|gov|mil|ne|net|or|org)\.[a-z]{2}\Z")
# The most public space that one feed may cover, as a guard against a list that would cut the network off the
# internet: 1/64 of IPv4. The widest list in the catalogue needs about a quarter of that. IPv6 is counted in /32.
MAX_IPV4_COVERED = 2 ** 26
MAX_IPV6_COVERED = 4096

DEFAULT_STALE_SEC = 72 * 3600
SHRINK_MIN_PREVIOUS = 100
SHRINK_RATIO = 0.5


def guard_networks() -> tuple[IPNetwork, ...]:
    return GUARD_BOGONS + GUARD_RESOLVERS + tuple(own_networks())


def load_guard_domains(path: Path = GUARD_DOMAINS_FILE) -> frozenset[str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return frozenset()
    names = {ln.split("#", 1)[0].strip().lower().rstrip(".") for ln in lines if ln.split("#", 1)[0].strip()}
    return frozenset(names | {f"www.{name}" for name in names})


def filter_domains(domains: Iterable[str], guard: frozenset[str]) -> tuple[list[str], list[str]]:
    """Drop entries equal to a guarded name or a parent of one (blocking it would block the guard)."""
    protected = {".".join(labels[i:]) for labels in (g.split(".") for g in guard) for i in range(len(labels))}
    kept: list[str] = []
    dropped: list[str] = []
    for d in domains:
        name = d if d.islower() and d[-1] != "." else d.lower().rstrip(".")
        if name in protected or _PUBLIC_SUFFIX_RE.fullmatch(name):
            dropped.append(name)
        else:
            kept.append(name)
    return kept, dropped


def coverage_problem(networks: Iterable[str]) -> str:
    """Why a list of networks is too wide to be a block list, or "" if it is fine."""
    wide = {4: 0, 6: 0}
    nets = [ipaddress.ip_network(n) for n in networks if "/" in n]
    for version in (4, 6):
        for net in ipaddress.collapse_addresses([n for n in nets if n.version == version and n.prefixlen < 33 + 31 * (version == 6)]):
            wide[version] += net.num_addresses
    if wide[4] > MAX_IPV4_COVERED or wide[6] > MAX_IPV6_COVERED * 2 ** 96:
        return "it covers far more of the internet than a block list does; it would cut you off"
    return ""


def shrink_problem(new_count: int, previous_count: int, *, allow_empty: bool = False) -> str:
    """Why a new copy looks broken compared with the last good one, or "" if it looks fine."""
    if allow_empty and new_count == 0:
        return ""
    if previous_count >= SHRINK_MIN_PREVIOUS and new_count < previous_count * SHRINK_RATIO:
        return f"shrank from {previous_count} to {new_count} entries; keeping the last good copy"
    return ""


def stale_limit_sec(feed: dict[str, Any]) -> float:
    try:
        hours = float(feed.get("update_interval_hours", 24))
    except (TypeError, ValueError):
        hours = 24.0
    return max(DEFAULT_STALE_SEC, 4 * hours * 3600)


# How store() ends a file. A list entry cannot look like this: its quotes would be escaped.
_CACHE_END_RE = re.compile(rb'\],"kind":"[a-z0-9_]*","count":([0-9]{1,9}),"fetched_at":([0-9.e+]+)\}\Z')


class FeedCache:
    """Last good parsed entries per feed, one JSON file each, root-readable only."""

    def __init__(self, cache_dir: str | os.PathLike[str]) -> None:
        self.dir = Path(cache_dir)

    def _path(self, feed_id: str) -> Path:
        safe = "".join(ch for ch in feed_id if ch.isalnum() or ch in "-_")[:64] or "feed"
        return self.dir / f"{safe}.json"

    def load(self, feed_id: str) -> dict[str, Any] | None:
        try:
            data = json.loads(self._path(feed_id).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
            return None
        if not all(isinstance(e, str) for e in data["entries"]):
            return None
        return data

    def count(self, feed_id: str, max_age_sec: float) -> int:
        """How many entries the kept copy has, 0 once it is too old to be used: then a list that
        really became much shorter is accepted. Does not read all entries where possible."""
        try:
            with open(self._path(feed_id), "rb") as fh:
                fh.seek(max(0, os.fstat(fh.fileno()).st_size - 128))
                end = _CACHE_END_RE.search(fh.read())
        except OSError:
            return 0
        try:
            if end:
                count, fetched_at = int(end.group(1)), float(end.group(2))
            else:
                data = self.load(feed_id) or {}
                count, fetched_at = int(data.get("count", 0)), float(data.get("fetched_at", 0) or 0)
        except (TypeError, ValueError):
            return 0
        return count if 0 <= time.time() - fetched_at <= max_age_sec else 0

    def fresh(self, feed: dict[str, Any], now: float | None = None) -> dict[str, Any] | None:
        data = self.load(str(feed.get("id", "")))
        if data is None:
            return None
        now = time.time() if now is None else now
        age = now - float(data.get("fetched_at", 0) or 0)
        if age < 0 or age > stale_limit_sec(feed):
            return None
        return {**data, "age_sec": int(age)}

    def store(self, feed_id: str, entries: list[str], kind: str, now: float | None = None) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"entries": entries, "kind": kind, "count": len(entries),
                              "fetched_at": time.time() if now is None else now}, separators=(",", ":"))
        path = self._path(feed_id)
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(self.dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
