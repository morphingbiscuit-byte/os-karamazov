#!/usr/local/bin/python3
"""Check the admin's own block lists and IDS rules, then publish them for every stage.

The Web UI renders raw text into SRC_DIR. Nothing there is trusted: each line is parsed
on its own, bad lines are reported and skipped, protected addresses are removed, and only
the clean result is written where pf, Suricata, the heuristics engine and the file scanner
read it. A file is rewritten only when its content changes.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Iterable

_HERE = Path(__file__).resolve()
if str(_HERE.parent) not in sys.path:
    sys.path.insert(0, str(_HERE.parent))

from feed_guard import own_networks  # noqa: E402
from update_feeds import (  # noqa: E402
    IMMUTABLE_PROTECTED_NETS,
    PRIVATE_INTERNAL_NETS,
    FeedValidationError,
    IPNetwork,
    load_protected_nets,
    validate_suricata_rule_syntax,
)

DEFAULT_SRC_DIR = Path("/usr/local/etc/karamazov/custom")
DEFAULT_OUT_DIR = Path("/var/db/karamazov/custom")
DEFAULT_RULES_OUT = Path("/usr/local/etc/suricata/rules.d/karamazov-local.rules")
DEFAULT_PROTECTED_NETS_PATH = Path("/usr/local/etc/karamazov/protected-nets.conf")

# Rendered by the Web UI templates (input) -> published file name in DEFAULT_OUT_DIR (output).
SRC_IP = "ip.txt"
SRC_DOMAINS = "domains.txt"
SRC_SHA256 = "sha256.txt"
SRC_RULES = "local.rules"
OUT_IP = "blocklist.txt"
OUT_DOMAINS = "domains.txt"
OUT_SHA256 = "sha256.txt"

MAX_ENTRIES = 100_000
MAX_REPORTED = 50
MAX_SRC_BYTES = 8 * 1024 * 1024
# Local rules must use their own SID range so they never clash with ET Open or the plugin's own.
LOCAL_SID_MIN = 1_000_000
LOCAL_SID_MAX = 1_999_999

_SHA256_RE = re.compile(r"^[a-f0-9]{64}\Z")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9])\Z"
)
_CIDR_CHARS_RE = re.compile(r"^[0-9a-fA-F.:/]{2,49}\Z")
_SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")


@dataclass
class ListReport:
    accepted: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # "line N: value (reason)"
    skipped_count: int = 0

    def skip(self, line_no: int, value: str, reason: str) -> None:
        self.skipped_count += 1
        if len(self.skipped) < MAX_REPORTED:
            self.skipped.append(f"line {line_no}: {value[:80]} ({reason})")

    def as_dict(self) -> dict[str, object]:
        return {"count": len(self.accepted), "skipped": self.skipped_count, "skipped_lines": self.skipped}


def _content_lines(text: str) -> Iterable[tuple[int, str]]:
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if line:
            yield line_no, line


def parse_ip_list(
    text: str,
    protected_nets: Iterable[IPNetwork] = (),
    *,
    allow_internal: bool = False,
) -> ListReport:
    """One address or CIDR per line. Protected, special and (by default) private ranges are dropped."""
    protected = tuple(protected_nets)
    report = ListReport()
    seen: set[str] = set()
    for line_no, line in _content_lines(text):
        token = line.split()[0].rstrip(",;")
        if not _CIDR_CHARS_RE.match(token):
            report.skip(line_no, token, "not an IP address or CIDR")
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            report.skip(line_no, token, "not an IP address or CIDR")
            continue
        if (net.version == 4 and net.prefixlen < 8) or (net.version == 6 and net.prefixlen < 32):
            report.skip(line_no, token, "range too broad")
            continue
        if any(net.overlaps(base) for base in IMMUTABLE_PROTECTED_NETS):
            report.skip(line_no, token, "special-use range")
            continue
        if any(net.overlaps(p) for p in protected):
            report.skip(line_no, token, "overlaps a protected network")
            continue
        if not allow_internal and any(net.overlaps(p) for p in PRIVATE_INTERNAL_NETS):
            report.skip(line_no, token, "private range: enable internal isolation to block it")
            continue
        cidr = str(net)
        if cidr in seen:
            continue
        if len(report.accepted) >= MAX_ENTRIES:
            report.skip(line_no, token, f"list limit of {MAX_ENTRIES} reached")
            continue
        seen.add(cidr)
        report.accepted.append(cidr)
    return report


def parse_domain_list(text: str) -> ListReport:
    """One domain per line; it also covers every subdomain. URLs and '*.' prefixes are trimmed."""
    report = ListReport()
    seen: set[str] = set()
    for line_no, line in _content_lines(text):
        token = line.split()[0].lower()
        if "://" in token:
            token = token.split("://", 1)[1]
        token = token.split("/", 1)[0].split(":", 1)[0]
        if token.startswith("*."):
            token = token[2:]
        token = token.strip(".")
        if not _DOMAIN_RE.match(token):
            report.skip(line_no, line, "not a domain name")
            continue
        if token in seen:
            continue
        if len(report.accepted) >= MAX_ENTRIES:
            report.skip(line_no, token, f"list limit of {MAX_ENTRIES} reached")
            continue
        seen.add(token)
        report.accepted.append(token)
    return report


def parse_sha256_list(text: str) -> ListReport:
    """One SHA-256 per line (any case); anything after the hash on the line is ignored."""
    report = ListReport()
    seen: set[str] = set()
    for line_no, line in _content_lines(text):
        token = line.split()[0].split(",")[0].lower()
        if not _SHA256_RE.match(token):
            report.skip(line_no, token, "not a SHA-256 hash")
            continue
        if token in seen:
            continue
        if len(report.accepted) >= MAX_ENTRIES:
            report.skip(line_no, token, f"list limit of {MAX_ENTRIES} reached")
            continue
        seen.add(token)
        report.accepted.append(token)
    return report


def parse_local_rules(text: str) -> ListReport:
    """Suricata rules, one per line, checked with the feed validator plus a local SID range."""
    report = ListReport()
    sids: set[int] = set()
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            rule = validate_suricata_rule_syntax(line)[0]
        except FeedValidationError as exc:
            report.skip(line_no, line, str(exc).replace(" at line 1", "").replace(" line 1", ""))
            continue
        sid = int(_SID_RE.search(rule).group(1))  # validator guarantees a sid
        if not LOCAL_SID_MIN <= sid <= LOCAL_SID_MAX:
            report.skip(line_no, line, f"sid must be between {LOCAL_SID_MIN} and {LOCAL_SID_MAX}")
            continue
        if sid in sids:
            report.skip(line_no, line, f"duplicate sid {sid}")
            continue
        sids.add(sid)
        report.accepted.append(rule)
    return report


def _read_src(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        return ""
    if path.stat().st_size > MAX_SRC_BYTES:
        raise ValueError(f"{path} is larger than {MAX_SRC_BYTES} bytes")
    return path.read_text(encoding="utf-8", errors="replace")


def _write_if_changed(path: Path, lines: list[str], header: str = "") -> bool:
    body = header + "".join(f"{line}\n" for line in lines)
    data = body.encode("utf-8")
    if path.is_file() and not path.is_symlink() and path.read_bytes() == data:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return True


def build_custom_lists(
    *,
    src_dir: Path = DEFAULT_SRC_DIR,
    out_dir: Path = DEFAULT_OUT_DIR,
    rules_out: Path = DEFAULT_RULES_OUT,
    protected_nets_path: Path = DEFAULT_PROTECTED_NETS_PATH,
    allow_internal: bool = False,
    write: bool = True,
) -> dict[str, object]:
    """Parse every list, publish the clean versions and report what changed."""
    protected = load_protected_nets(protected_nets_path) | own_networks()
    reports = {
        "ip": parse_ip_list(_read_src(src_dir / SRC_IP), protected, allow_internal=allow_internal),
        "domains": parse_domain_list(_read_src(src_dir / SRC_DOMAINS)),
        "sha256": parse_sha256_list(_read_src(src_dir / SRC_SHA256)),
        "rules": parse_local_rules(_read_src(src_dir / SRC_RULES)),
    }
    changed: list[str] = []
    if write:
        targets = {
            "ip": (out_dir / OUT_IP, ""),
            "domains": (out_dir / OUT_DOMAINS, ""),
            "sha256": (out_dir / OUT_SHA256, ""),
            "rules": (rules_out, "# Karamazov local rules (Rules page). Generated; edits are overwritten.\n"),
        }
        for name, (path, header) in targets.items():
            if _write_if_changed(path, reports[name].accepted, header):
                changed.append(name)
    return {
        "ok": True,
        "changed": changed,
        "lists": {name: rep.as_dict() for name, rep in reports.items()},
    }


def allow_internal_from_config(config_path: Path) -> bool:
    try:
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    network = cfg.get("network", {}) if isinstance(cfg, dict) else {}
    return bool(network.get("internalIsolationOptIn", False)) if isinstance(network, dict) else False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check and publish Karamazov custom lists and rules")
    parser.add_argument("--src-dir", default=str(DEFAULT_SRC_DIR))
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    parser.add_argument("--rules-out", default=str(DEFAULT_RULES_OUT))
    parser.add_argument("--protected-nets", default=str(DEFAULT_PROTECTED_NETS_PATH))
    parser.add_argument("--config", default="/usr/local/etc/karamazov/karamazov.json")
    parser.add_argument("--check", action="store_true", help="report only, write nothing")
    args = parser.parse_args(argv)
    try:
        res = build_custom_lists(
            src_dir=Path(args.src_dir),
            out_dir=Path(args.out_dir),
            rules_out=Path(args.rules_out),
            protected_nets_path=Path(args.protected_nets),
            allow_internal=allow_internal_from_config(Path(args.config)),
            write=not args.check,
        )
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
