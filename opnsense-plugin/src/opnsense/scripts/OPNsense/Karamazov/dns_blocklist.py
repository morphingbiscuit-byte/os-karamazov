#!/usr/local/bin/python3
"""DNS blocking for Karamazov NGFW through the OPNsense Unbound resolver.

Turns the domain feeds and the Rules page domain list into Unbound local zones that answer
NXDOMAIN, so clients on the network cannot resolve known-bad names at all. The file is written
to Unbound's include directory and only when its content changes. If unbound-checkconf rejects
the result, the previous file is put back and Unbound is not reloaded.

Blocking is active only when Karamazov is enabled, the global mode is Enforce and DNS blocking
is set to "custom" (your list) or "all" (your list plus the domain feeds). Allowlisted domains
and their subdomains always resolve, even when a feed lists a parent domain.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path("/usr/local/etc/karamazov/karamazov.json")
DEFAULT_FEED_DOMAINS = Path("/var/db/karamazov/feeds/karamazov-domains.txt")
DEFAULT_CUSTOM_DOMAINS = Path("/var/db/karamazov/custom/domains.txt")
DEFAULT_UNBOUND_CONF = Path("/usr/local/etc/unbound.opnsense.d/karamazov-dnsbl.conf")
UNBOUND_MAIN_CONF = Path("/var/unbound/unbound.conf")
UNBOUND_CHECKCONF = Path("/usr/local/sbin/unbound-checkconf")
RELOAD_CMD = ["/usr/local/sbin/configctl", "unbound", "restart"]
# Present while the file on disk may not be what Unbound is serving (the last reload failed), so the
# next apply reloads even when the list itself did not change.
DEFAULT_PENDING_MARKER = Path("/var/db/karamazov/dns-reload.pending")

MODES = ("off", "custom", "all")
DEFAULT_MAX_DOMAINS = 200_000
HARD_MAX_DOMAINS = 1_000_000
MAX_SOURCE_BYTES = 64 * 1024 * 1024

# Strict hostname check: these names are written into an Unbound config file, so nothing
# outside letters, digits, hyphens and dots may pass (no quotes, spaces or newlines).
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9])\Z"
)
# Names whose blocking would break the network for everyone.
_NEVER_BLOCK = frozenset({"localhost", "local", "arpa", "in-addr.arpa", "ip6.arpa", "home.arpa"})

Runner = Callable[[list[str]], Any]


@dataclass
class BuildResult:
    blocked: list[str] = field(default_factory=list)
    transparent: list[str] = field(default_factory=list)
    custom_count: int = 0
    feed_count: int = 0
    allowlisted: int = 0
    collapsed: int = 0
    truncated: int = 0


def normalize_domain(raw: str) -> str | None:
    """Return a lower-case hostname, or None when the value is not a safe domain name."""
    name = raw.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if not name or name in _NEVER_BLOCK or not _DOMAIN_RE.match(name):
        return None
    return name


def load_domains(path: Path) -> list[str]:
    """Read one domain per line (comments after #), keeping file order and dropping duplicates."""
    try:
        if not path.is_file() or path.is_symlink():
            return []
        if path.stat().st_size > MAX_SOURCE_BYTES:
            raise ValueError(f"{path} is larger than {MAX_SOURCE_BYTES} bytes")
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for line in text.splitlines():
        token = line.split("#", 1)[0].strip()
        if not token:
            continue
        name = normalize_domain(token.split()[0])
        if name and name not in seen:
            seen.add(name)
            out.append(name)
    return out


def parse_allowlist(raw: Any) -> set[str]:
    """Accept a comma, space or newline separated string, or a list."""
    if isinstance(raw, list):
        tokens: Iterable[str] = (str(t) for t in raw)
    else:
        tokens = re.split(r"[\s,]+", str(raw or ""))
    return {name for name in (normalize_domain(t) for t in tokens if t) if name}


def _parents(name: str) -> Iterable[str]:
    labels = name.split(".")
    for i in range(1, len(labels) - 1):
        yield ".".join(labels[i:])


def _covered(name: str, names: set[str]) -> bool:
    return any(parent in names for parent in _parents(name))


def build_zones(
    custom: list[str],
    feed: list[str],
    allowlist: set[str],
    max_domains: int = DEFAULT_MAX_DOMAINS,
) -> BuildResult:
    """Merge the lists: your entries first, then feeds, minus allowlisted names, up to the cap."""
    res = BuildResult()
    cap = max(1, min(int(max_domains), HARD_MAX_DOMAINS))
    candidates: list[tuple[str, bool]] = [(d, True) for d in custom] + [(d, False) for d in feed]

    chosen: dict[str, bool] = {}
    for name, is_custom in candidates:
        if name in chosen:
            continue
        if name in allowlist or _covered(name, allowlist):
            res.allowlisted += 1
            continue
        chosen[name] = is_custom

    # A blocked parent already covers its subdomains, so drop the children.
    names = set(chosen)
    for name in list(chosen):
        if _covered(name, names):
            del chosen[name]
            res.collapsed += 1

    ordered = sorted(chosen.items(), key=lambda kv: (not kv[1], kv[0]))
    if len(ordered) > cap:
        res.truncated = len(ordered) - cap
        ordered = ordered[:cap]
    res.blocked = [name for name, _ in ordered]
    res.custom_count = sum(1 for _, is_custom in ordered if is_custom)
    res.feed_count = len(ordered) - res.custom_count

    # An allowlisted name under a blocked parent needs its own transparent zone to resolve.
    blocked_set = set(res.blocked)
    res.transparent = sorted(a for a in allowlist if _covered(a, blocked_set))
    return res


def render_conf(result: BuildResult) -> str:
    lines = [
        "# Generated by Karamazov NGFW (dns_blocklist.py). Do not edit: changes are overwritten.",
        f"# Blocked domains: {len(result.blocked)} (yours: {result.custom_count}, feeds: {result.feed_count})",
        "server:",
    ]
    lines.extend(f'  local-zone: "{name}." transparent' for name in result.transparent)
    lines.extend(f'  local-zone: "{name}." always_nxdomain' for name in result.blocked)
    return "\n".join(lines) + "\n"


def effective_mode(cfg: dict[str, Any]) -> str:
    """DNS blocking mode after the global switches: off unless enabled and enforcing."""
    general = cfg.get("general") if isinstance(cfg.get("general"), dict) else {}
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    mode = str(dns.get("blocking", "off"))
    if mode not in MODES:
        mode = "off"
    if not general.get("enabled") or general.get("mode") != "enforce":
        return "off"
    return mode


def _default_runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=120, check=False)


def _atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".karamazov-dnsbl.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _rc(proc: Any) -> int:
    return int(getattr(proc, "returncode", 1))


def apply(
    cfg: dict[str, Any],
    *,
    feed_path: Path = DEFAULT_FEED_DOMAINS,
    custom_path: Path = DEFAULT_CUSTOM_DOMAINS,
    out_path: Path = DEFAULT_UNBOUND_CONF,
    checkconf: Path = UNBOUND_CHECKCONF,
    main_conf: Path = UNBOUND_MAIN_CONF,
    runner: Runner | None = None,
    reload: bool = True,
    pending_marker: Path | None = None,
) -> dict[str, Any]:
    """Write (or remove) the Unbound include for the current settings and reload when it changed.

    A reload that fails is a failure (ok False): the previous file is put back and a pending
    marker makes the next apply retry the reload even if the list is unchanged.
    """
    run = runner or _default_runner
    mode = effective_mode(cfg)
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    out: dict[str, Any] = {"ok": True, "mode": mode, "file": str(out_path), "changed": False}

    old = None
    if out_path.is_file() and not out_path.is_symlink():
        old = out_path.read_text(encoding="utf-8", errors="replace")
    elif out_path.is_symlink():
        return {"ok": False, "mode": mode, "error": f"Refusing symlink: {out_path}"}

    if mode == "off":
        if old is not None:
            out_path.unlink()
            out["changed"] = True
        out["blocked"] = 0
    else:
        try:
            custom = load_domains(custom_path)
            feed = load_domains(feed_path) if mode == "all" else []
        except ValueError as exc:
            return {"ok": False, "mode": mode, "error": str(exc)}
        result = build_zones(custom, feed, parse_allowlist(dns.get("allowlist", "")),
                             int(dns.get("maxDomains", DEFAULT_MAX_DOMAINS) or DEFAULT_MAX_DOMAINS))
        out.update(
            blocked=len(result.blocked), yours=result.custom_count, feeds=result.feed_count,
            allowlisted=result.allowlisted, collapsed=result.collapsed, truncated=result.truncated,
            transparent=len(result.transparent),
        )
        content = render_conf(result)
        if content != old:
            _atomic_write(out_path, content)
            out["changed"] = True
            if checkconf.is_file() and main_conf.is_file():
                try:
                    proc = run([str(checkconf), str(main_conf)])
                    bad = _rc(proc) != 0
                    detail = (getattr(proc, "stderr", "") or getattr(proc, "stdout", "") or "").strip()[:500]
                except (OSError, subprocess.SubprocessError) as exc:
                    bad, detail = True, str(exc)
                if bad:
                    if old is None:
                        out_path.unlink()
                    else:
                        _atomic_write(out_path, old)
                    return {**out, "ok": False, "changed": False,
                            "error": f"unbound-checkconf rejected the list; previous file kept: {detail}"}

    if pending_marker is None:
        # The real include gets its marker under /var/db; any other output path (a test, a custom
        # --out) keeps it beside the file so nothing is written outside that directory.
        pending_marker = (DEFAULT_PENDING_MARKER if out_path == DEFAULT_UNBOUND_CONF
                          else out_path.with_name(out_path.name + ".pending"))
    pending = pending_marker.is_file()
    if reload and (out["changed"] or pending):
        detail = ""
        try:
            proc = run(list(RELOAD_CMD))
            rc = _rc(proc)
            detail = (getattr(proc, "stderr", "") or getattr(proc, "stdout", "") or "").strip()[:500]
        except (OSError, subprocess.SubprocessError) as exc:
            rc, detail = -1, str(exc)
        out["reload"] = {"returncode": rc, "retry": pending and not out["changed"]}
        if rc != 0:
            # Put the last good file back so the disk matches what Unbound served before, and
            # remember that a reload is owed. The next apply sees a difference and tries again.
            if out["changed"]:
                try:
                    if old is None:
                        out_path.unlink(missing_ok=True)
                    else:
                        _atomic_write(out_path, old)
                except OSError:
                    pass
            _mark_pending(pending_marker, True)
            return {**out, "ok": False, "changed": False,
                    "error": f"Unbound did not reload (exit {rc}); previous list kept, will retry on next apply"
                             + (f": {detail}" if detail else "")}
        _mark_pending(pending_marker, False)
    return out


def _mark_pending(marker: Path, on: bool) -> None:
    try:
        if on:
            marker.parent.mkdir(parents=True, exist_ok=True)
            # A service user can write in this folder, so always make a new file here.
            marker.unlink(missing_ok=True)
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("reload owed\n")
        else:
            marker.unlink(missing_ok=True)
    except OSError:
        pass


def load_config(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Karamazov DNS blocking through Unbound")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    parser.add_argument("--feed-domains", default=str(DEFAULT_FEED_DOMAINS))
    parser.add_argument("--custom-domains", default=str(DEFAULT_CUSTOM_DOMAINS))
    parser.add_argument("--out", default=str(DEFAULT_UNBOUND_CONF))
    parser.add_argument("--no-reload", action="store_true")
    args = parser.parse_args(argv)
    res = apply(
        load_config(Path(args.config)),
        feed_path=Path(args.feed_domains),
        custom_path=Path(args.custom_domains),
        out_path=Path(args.out),
        reload=not args.no_reload,
    )
    print(json.dumps(res, separators=(",", ":")))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
