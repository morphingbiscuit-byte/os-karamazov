#!/usr/local/bin/python3
"""Setup check for Karamazov NGFW.

Looks at the settings and at the firewall itself and returns a short list of findings, each
with a plain-language fix. It reads only; it never changes anything. Statuses:
ok (fine), info (worth knowing), warn (something will not work as expected) and
fail (a part that should be running is not).
"""

from __future__ import annotations

import argparse
import glob
import ipaddress
import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_PATHS = {
    "config": "/usr/local/etc/karamazov/karamazov.json",
    "protected": "/usr/local/etc/karamazov/protected-nets.conf",
    "dpid_conf": "/usr/local/etc/karamazov/dpid.conf",
    "feeds_dir": "/var/db/karamazov/feeds",
    "eve": "/var/log/suricata/eve.json",
    "enforcer_sock": "/var/run/karamazov/enforcer.sock",
    "dnsbl": "/usr/local/etc/unbound.opnsense.d/karamazov-dnsbl.conf",
    "unbound_pid": "/var/run/unbound.pid",
    "build": "/usr/local/share/karamazov/build.json",
    "ndpi_glob": "/usr/local/lib/libndpi.so*",
}

BASE_PROTECTED = {"127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"}
FEED_STALE_SEC = 48 * 3600
EVE_STALE_SEC = 15 * 60
LOCAL_CLAMAV_MB = 1400
SURICATA_MB = 1800


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str
    fix: str = ""


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)

    def add(self, *args: str) -> None:
        self.checks.append(Check(*args))

    def as_dict(self) -> dict[str, Any]:
        counts = {s: sum(1 for c in self.checks if c.status == s) for s in ("ok", "info", "warn", "fail")}
        return {
            "ok": counts["fail"] == 0,
            "summary": counts,
            "checks": [c.__dict__ for c in self.checks],
        }


def _load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _age(path: Path, now: float) -> float | None:
    try:
        return now - path.stat().st_mtime
    except OSError:
        return None


def _count_lines(path: Path) -> int:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            return sum(1 for line in fh if line.strip() and not line.lstrip().startswith("#"))
    except OSError:
        return 0


def _hours(seconds: float) -> str:
    return f"{seconds / 3600:.0f} hours" if seconds >= 3600 else f"{seconds / 60:.0f} minutes"


def _pid_alive(pid_file: Path) -> bool:
    try:
        pid = int(pid_file.read_text(encoding="utf-8").split()[0])
        os.kill(pid, 0)
        return True
    except (OSError, ValueError, IndexError):
        return False


def _physical_mb() -> int | None:
    try:
        return int(os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024))
    except (ValueError, OSError, AttributeError):
        return None


def _user_protected_entries(path: Path) -> int:
    """Entries the admin added, not the built-in ranges or the firewall's own host addresses."""
    count = 0
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    for line in lines:
        token = line.split("#", 1)[0].strip()
        if not token or token in BASE_PROTECTED:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if net.num_addresses > 1:
            count += 1
    return count


def run_checks(paths: dict[str, str] | None = None, now: float | None = None,
               physical_mb: Callable[[], int | None] = _physical_mb) -> dict[str, Any]:
    p = {k: Path(v) for k, v in {**DEFAULT_PATHS, **(paths or {})}.items() if k != "ndpi_glob"}
    ndpi_glob = (paths or {}).get("ndpi_glob", DEFAULT_PATHS["ndpi_glob"])
    ts = time.time() if now is None else now
    rep = Report()

    cfg = _load_json(p["config"])
    if not cfg:
        rep.add("config", "Settings file", "fail", "The generated settings file is missing or unreadable.",
                "Open the Dashboard and choose Apply to regenerate it.")
        return rep.as_dict()

    general = cfg.get("general", {}) if isinstance(cfg.get("general"), dict) else {}
    modules = general.get("modules", {}) if isinstance(general.get("modules"), dict) else {}
    enabled = bool(general.get("enabled"))
    mode = general.get("mode", "monitor")
    build = _load_json(p["build"])
    built = set(build.get("components", ["dpi", "heuristics", "av"])) if build else {"dpi", "heuristics", "av"}

    # 1. On/off and mode.
    if not enabled:
        rep.add("enabled", "Karamazov", "warn", "Karamazov is turned off, so nothing is inspected or blocked.",
                "Dashboard: tick Enable Karamazov, then Apply.")
    elif mode != "enforce":
        rep.add("enabled", "Karamazov", "info", "On in Monitor mode: findings are logged, nothing is blocked.",
                "After a few days of findings that look right, set the mode to Enforce.")
    else:
        rep.add("enabled", "Karamazov", "ok", "On and enforcing.")

    # 2. Zones.
    zones = cfg.get("zones") if isinstance(cfg.get("zones"), list) else []
    active = [z for z in zones if isinstance(z, dict) and z.get("mode", "monitor") != "disabled"]
    enforcing = [z for z in active if z.get("mode") == "enforce"]
    if not active:
        rep.add("zones", "Zones", "warn", "No zones are set up, so all traffic is treated as UNZONED.",
                "Inspection: add a zone for each network (LAN, guests, IoT...) and pick its interfaces.")
    elif enabled and mode == "enforce" and not enforcing:
        rep.add("zones", "Zones", "info", f"{len(active)} zone(s), none set to Enforce, so nothing is blocked yet.",
                "Inspection: set the zones you trust Karamazov with to Enforce.")
    else:
        rep.add("zones", "Zones", "ok", f"{len(active)} zone(s), {len(enforcing)} enforcing.")

    # 3. Protected networks.
    if _user_protected_entries(p["protected"]) == 0:
        rep.add("protected", "Protected networks", "warn",
                "Only the built-in ranges and the firewall's own addresses are protected.",
                "Inspection: add your admin or management network to Protected networks so it can never be banned.")
    else:
        rep.add("protected", "Protected networks", "ok", "Your own protected networks are in place.")

    # 4. Rule priority.
    rule_priority = general.get("rulePriority", "first")
    if rule_priority == "last":
        rep.add("priority", "Rule priority", "info",
                "Your firewall rules are checked before Karamazov's blocks, so a pass rule can let a banned address in.",
                "Dashboard: set Rule priority to First unless you need the other order.")

    # 5. Threat feeds.
    blocklist = p["feeds_dir"] / "karamazov-blocklist.txt"
    age = _age(blocklist, ts)
    if age is None:
        rep.add("feeds", "Threat feeds", "warn", "No threat feeds have been downloaded yet.",
                "Policy & Rollback: choose Update now (the firewall needs internet access).")
    elif age > FEED_STALE_SEC:
        rep.add("feeds", "Threat feeds", "warn", f"Feeds were last updated {_hours(age)} ago.",
                "Policy & Rollback: choose Update now and check that automatic updates are on.")
    else:
        rep.add("feeds", "Threat feeds", "ok",
                f"{_count_lines(blocklist)} blocked addresses, updated {_hours(age)} ago.")

    # 6. DNS blocking.
    dns = cfg.get("dns", {}) if isinstance(cfg.get("dns"), dict) else {}
    dns_setting = dns.get("blocking", "off")
    if dns_setting in ("custom", "all"):
        if not (enabled and mode == "enforce"):
            rep.add("dns", "DNS blocking", "info", "Set, but it only takes effect in Enforce mode.")
        elif not p["dnsbl"].is_file():
            rep.add("dns", "DNS blocking", "warn", "Set, but the block list has not been written yet.",
                    "Dashboard: choose Apply. If it stays like this, check the Apply result for a DNS error.")
        else:
            count = sum(1 for line in p["dnsbl"].read_text(encoding="utf-8", errors="replace").splitlines()
                        if "always_nxdomain" in line)
            if not _pid_alive(p["unbound_pid"]):
                rep.add("dns", "DNS blocking", "warn",
                        f"{count} domains are listed, but the Unbound resolver is not running.",
                        "Services > Unbound DNS: enable it, and point your devices (DHCP DNS server) at this firewall.")
            elif dns_setting == "all" and count == 0:
                rep.add("dns", "DNS blocking", "warn", "No feed domains are blocked yet.",
                        "Policy & Rollback: choose Update now to download the domain feeds.")
            else:
                rep.add("dns", "DNS blocking", "ok", f"{count} domains blocked in Unbound.")
    else:
        rep.add("dns", "DNS blocking", "info", "Off. Known malware and phishing domains still resolve.",
                "Dashboard: set Block bad domains in DNS to include the domain feeds (works in Enforce mode).")

    # 7. Behaviour checks need Suricata's EVE log.
    if enabled and modules.get("heuristics", True) and "heuristics" in built:
        eve_age = _age(p["eve"], ts)
        if eve_age is None:
            rep.add("eve", "Suricata events", "warn", "Suricata's EVE log was not found, so behaviour checks see nothing.",
                    "Services > Intrusion Detection: enable it with EVE syslog/file output for alerts, DNS, TLS and flows.")
        elif eve_age > EVE_STALE_SEC:
            rep.add("eve", "Suricata events", "warn", f"Suricata's EVE log has not changed for {_hours(eve_age)}.",
                    "Check that Intrusion Detection is running and listening on the right interfaces.")
        else:
            rep.add("eve", "Suricata events", "ok", "Suricata is writing events.")

    # 8. Application detection prerequisites.
    if enabled and modules.get("dpi", True):
        if "dpi" not in built:
            rep.add("dpi", "Application detection", "info", "This package was built without it (lite).",
                    "Install the full package if you need it, or switch the module off.")
        elif not glob.glob(ndpi_glob):
            rep.add("dpi", "Application detection", "warn", "The ndpi library is not installed.",
                    "Run pkg install ndpi as root, or switch the module off on the Dashboard.")
        else:
            iface = ""
            try:
                for line in p["dpid_conf"].read_text(encoding="utf-8").splitlines():
                    if line.startswith("iface="):
                        iface = line.split("=", 1)[1].strip()
            except OSError:
                pass
            if not iface:
                rep.add("dpi", "Application detection", "warn", "No interface is chosen, so it stays idle.",
                        "Inspection: pick the DPI interface.")
            else:
                rep.add("dpi", "Application detection", "ok", f"Watching {iface}.")

    # 9. Enforcer.
    if enabled:
        if p["enforcer_sock"].exists():
            rep.add("enforcer", "Enforcer", "ok", "Running; bans and table updates can be applied.")
        else:
            rep.add("enforcer", "Enforcer", "fail", "The enforcer is not running, so no ban can be applied.",
                    "Dashboard: choose Apply, or Start for karamazov_enforcer, and check System > Log Files.")

    # 10. Memory.
    total = physical_mb()
    if total:
        need = int(general.get("memoryCapMb", 4096)) + SURICATA_MB
        inspection = cfg.get("inspection", {}) if isinstance(cfg.get("inspection"), dict) else {}
        if modules.get("antivirus", True) and "av" in built and inspection.get("clamdMode", "local") == "local":
            need += LOCAL_CLAMAV_MB
        if total < need:
            rep.add("memory", "Memory", "warn",
                    f"About {need} MiB is planned (Karamazov's budget, Suricata and local ClamAV) on {total} MiB of RAM.",
                    "Lower the memory budget, use a remote ClamAV, switch off modules you do not need, or install the lite package.")
        else:
            rep.add("memory", "Memory", "ok", f"{total} MiB of RAM for about {need} MiB planned.")

    return rep.as_dict()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Karamazov NGFW setup check")
    for key, default in DEFAULT_PATHS.items():
        parser.add_argument("--" + key.replace("_", "-"), default=default)
    args = parser.parse_args(argv)
    paths = {key: getattr(args, key) for key in DEFAULT_PATHS}
    print(json.dumps(run_checks(paths), separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
