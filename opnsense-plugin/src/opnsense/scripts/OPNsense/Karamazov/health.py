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
import pwd
import re
import stat
import sys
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
    "dpi_stats": "/var/run/karamazov/dpi-stats.json",
    "clamav_failed": "/var/run/karamazov/clamav-failed.json",
    "dns_pending": "/var/db/karamazov/dns-reload.pending",
    "ndpi_glob": "/usr/local/lib/libndpi.so*",
    "db": "/var/db/karamazov/karamazov.db",
    "model_dir": "/var/db/karamazov/models",
}

BASE_PROTECTED = {"127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"}
FEED_STALE_SEC = 48 * 3600
CLAMAV_FAILED_SEC = 3600
EVE_STALE_SEC = 15 * 60
# Two missed saves of the per-device model, plus an hour.
ADAPTIVE_STALE_SEC = 13 * 3600
# karamazov-dpid rewrites dpi-stats.json every 5 seconds while it runs.
DPI_HEARTBEAT_STALE_SEC = 60
# Share of packets the kernel dropped before dpid read them that is worth telling the user about.
DPI_DROP_WARN_SHARE = 0.01
LOCAL_CLAMAV_MB = 1400
MAX_SERVICE_JSON = 32 << 20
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


def _load_service_json(path: Path) -> dict[str, Any]:
    """A file that the service user wrote. This check runs as root, so it opens nothing but a plain file."""
    _ctl()  # puts the ml directory on the path
    from adaptive_model import open_plain  # noqa: PLC0415

    try:
        with open_plain(path) as fh:
            data = json.loads(fh.read(MAX_SERVICE_JSON))
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _count(value: Any) -> int:
    return value if type(value) is int and value > 0 else 0


def _capture_states(stats: dict[str, Any]) -> list[tuple[str, str, int, int]]:
    """(name, state, packets, dropped) of each interface that karamazov-dpid reports."""
    rows = stats.get("interfaces")
    return [(r["name"], str(r.get("state")), _count(r.get("packets")), _count(r.get("dropped")))
            for r in (rows if isinstance(rows, list) else [])[:16]
            if isinstance(r, dict) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,31}", str(r.get("name")))]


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


def _ctl():
    """karamazovctl, imported on demand: the setup check shares its service and build predicates."""
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import karamazovctl  # noqa: PLC0415

    return karamazovctl


def _adaptive_status(model_dir: Path) -> dict[str, Any]:
    _ctl()  # puts the ml directory on the path
    import adaptive_model  # noqa: PLC0415

    return adaptive_model.adaptive_status(model_dir)


def _foreign_database_file(db: Path) -> str:
    """The database, or a file SQLite keeps beside it, when it is a link or not the service user's: then nothing is stored."""
    try:
        owner = pwd.getpwnam("_karamazov").pw_uid
    except KeyError:
        return ""
    for suffix in ("", "-wal", "-shm"):
        try:
            info = os.lstat(f"{db}{suffix}")
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner:
            return f"{db.name}{suffix}"
    return ""


def _enforcer_ping(sock: Path) -> dict[str, Any]:
    return _ctl()._send_enforcer_ipc(sock, {"action": "ping"})


def _karamazov_rss_mb() -> int | None:
    """Resident memory of the running Karamazov daemons, from ps (FreeBSD and Linux)."""
    import subprocess  # noqa: PLC0415

    try:
        out = subprocess.run(["ps", "-ax", "-o", "rss=", "-o", "command="], capture_output=True,
                             text=True, timeout=5, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    total_kb = 0
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit() and "karamazov" in parts[1] and "health.py" not in parts[1]:
            total_kb += int(parts[0])
    return total_kb // 1024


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
               physical_mb: Callable[[], int | None] = _physical_mb,
               enforcer_ping: Callable[[Path], dict[str, Any]] = _enforcer_ping,
               karamazov_rss_mb: Callable[[], int | None] = _karamazov_rss_mb) -> dict[str, Any]:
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

    inspection = cfg.get("inspection", {}) if isinstance(cfg.get("inspection"), dict) else {}
    unscanned = [str(name) for z in active if z.get("icap") for name in z.get("dynamic") or []]
    if enabled and inspection.get("enableIcap") and unscanned:
        rep.add("icap_zones", "Web proxy scanning", "warn",
                "Devices are not scanned through the proxy where the interface gets its network from the provider: "
                + ", ".join(unscanned[:8]) + ".",
                "Give the interface a static network, or keep the proxy from listening on these addresses.")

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
        records = _load_json(p["feeds_dir"] / "feeds_metadata.json").get("feeds", {})
        records = records if isinstance(records, dict) else {}
        stale = sorted(k for k, v in records.items() if isinstance(v, dict) and v.get("status") == "stale_cached")
        failed = sorted(k for k, v in records.items() if isinstance(v, dict) and v.get("status") == "failed")
        base = f"{_count_lines(blocklist)} blocked addresses, updated {_hours(age)} ago."
        if stale or failed:
            parts = []
            if stale:
                parts.append("using the last good copy of " + ", ".join(stale[:6]))
            if failed:
                parts.append("not available: " + ", ".join(failed[:6]))
            rep.add("feeds", "Threat feeds", "warn", base + " Some feeds did not update: " + "; ".join(parts) + ".",
                    "Policy & Rollback, Feed status shows the reason. A feed that keeps failing can be turned off.")
        else:
            rep.add("feeds", "Threat feeds", "ok", base)

    # 6. DNS blocking.
    dns = cfg.get("dns", {}) if isinstance(cfg.get("dns"), dict) else {}
    dns_setting = dns.get("blocking", "off")
    if p["dns_pending"].is_file() and dns_setting in ("custom", "all"):
        rep.add("dns", "DNS blocking", "warn",
                "The last Unbound reload failed, so the resolver may still use the previous block list.",
                "Dashboard: choose Apply to retry. If it fails again, check Services > Unbound DNS and its log.")
    elif dns_setting in ("custom", "all"):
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

    # 8. Application detection: built with capture, library present, interface chosen, daemon alive.
    if enabled and modules.get("dpi", True):
        capture = _ctl().build_has_capture(p["build"])
        if "dpi" not in built:
            rep.add("dpi", "Application detection", "info", "This package was built without it (lite).",
                    "Install the full package if you need it, or switch the module off.")
        elif not capture:
            rep.add("dpi", "Application detection", "warn",
                    "This build has no packet capture (it was built without nDPI), so application detection cannot run.",
                    "Install the full release package, which is built with nDPI, or switch the module off.")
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
            stats_age = _age(p["dpi_stats"], ts)
            stats = _load_service_json(p["dpi_stats"])
            if not iface:
                rep.add("dpi", "Application detection", "warn", "No interface is chosen, so it stays idle.",
                        "Inspection: pick the DPI interfaces.")
            elif stats_age is None or stats_age > DPI_HEARTBEAT_STALE_SEC:
                rep.add("dpi", "Application detection", "warn",
                        f"Set to watch {iface}, but karamazov-dpid is not reporting (no recent heartbeat).",
                        "Dashboard: choose Apply, or Start karamazov_dpid, then check System > Log Files.")
            elif stats.get("capture") is False:
                rep.add("dpi", "Application detection", "warn",
                        f"karamazov-dpid is running on {iface} but without packet capture.",
                        "Install the full release package, which is built with nDPI.")
            else:
                packets = _count(stats.get("packets_total"))
                dropped = _count(stats.get("kernel_dropped"))
                share = dropped / float(packets + dropped) if packets + dropped else 0.0
                states = _capture_states(stats)
                iface = ", ".join(n for n, state, _p, _d in states if state == "watching") or iface.replace(" ", ", ")
                absent = [n for n, state, _p, _d in states if state == "missing"]
                strange = [n for n, state, _p, _d in states if state == "unreadable"]
                worst = max(states, key=lambda r: r[3], default=("", "", 0, 0))
                if absent or strange:
                    rep.add("dpi", "Application detection", "warn",
                            f"Watching {iface}, but not " + ", ".join(
                                [f"{n} (not there or down)" for n in absent] + [f"{n} (a kind it cannot read)" for n in strange]) + ".",
                            "Bring the interface up and choose Apply on the Dashboard, or take it off the list on the Inspection page.")
                elif share > DPI_DROP_WARN_SHARE:
                    rep.add("dpi", "Application detection", "warn",
                            f"Watching {iface}, but {share:.1%} of packets were dropped before inspection "
                            f"({dropped} of {packets + dropped}{', most on ' + worst[0] if len(states) > 1 else ''}).",
                            "The firewall is too busy for full inspection: take the busiest interface off the list on the "
                            "Inspection page.")
                else:
                    rep.add("dpi", "Application detection", "ok", f"Watching {iface}; {packets} packets seen.")

    # 9. Enforcer: the socket must exist, be a socket, and answer a ping.
    if enabled:
        sock = p["enforcer_sock"]
        try:
            is_sock = stat.S_ISSOCK(sock.stat().st_mode)
        except OSError:
            is_sock = None
        if is_sock is None:
            rep.add("enforcer", "Enforcer", "fail", "The enforcer is not running, so no ban can be applied.",
                    "Dashboard: choose Apply, or Start for karamazov_enforcer, and check System > Log Files.")
        elif not is_sock:
            rep.add("enforcer", "Enforcer", "fail", f"{sock} is not a socket, so the enforcer cannot be reached.",
                    "Stop karamazov_enforcer, remove that file, then Start it again.")
        else:
            reply = enforcer_ping(sock)
            if reply.get("ok") and reply.get("status") == "pong":
                rep.add("enforcer", "Enforcer", "ok",
                        f"Running and answering; {int(reply.get('active_bans', 0) or 0)} active bans.")
            else:
                rep.add("enforcer", "Enforcer", "fail",
                        "The enforcer's socket exists but it is not answering, so bans cannot be applied.",
                        "Dashboard: Restart karamazov_enforcer, then check System > Log Files.")

    # 10. Anomaly model: which one is live, is it calibrated for this network, is it learning.
    model_file = p["model_dir"] / "active.karamazovml"
    try:
        _ctl()
        from adaptive_model import open_plain  # noqa: PLC0415

        with open_plain(model_file) as fh:
            header = fh.read(80)
        sha = header[48:80].hex() if len(header) == 80 and header[:4] == b"AGML" else ""
    except OSError:
        sha = ""
    learning = general.get("mlSelfLearning") is True
    if not sha:
        rep.add("ml", "Anomaly model", "warn", "No valid model is installed, so unusual traffic is not scored.",
                "Policy & Rollback: choose Factory model.")
    else:
        calibrated = sha in _load_service_json(p["model_dir"] / "calibration.json")
        state = _load_service_json(p["model_dir"] / "self-learn.json")
        last = state.get("last_result", {}) if isinstance(state.get("last_result"), dict) else {}
        reservoir = _load_service_json(p["model_dir"] / "flow-reservoir.json")
        samples = len(reservoir.get("vectors", [])) if isinstance(reservoir.get("vectors"), list) else 0
        if calibrated:
            detail = "Learned from this network's traffic; unusual flows are judged against it."
        else:
            detail = "Factory model: it reports only very unusual flows, because it has not seen this network."
        if learning:
            if last.get("status") == "rejected":
                detail += " The last learning attempt was not used: " + str(last.get("reason", ""))[:120]
            elif not calibrated:
                detail += f" Self-learning is collecting: {samples} of about 2000 flows so far, over at least a day."
        status = "ok" if (calibrated or not learning) else "info"
        rep.add("ml", "Anomaly model", status, detail,
                "" if learning else "Optional: Settings, Machine learning, turn on self-learning.")

    if enabled and modules.get("heuristics", True) and (foreign := _foreign_database_file(p["db"])):
        rep.add("findings_db", "Findings", "fail", f"New findings may not be stored: {foreign} is a link or was not made by Karamazov.",
                "Dashboard: Restart karamazov_heuristics, which sets it aside. Nothing in normal use makes such a file, so check "
                "what else runs on the firewall.")

    # The per-device model saves its state every six hours; that file is all this page can see of it.
    if general.get("mlAdaptive") is True and enabled and modules.get("heuristics", True):
        # Numbers only, apart from the two words: the rest goes into sentences and sums below.
        st = {k: v for k, v in _adaptive_status(p["model_dir"]).items()
              if k in ("phase", "note") or (type(v) in (int, float) and v == v)}
        phase, age = st["phase"], ts - st.get("saved_at", ts)
        errors, crowded = st.get("errors", 0), st.get("ignored_hosts", 0)
        if phase == "unreadable" or st.get("note") == "state_reset":
            rep.add("ml_devices", "Device behaviour", "warn",
                    "What it had learned could not be read, so it is learning again and stays quiet for 24 hours.",
                    "Nothing to do unless this returns; then check the disk and System > Log Files.")
        elif phase == "starting":
            rep.add("ml_devices", "Device behaviour", "info",
                    "Nothing saved yet. The first save comes ten minutes after karamazov_heuristics starts.",
                    "If this stays, look in System > Log Files for \"Adaptive model unavailable\".")
        elif age > ADAPTIVE_STALE_SEC:
            rep.add("ml_devices", "Device behaviour", "warn",
                    f"Its state was last saved {_hours(age)} ago; it should be saved every 6 hours.",
                    "Dashboard: Restart karamazov_heuristics, then check free disk space.")
        elif errors:
            rep.add("ml_devices", "Device behaviour", "warn",
                    f"It is running, but {errors} events could not be used.",
                    "System > Log Files shows the first errors; please report them.")
        elif phase == "watching":
            rep.add("ml_devices", "Device behaviour", "ok",
                    f"Watching {st.get('devices', 0)} devices; {st.get('alerts', 0)} alerts so far, "
                    f"{st.get('muted', 0)} repeats held back, {st.get('folded', 0)} merged into a network-wide notice."
                    + (f" {crowded} events came from devices beyond its limit." if crowded else ""))
        else:
            rep.add("ml_devices", "Device behaviour", "info",
                    f"Learning what is normal here ({st.get('uptime_hours', 0):.0f} hours so far); alerts start after 24 hours "
                    "and at least 200 finished ten-minute windows.")

    # 11. Memory. The budget is a sizing estimate, not an enforced limit: compare it with the RAM
    # and with what the daemons really use.
    total = physical_mb()
    budget = int(general.get("memoryCapMb", 4096))
    avd_on = enabled and modules.get("antivirus", True) is not False and "av" in built
    clamav_local = _ctl().local_clamav_wanted(cfg, avd_on)
    failed = _age(Path(p["clamav_failed"]), now) if avd_on else None
    if failed is not None and failed < CLAMAV_FAILED_SEC:
        why = str(_load_service_json(Path(p["clamav_failed"])).get("error") or "no answer")[:200]
        rep.add("clamav", "ClamAV", "warn", f"ClamAV did not scan every file within the last hour ({why}). These files had the other checks only.",
                "This passes by itself while ClamAV loads new signatures. Otherwise see whether it runs and has enough memory.")
    need = budget + SURICATA_MB + (LOCAL_CLAMAV_MB if clamav_local else 0)
    used = karamazov_rss_mb() if enabled else None
    parts = "Karamazov's estimate, Suricata" + (" and local ClamAV" if clamav_local else "")
    if total and total < need:
        rep.add("memory", "Memory", "warn",
                f"About {need} MiB is estimated ({parts}) on {total} MiB of RAM.",
                "Lower the memory estimate, use a remote ClamAV or switch its stage off, switch off modules you "
                "do not need, or install the lite package.")
    elif used is not None and used > budget:
        rep.add("memory", "Memory", "warn",
                f"Karamazov's daemons use {used} MiB, more than the {budget} MiB estimate.",
                "Raise the estimate to match, or switch off modules you do not need. The estimate is not enforced.")
    elif total:
        detail = f"{total} MiB of RAM for about {need} MiB estimated ({parts})."
        if used is not None:
            detail += f" The daemons use {used} MiB now."
        rep.add("memory", "Memory", "ok", detail)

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
