#!/usr/bin/env python3
"""Graduated per-VLAN responder, enforcer IPC client, and RFC 5424 syslog shipper."""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import socket
import sys
from typing import Any, Callable

from detectors import Finding, sanitize_telemetry_text

# own_addresses.py lies beside the enforcer: in the sources, on OPNsense and on OpenWrt.
for _dir in ("karamazov-enforcer", ".", "enforcer"):
    sys.path.append(str(Path(__file__).resolve().parent.parent / _dir))
from own_addresses import is_own  # noqa: E402

LOGGER = logging.getLogger("karamazov-heuristics.responder")
ALERT_ONLY_DETECTOR_PREFIX = "ml_"

DEFAULT_ENFORCER_SOCK = Path("/var/run/karamazov/enforcer.sock")
# Empty means "no syslog server": findings stay local. A placeholder address here
# would ship internal IPs and host names over plain UDP toward the default route.
DEFAULT_SYSLOG_HOST = ""
DEFAULT_SYSLOG_PORT = 514
MAX_SYSLOG_UDP_BYTES = 8192
_SYSLOG_IDENT_UNSAFE_RE = re.compile(r"[^a-zA-Z0-9._-]")

VALID_ZONE_MODES = frozenset({"disabled", "monitor", "enforce"})

# No built-in zones: the admin defines them. Unknown zones get the responder's default mode.

_DOC_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
_REASON_UNSAFE_RE = re.compile(r"[^a-zA-Z0-9_.:-]")

EnforcerSender = Callable[[dict[str, Any]], Any]
SyslogSender = Callable[[bytes, str, int], Any]


def _is_external_ip(raw_ip: str) -> bool:
    if not raw_ip:
        return False
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if any(addr in doc for doc in _DOC_TEST_NETS):
        return True
    if addr.version == 4 and addr in _CGNAT_NET:
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _select_ban_target(
    src_ip: str,
    dst_ip: str,
    allow_internal_ban: bool,
    is_inside: Callable[[str], bool] = lambda _ip: False,
) -> tuple[str | None, bool]:
    """Select malicious target IP, preferring external IP over internal RFC 1918.

    is_inside: true for an address of the network's own. Own devices can have public addresses, so when neither side is
    known as one's own, nothing says which of them is the device, and nothing is blocked.
    """
    # is_own: to a sensor on the internet side, this machine is one end of every connection of what is behind it.
    outside = [ip for ip in (dst_ip, src_ip) if _is_external_ip(ip) and not is_inside(ip) and not is_own(ip)]
    if len(outside) == 1 and src_ip and dst_ip:
        return outside[0], False
    if allow_internal_ban and src_ip and not outside and not is_own(src_ip):
        return src_ip, True
    return None, False


def _sanitize_enforcer_reason(detector: str, mitre_id: str) -> str:
    raw = f"{detector}_{mitre_id}" if mitre_id else detector
    cleaned = _REASON_UNSAFE_RE.sub("_", raw).lstrip("-")[:64]
    return cleaned or "heuristic_alert"


def default_enforcer_sender(
    payload: dict[str, Any],
    sock_path: str | os.PathLike[str] = DEFAULT_ENFORCER_SOCK,
    timeout_sec: float = 2.0,
) -> dict[str, Any] | None:
    """Send a newline-delimited JSON IPC command to karamazov-enforcer."""
    path = Path(sock_path)
    if not path.exists():
        return None
    raw_line = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout_sec)
            conn.connect(str(path))
            conn.sendall(raw_line)
            resp = conn.recv(4096)
        if resp:
            return json.loads(resp.decode("utf-8", errors="replace").splitlines()[0])
    except (OSError, ValueError, RecursionError) as exc:
        LOGGER.warning("Enforcer IPC error: %s", exc)
    return None


def _sanitize_syslog_ident(value: Any, fallback: str, max_len: int = 48) -> str:
    if not isinstance(value, str):
        value = str(value) if value is not None else ""
    cleaned = _SYSLOG_IDENT_UNSAFE_RE.sub("", value)[:max_len]
    return cleaned or fallback


def _resolve_syslog_ip(host: Any) -> tuple[str, int] | None:
    """Validate IP literal host without blocking DNS getaddrinfo calls."""
    if not isinstance(host, str):
        return None
    candidate = host.strip()
    if not candidate:
        return None
    if candidate.lower() == "localhost":
        candidate = "127.0.0.1"
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, candidate)
            return candidate, family
        except OSError:
            continue
    return None


def default_syslog_sender(msg_bytes: bytes, host: str, port: int) -> None:
    """Transmit an RFC 5424 syslog datagram over UDP with strict host/port/size bounds."""
    if isinstance(port, bool) or not isinstance(port, int):
        try:
            port_int = int(port)
        except (TypeError, ValueError):
            return
    else:
        port_int = port
    if not (1 <= port_int <= 65535):
        return

    resolved = _resolve_syslog_ip(host)
    if resolved is None:
        return
    ip_str, family = resolved

    payload = msg_bytes[:MAX_SYSLOG_UDP_BYTES] if len(msg_bytes) > MAX_SYSLOG_UDP_BYTES else msg_bytes
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.0)
            sock.sendto(payload, (ip_str, port_int))
    except OSError as exc:
        LOGGER.warning("Syslog UDP send failed (%s:%s): %s", ip_str, port_int, exc)


def format_rfc5424_syslog(
    finding: Finding,
    action: str,
    zone_mode: str,
    crowdsec_push: bool = False,
    hostname: str | None = None,
    app_name: str = "karamazov-heuristics",
    pid: int | None = None,
) -> bytes:
    """Format a Finding as an RFC 5424 structured JSON syslog message (<= 8192B). PRI is <132>, a warning, or <134>,
    information, for a mere hint of the device model."""
    iso_ts = datetime.fromtimestamp(finding.ts, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )
    safe_host = _sanitize_syslog_ident(hostname or socket.gethostname(), "karamazov", max_len=64)
    safe_app = _sanitize_syslog_ident(app_name, "karamazov-heuristics", max_len=48)
    proc_id = os.getpid() if pid is None else int(pid)
    header = f"<{134 if finding.evidence.get('hint') is True else 132}>1 {iso_ts} {safe_host} {safe_app} {proc_id} - - "

    payload = {
        "ts": finding.ts,
        "detector": finding.detector,
        "mitre_id": finding.mitre_id,
        "score": finding.score,
        "src_ip": finding.src_ip,
        "dst_ip": finding.dst_ip,
        "dst_port": finding.dst_port,
        "proto": finding.proto,
        "vlan_zone": finding.vlan_zone,
        "zone_mode": sanitize_telemetry_text(zone_mode, max_len=16),
        "action": sanitize_telemetry_text(action, max_len=32),
        "crowdsec_push": bool(crowdsec_push),
        "sni": finding.sni,
        "ja4": finding.ja4,
        "summary": finding.summary,
        "evidence": finding.evidence,
    }
    json_str = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    encoded = (header + json_str).encode("utf-8")
    if len(encoded) <= MAX_SYSLOG_UDP_BYTES:
        return encoded

    # Drop heavy evidence first so UDP datagram remains <= MAX_SYSLOG_UDP_BYTES.
    payload.pop("evidence", None)
    json_str = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    encoded = (header + json_str).encode("utf-8")
    if len(encoded) <= MAX_SYSLOG_UDP_BYTES:
        return encoded

    payload["summary"] = sanitize_telemetry_text(finding.summary, max_len=64)
    payload["sni"] = sanitize_telemetry_text(finding.sni, max_len=64)
    payload["ja4"] = sanitize_telemetry_text(finding.ja4, max_len=64)
    json_str = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    return (header + json_str).encode("utf-8")[:MAX_SYSLOG_UDP_BYTES]


class GraduatedResponder:
    """Per-VLAN policy evaluator and graduated response dispatcher."""

    def __init__(
        self,
        zone_modes: dict[str, str] | None = None,
        alert_threshold: int = 40,
        short_ban_threshold: int = 70,
        long_ban_threshold: int = 90,
        short_ban_ttl: int = 900,
        long_ban_ttl: int = 86400,
        allow_internal_ban: bool = False,
        enforcer_sock: str | os.PathLike[str] = DEFAULT_ENFORCER_SOCK,
        enforcer_sender: EnforcerSender | None = None,
        syslog_host: str = DEFAULT_SYSLOG_HOST,
        syslog_port: int = DEFAULT_SYSLOG_PORT,
        syslog_sender: SyslogSender | None = None,
        crowdsec_push: bool = True,
        global_mode: str = "enforce",
        default_mode: str = "monitor",
    ) -> None:
        norm_default = str(default_mode).strip().lower()
        if norm_default not in VALID_ZONE_MODES:
            raise ValueError(f"Invalid default zone mode {default_mode!r}")
        self.default_mode = norm_default
        merged: dict[str, str] = {}
        if zone_modes:
            for zone, mode in zone_modes.items():
                norm_zone = str(zone).strip().upper()
                norm_mode = str(mode).strip().lower()
                if norm_mode not in VALID_ZONE_MODES:
                    raise ValueError(f"Invalid mode {mode!r} for zone {zone!r}")
                merged[norm_zone] = norm_mode

        self.zone_modes = merged
        # The global switch caps every zone: anything but "enforce" means no automatic blocking.
        self.global_mode = "enforce" if str(global_mode).strip().lower() == "enforce" else "monitor"
        self.alert_threshold = int(alert_threshold)
        self.short_ban_threshold = int(short_ban_threshold)
        self.long_ban_threshold = int(long_ban_threshold)
        self.short_ban_ttl = int(short_ban_ttl)
        self.long_ban_ttl = int(long_ban_ttl)
        self.allow_internal_ban = bool(allow_internal_ban)
        self.crowdsec_push = bool(crowdsec_push)
        self.enforcer_sock = Path(enforcer_sock)
        self._enforcer_sender: EnforcerSender = enforcer_sender or (
            lambda payload: default_enforcer_sender(payload, sock_path=self.enforcer_sock)
        )
        self.syslog_host = str(syslog_host)
        self.syslog_port = int(syslog_port)
        self._syslog_sender: SyslogSender = syslog_sender or default_syslog_sender
        self.is_inside: Callable[[str], bool] = lambda _ip: False  # the engine sets this from the zones

    def _ship_syslog(self, finding: Finding, action: str, mode: str, crowdsec_push: bool) -> None:
        if not self.syslog_host.strip():
            return
        msg = format_rfc5424_syslog(finding, action=action, zone_mode=mode, crowdsec_push=crowdsec_push)
        self._syslog_sender(msg, self.syslog_host, self.syslog_port)

    def get_zone_mode(self, vlan_zone: str) -> str:
        """Return the mode for a zone; zones not configured (UNZONED included) get the default."""
        mode = self.zone_modes.get(vlan_zone.strip().upper(), self.default_mode)
        if mode == "enforce" and self.global_mode != "enforce":
            return "monitor"
        return mode

    def ban_target(self, finding: Finding) -> str:
        """The address a block for this finding would hit, "" when there is none."""
        return _select_ban_target(finding.src_ip, finding.dst_ip, self.allow_internal_ban, self.is_inside)[0] or ""

    def handle_finding(self, finding: Finding, hold: str = "", ship: bool = True) -> dict[str, Any]:
        """Apply VLAN zone policy and graduated score thresholds to a Finding.

        hold: why this finding must not block, whatever its score. ship: False for a repeat, which
        may renew a block but is not news for the syslog server.
        """
        mode = self.get_zone_mode(finding.vlan_zone)
        if mode == "disabled":
            return {
                "action": "disabled",
                "zone_mode": mode,
                "enforced": False,
                "crowdsec_push": False,
            }

        if finding.score < self.alert_threshold:
            return {
                "action": "below_threshold",
                "zone_mode": mode,
                "enforced": False,
                "crowdsec_push": False,
            }

        if mode == "monitor":
            # Record what Enforce mode would have done, so the switch can be judged on evidence.
            would_ban = (not hold and finding.score >= self.short_ban_threshold
                         and not str(finding.detector).startswith(ALERT_ONLY_DETECTOR_PREFIX))
            if would_ban:
                action = "monitor_would_ban_long" if finding.score >= self.long_ban_threshold else "monitor_would_ban_short"
            else:
                action = "monitor_alert"
            if ship:
                self._ship_syslog(finding, action, mode, False)
            return {
                "action": action,
                "zone_mode": mode,
                "enforced": False,
                "crowdsec_push": False,
            }

        # Anomaly-model findings are evidence, never a ban on their own: a model fitted on one
        # network's traffic can be wrong in ways a signature cannot. They alert at any score.
        if hold or finding.score < self.short_ban_threshold or str(finding.detector).startswith(ALERT_ONLY_DETECTOR_PREFIX):
            action = "alert"
            if ship:
                self._ship_syslog(finding, action, mode, False)
            return {
                "action": action,
                "zone_mode": mode,
                "enforced": False,
                "crowdsec_push": False,
            }

        is_long = finding.score >= self.long_ban_threshold
        action = "kill_ban_long" if is_long else "kill_ban_short"
        ttl = self.long_ban_ttl if is_long else self.short_ban_ttl
        crowdsec_push = bool(is_long) and self.crowdsec_push

        target_ip, use_allow_internal = _select_ban_target(
            finding.src_ip,
            finding.dst_ip,
            allow_internal_ban=self.allow_internal_ban,
            is_inside=self.is_inside,
        )
        enforced = False
        if target_ip is not None:
            reason = _sanitize_enforcer_reason(finding.detector, finding.mitre_id)
            self._enforcer_sender({"action": "kill_state", "ip": target_ip})
            ban_resp = self._enforcer_sender(
                {
                    "action": "ban",
                    "ip": target_ip,
                    "ttl": ttl,
                    "reason": reason,
                    "allow_internal": use_allow_internal,
                    "crowdsec_sync": crowdsec_push,
                    # Automatic bans grow for addresses that come back after an earlier one.
                    "escalate": True,
                }
            )
            enforced = isinstance(ban_resp, dict) and ban_resp.get("ok") is True

        if ship:
            self._ship_syslog(finding, action, mode, crowdsec_push)
        return {
            "action": action,
            "zone_mode": mode,
            "enforced": enforced,
            "target_ip": target_ip,
            "ttl": ttl,
            "crowdsec_push": crowdsec_push,
        }
