#!/usr/bin/env python3
"""Privilege-separated Karamazov NGFW enforcer daemon and anti-lockout guard."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Union

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
CmdRunner = Callable[[list[str]], Any]

DEFAULT_PROTECTED_NETS_PATH = Path("/usr/local/etc/karamazov/protected-nets.conf")
DEFAULT_SOCKET_PATH = Path("/var/run/karamazov/enforcer.sock")
KARAMAZOV_PF_ANCHOR = "karamazov"
KARAMAZOV_FEED_BAN_TABLE = "karamazov_feed_ban"
# Fixed path written by update_feeds.py; never taken from an IPC message.
FEED_BLOCKLIST_PATH = "/var/db/karamazov/feeds/karamazov-blocklist.txt"
KARAMAZOV_CUSTOM_BAN_TABLE = "karamazov_custom_ban"
# Fixed path written by custom_lists.py after it strips protected networks.
CUSTOM_BLOCKLIST_PATH = "/var/db/karamazov/custom/blocklist.txt"
KARAMAZOV_BAN_TABLE = "karamazov_ban"
_PF_IDENT_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}\Z")

MIN_TTL_SEC = 60
MAX_TTL_SEC = 2592000
DEFAULT_TTL_SEC = 900
MAX_ACTIVE_BANS = 65536
MAX_IPC_LINE_BYTES = 4096
MAX_IPC_WORKERS = 8
MAX_CONN_DEADLINE_SEC = 10.0
MAX_REQUESTS_PER_CONN = 64
DEFAULT_REASON = "unspecified"

ALLOWED_ACTIONS = frozenset({"ban", "unban", "kill_state", "list", "expire", "reload_feed_table", "reload_custom_table"})

TARGET_ALLOWLIST_RE = re.compile(r"^[0-9a-fA-F.:/]{2,49}\Z")
REASON_UNSAFE_RE = re.compile(r"[^a-zA-Z0-9_.:-]")
REASON_ALLOWLIST_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,64}\Z")

IMMUTABLE_BASE_PROTECTED_NETS: frozenset[IPNetwork] = frozenset(
    (
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("169.254.0.0/16"),  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("0.0.0.0/32"),
        ipaddress.ip_network("::/128"),
        ipaddress.ip_network("224.0.0.0/4"),  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
        ipaddress.ip_network("ff00::/8"),
        ipaddress.ip_network("255.255.255.255/32"),
    )
)

# RFC 5737 / RFC 3849 documentation prefixes are marked is_private=True in
# Python 3.12+ IANA special-purpose tables; exclude them from the generic
# RFC 1918 auto-ban filter unless explicitly listed in site protected nets.
_DOC_TEST_NETS: frozenset[IPNetwork] = frozenset(
    (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    )
)
_INTERNAL_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
_V4_MAPPED_V6_NET = ipaddress.ip_network("::ffff:0.0.0.0/96")

try:
    import grp
except ImportError:  # pragma: no cover
    grp = None  # type: ignore[assignment]

LOGGER = logging.getLogger("karamazov-enforcer")


def default_cmd_runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
    """Execute a validated command list without shell interpolation."""
    return subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )


def load_protected_nets(
    path: str | os.PathLike[str] = DEFAULT_PROTECTED_NETS_PATH,
) -> frozenset[IPNetwork]:
    """Load immutable site-specific protected CIDRs from configuration file."""
    conf_path = Path(path)
    if not conf_path.is_file():
        LOGGER.warning("Protected nets file not found: %s", conf_path)
        return frozenset()

    loaded: list[IPNetwork] = []
    with conf_path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped:
                continue
            if not TARGET_ALLOWLIST_RE.match(stripped):
                raise ValueError(
                    f"Invalid protected network token at {conf_path}:{line_no}: {stripped!r}"
                )
            loaded.append(ipaddress.ip_network(stripped, strict=False))
    return frozenset(loaded)


def validate_target_network(raw_target: Any) -> IPNetwork:
    """Strictly validate an IP/CIDR string and enforce minimum prefix bounds."""
    if not isinstance(raw_target, str):
        raise ValueError("Target must be a string")
    if not TARGET_ALLOWLIST_RE.match(raw_target):
        raise ValueError("Target contains disallowed characters or length")

    net = ipaddress.ip_network(raw_target, strict=False)
    if net.version == 4 and net.prefixlen < 24:
        raise ValueError(f"IPv4 prefix /{net.prefixlen} is too broad (minimum /24)")
    if net.version == 6 and net.prefixlen < 64:
        raise ValueError(f"IPv6 prefix /{net.prefixlen} is too broad (minimum /64)")
    return net


def sanitize_reason(reason: Any, default: str = DEFAULT_REASON) -> str:
    """Sanitize a ban reason string to strict safe characters without leading dashes."""
    safe_default = default if (isinstance(default, str) and default and not default.startswith("-")) else DEFAULT_REASON
    if not isinstance(reason, str) or not reason:
        return safe_default
    cleaned = REASON_UNSAFE_RE.sub("_", reason).lstrip("-")[:64].lstrip("-")
    if not cleaned or not REASON_ALLOWLIST_RE.match(cleaned):
        return safe_default
    return cleaned


def clamp_ttl(raw_ttl: Any) -> int:
    """Parse and clamp a ban TTL to [MIN_TTL_SEC, MAX_TTL_SEC]."""
    if raw_ttl is None:
        return DEFAULT_TTL_SEC
    if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, (int, float)):
        raise ValueError("TTL must be numeric")
    if isinstance(raw_ttl, float) and not math.isfinite(raw_ttl):
        raise ValueError("TTL must be finite")
    ttl_int = int(raw_ttl)
    return max(MIN_TTL_SEC, min(MAX_TTL_SEC, ttl_int))


def _extract_v4_mapped(net: IPNetwork) -> ipaddress.IPv4Network | None:
    if net.version != 6 or not net.overlaps(_V4_MAPPED_V6_NET):
        return None
    if net.prefixlen < 96:
        return None
    mapped_addr = net.network_address.ipv4_mapped
    if mapped_addr is None:
        return None
    return ipaddress.IPv4Network((mapped_addr, net.prefixlen - 96), strict=False)


def _is_non_doc_private(net: IPNetwork) -> bool:
    if not net.is_private:
        return False
    return not any(net.overlaps(doc) for doc in _DOC_TEST_NETS)


def classify_target_block(
    net: IPNetwork,
    allow_internal: bool = False,
    site_protected_nets: frozenset[IPNetwork] = frozenset(),
) -> str | None:
    """Return block reason ('blocked_protected' or 'blocked_internal_default') or None."""
    protected = IMMUTABLE_BASE_PROTECTED_NETS | site_protected_nets
    mapped_v4 = _extract_v4_mapped(net)

    if net.version == 6 and net.overlaps(_V4_MAPPED_V6_NET) and net.prefixlen < 120:
        return "blocked_protected"

    for p in protected:
        if p.version == net.version and net.overlaps(p):
            return "blocked_protected"
        if mapped_v4 is not None and p.version == 4 and mapped_v4.overlaps(p):
            return "blocked_protected"

    if not allow_internal:
        candidates: list[IPNetwork] = [net]
        if mapped_v4 is not None:
            candidates.append(mapped_v4)
        for cand in candidates:
            is_doc = any(cand.overlaps(doc) for doc in _DOC_TEST_NETS)
            if not is_doc and (
                cand.is_private
                or not cand.is_global
                or (cand.version == 4 and cand.overlaps(_INTERNAL_CGNAT_NET))
                or cand.is_link_local
                or cand.is_loopback
                or cand.is_reserved
                or cand.is_multicast
                or cand.is_unspecified
            ):
                return "blocked_internal_default"

    return None


def is_protected_target(
    net: IPNetwork,
    allow_internal: bool = False,
    site_protected_nets: frozenset[IPNetwork] = frozenset(),
) -> bool:
    """Return True if target network is protected by anti-lockout or default internal guard."""
    return (
        classify_target_block(
            net,
            allow_internal=allow_internal,
            site_protected_nets=site_protected_nets,
        )
        is not None
    )


def _format_kill_target(net: IPNetwork) -> tuple[str, bool]:
    """Return (host_or_cidr, is_single_host) for pfctl -k and cscli flags."""
    is_single_host = (net.version == 4 and net.prefixlen == 32) or (
        net.version == 6 and net.prefixlen == 128
    )
    if is_single_host:
        return str(net.network_address), True
    return str(net), False


def kill_state_commands(net: IPNetwork) -> list[list[str]]:
    """pfctl commands that drop every state to or from the target, in both directions.

    "pfctl -k X" alone only matches states whose source is X, so a connection an internal host
    opened to a banned C2 server would survive the ban. The second form matches destination X.
    """
    target, _ = _format_kill_target(net)
    any_net = "0.0.0.0/0" if net.version == 4 else "::/0"
    return [["pfctl", "-k", target], ["pfctl", "-k", any_net, "-k", target]]


class KaramazovEnforcer:
    """Privilege-separated firewall state and table enforcer."""

    def __init__(
        self,
        protected_nets_path: str | os.PathLike[str] = DEFAULT_PROTECTED_NETS_PATH,
        cmd_runner: CmdRunner | None = None,
        time_fn: Callable[[], float] = time.time,
        max_active_bans: int = MAX_ACTIVE_BANS,
        pf_anchor: str = KARAMAZOV_PF_ANCHOR,
        ban_table: str = KARAMAZOV_BAN_TABLE,
    ) -> None:
        if max_active_bans < 1:
            raise ValueError("max_active_bans must be >= 1")
        if pf_anchor and not _PF_IDENT_RE.match(pf_anchor):
            raise ValueError(f"Invalid pf_anchor: {pf_anchor!r}")
        if not _PF_IDENT_RE.match(ban_table):
            raise ValueError(f"Invalid ban_table: {ban_table!r}")
        self._site_protected_nets: frozenset[IPNetwork] = load_protected_nets(protected_nets_path)
        self._protected_nets: frozenset[IPNetwork] = (
            IMMUTABLE_BASE_PROTECTED_NETS | self._site_protected_nets
        )
        self._cmd_runner: CmdRunner = cmd_runner or default_cmd_runner
        self._time_fn = time_fn
        self.max_active_bans = max_active_bans
        self.pf_anchor = pf_anchor
        self.ban_table = ban_table
        self._lock = threading.Lock()
        self._active_bans: dict[str, dict[str, Any]] = {}

    def _pf_table_cmd(self, subcmd: str, target: str) -> list[str]:
        if self.pf_anchor:
            return ["pfctl", "-a", self.pf_anchor, "-t", self.ban_table, "-T", subcmd, target]
        return ["pfctl", "-t", self.ban_table, "-T", subcmd, target]

    @property
    def protected_nets(self) -> frozenset[IPNetwork]:
        """Immutable snapshot of base and site protected networks."""
        return self._protected_nets

    def is_protected_target(self, net: IPNetwork, allow_internal: bool = False) -> bool:
        """Check whether target is blocked by protected or default internal policy."""
        return is_protected_target(
            net,
            allow_internal=allow_internal,
            site_protected_nets=self._site_protected_nets,
        )

    def _run_cmd(self, argv: list[str]) -> tuple[bool, str]:
        try:
            proc = self._cmd_runner(argv)
        except Exception as exc:  # noqa: BLE001
            LOGGER.error("Command failed (%s): %s", argv[0] if argv else "", exc)
            return False, str(exc)

        rc = getattr(proc, "returncode", 0)
        if rc != 0:
            stderr = getattr(proc, "stderr", "") or ""
            return False, f"exit {rc}: {stderr.strip()}"
        return True, ""

    def _sweep_expired_locked(self, now: float) -> None:
        expired_keys = [
            target for target, meta in self._active_bans.items() if meta["expires_at"] <= now
        ]
        for target in expired_keys:
            ok_del, _ = self._run_cmd(self._pf_table_cmd("delete", target))
            if ok_del:
                self._active_bans.pop(target, None)

    def _evict_if_full_locked(self, now: float) -> tuple[bool, str]:
        self._sweep_expired_locked(now)

        while len(self._active_bans) >= self.max_active_bans:
            oldest_target, _ = min(
                self._active_bans.items(),
                key=lambda item: item[1]["expires_at"],
            )
            ok_del, err_del = self._run_cmd(self._pf_table_cmd("delete", oldest_target))
            if not ok_del:
                return False, err_del
            self._active_bans.pop(oldest_target, None)
        return True, ""

    def _rollback_pf_ban(self, target_str: str) -> None:
        ok_rb, err_rb = self._run_cmd(self._pf_table_cmd("delete", target_str))
        if not ok_rb:
            LOGGER.error("Failed to roll back pf ban for %s: %s", target_str, err_rb)

    def ban(
        self,
        raw_target: Any,
        ttl: Any = DEFAULT_TTL_SEC,
        reason: Any = DEFAULT_REASON,
        allow_internal: bool = False,
        crowdsec_sync: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Validate target and add to pf karamazov_ban table + kill existing states."""
        try:
            net = validate_target_network(raw_target)
        except ValueError as exc:
            return {"ok": False, "status": "invalid_target", "error": str(exc)}

        block_reason = classify_target_block(
            net,
            allow_internal=bool(allow_internal),
            site_protected_nets=self._site_protected_nets,
        )
        if block_reason is not None:
            LOGGER.warning("Rejected ban target %s (%s)", net, block_reason)
            return {"ok": False, "status": block_reason, "target": str(net)}

        try:
            clamped_ttl = clamp_ttl(ttl)
        except ValueError as exc:
            return {"ok": False, "status": "invalid_ttl", "error": str(exc)}

        clean_reason = sanitize_reason(reason)
        target_str = str(net)
        kill_target, is_single_host = _format_kill_target(net)
        ts = self._time_fn() if now is None else float(now)

        with self._lock:
            self._sweep_expired_locked(ts)

            ok_add, err_add = self._run_cmd(self._pf_table_cmd("add", target_str))
            if not ok_add:
                return {"ok": False, "status": "command_failed", "error": err_add}

            for kill_cmd in kill_state_commands(net):
                ok_kill, err_kill = self._run_cmd(kill_cmd)
                if not ok_kill:
                    self._rollback_pf_ban(target_str)
                    return {"ok": False, "status": "command_failed", "error": err_kill}

            if crowdsec_sync:
                cscli_flag = "--ip" if is_single_host else "--range"
                ok_cs, err_cs = self._run_cmd(
                    [
                        "cscli",
                        "decisions",
                        "add",
                        cscli_flag,
                        kill_target,
                        "--duration",
                        f"{clamped_ttl}s",
                        "--type",
                        "ban",
                        "--reason",
                        clean_reason,
                    ]
                )
                if not ok_cs:
                    self._rollback_pf_ban(target_str)
                    return {"ok": False, "status": "command_failed", "error": err_cs}

            if target_str not in self._active_bans and len(self._active_bans) >= self.max_active_bans:
                ok_evict, err_evict = self._evict_if_full_locked(ts)
                if not ok_evict:
                    self._rollback_pf_ban(target_str)
                    return {"ok": False, "status": "ban_table_full", "error": err_evict}

            expires_at = ts + clamped_ttl
            self._active_bans[target_str] = {
                "target": target_str,
                "ttl": clamped_ttl,
                "reason": clean_reason,
                "banned_at": ts,
                "expires_at": expires_at,
                "allow_internal": bool(allow_internal),
            }

        return {
            "ok": True,
            "status": "banned",
            "target": target_str,
            "ttl": clamped_ttl,
            "reason": clean_reason,
            "expires_at": expires_at,
        }

    def unban(self, raw_target: Any) -> dict[str, Any]:
        """Validate target and delete it from pf karamazov_ban table."""
        try:
            net = validate_target_network(raw_target)
        except ValueError as exc:
            return {"ok": False, "status": "invalid_target", "error": str(exc)}

        target_str = str(net)
        with self._lock:
            ok_del, err_del = self._run_cmd(self._pf_table_cmd("delete", target_str))
            if not ok_del:
                return {"ok": False, "status": "command_failed", "error": err_del}
            self._active_bans.pop(target_str, None)

        return {"ok": True, "status": "unbanned", "target": target_str}

    def kill_state(self, raw_target: Any) -> dict[str, Any]:
        """Validate target and kill active pf states if not in protected nets."""
        try:
            net = validate_target_network(raw_target)
        except ValueError as exc:
            return {"ok": False, "status": "invalid_target", "error": str(exc)}

        block_reason = classify_target_block(
            net,
            allow_internal=True,
            site_protected_nets=self._site_protected_nets,
        )
        if block_reason is not None:
            LOGGER.warning("Rejected kill_state target %s (%s)", net, block_reason)
            return {"ok": False, "status": block_reason, "target": str(net)}

        with self._lock:
            for kill_cmd in kill_state_commands(net):
                ok_kill, err_kill = self._run_cmd(kill_cmd)
                if not ok_kill:
                    return {"ok": False, "status": "command_failed", "error": err_kill}

        return {"ok": True, "status": "state_killed", "target": str(net)}

    def expire_bans(self, now: float | None = None) -> list[str]:
        """Expire all active bans whose TTL elapsed at or before `now`."""
        ts = self._time_fn() if now is None else float(now)
        expired: list[str] = []
        with self._lock:
            due = [
                target for target, meta in self._active_bans.items() if meta["expires_at"] <= ts
            ]
            for target in due:
                ok_del, _ = self._run_cmd(self._pf_table_cmd("delete", target))
                if ok_del:
                    self._active_bans.pop(target, None)
                    expired.append(target)
        return expired

    def list_bans(self) -> list[dict[str, Any]]:
        """Return a snapshot list of currently tracked active bans."""
        with self._lock:
            return [dict(meta) for meta in self._active_bans.values()]

    def _reload_table(self, table: str, path: str, status: str) -> dict[str, Any]:
        argv = ["pfctl", "-t", table, "-T", "replace", "-f", path]
        if self.pf_anchor:
            argv[1:1] = ["-a", self.pf_anchor]
        ok, err = self._run_cmd(argv)
        if not ok:
            return {"ok": False, "status": "pfctl_failed", "error": err}
        return {"ok": True, "status": status}

    def reload_feed_table(self) -> dict[str, Any]:
        """Refresh <karamazov_feed_ban> from the swapped feed blocklist (persist-file tables load only once)."""
        return self._reload_table(KARAMAZOV_FEED_BAN_TABLE, FEED_BLOCKLIST_PATH, "feed_table_reloaded")

    def reload_custom_table(self) -> dict[str, Any]:
        """Refresh <karamazov_custom_ban> from the admin's checked custom blocklist."""
        return self._reload_table(KARAMAZOV_CUSTOM_BAN_TABLE, CUSTOM_BLOCKLIST_PATH, "custom_table_reloaded")

    def handle_command(self, cmd: Any, now: float | None = None) -> dict[str, Any]:
        """Dispatch a parsed IPC command dictionary."""
        if not isinstance(cmd, dict):
            return {"ok": False, "status": "invalid_command", "error": "Command must be an object"}

        action = cmd.get("action")
        if not isinstance(action, str) or action not in ALLOWED_ACTIONS:
            return {"ok": False, "status": "unsupported_action"}

        if action == "ban":
            return self.ban(
                raw_target=cmd.get("ip"),
                ttl=cmd.get("ttl", DEFAULT_TTL_SEC),
                reason=cmd.get("reason", DEFAULT_REASON),
                allow_internal=bool(cmd.get("allow_internal", False)),
                crowdsec_sync=bool(cmd.get("crowdsec_sync", False)),
                now=now,
            )
        if action == "unban":
            return self.unban(cmd.get("ip"))
        if action == "kill_state":
            return self.kill_state(cmd.get("ip"))
        if action == "reload_feed_table":
            return self.reload_feed_table()
        if action == "reload_custom_table":
            return self.reload_custom_table()
        if action == "list":
            bans = self.list_bans()
            return {"ok": True, "status": "ok", "count": len(bans), "bans": bans}

        expired = self.expire_bans(now=now)
        return {"ok": True, "status": "expired", "count": len(expired), "expired": expired}

    def handle_line(self, raw_line: bytes | str, now: float | None = None) -> dict[str, Any]:
        """Parse and dispatch a single newline-delimited JSON IPC message."""
        if isinstance(raw_line, str):
            raw_bytes = raw_line.encode("utf-8", errors="replace")
        else:
            raw_bytes = raw_line

        if len(raw_bytes) > MAX_IPC_LINE_BYTES:
            return {"ok": False, "status": "payload_too_large"}

        try:
            text = raw_bytes.decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError:
            return {"ok": False, "status": "invalid_encoding"}
        if not text:
            return {"ok": False, "status": "empty_payload"}

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return {"ok": False, "status": "invalid_json"}

        return self.handle_command(parsed, now=now)

    def _serve_client(
        self,
        conn: socket.socket,
        conn_deadline_sec: float = MAX_CONN_DEADLINE_SEC,
        max_requests: int = MAX_REQUESTS_PER_CONN,
    ) -> None:
        try:
            with conn:
                deadline = time.monotonic() + conn_deadline_sec
                requests_handled = 0
                buf = b""
                while requests_handled < max_requests:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        break
                    conn.settimeout(min(5.0, remaining))
                    try:
                        chunk = conn.recv(4096)
                    except TimeoutError:
                        break

                    if not chunk:
                        if buf:
                            if len(buf) > MAX_IPC_LINE_BYTES:
                                resp = {"ok": False, "status": "payload_too_large"}
                            else:
                                resp = self.handle_line(buf)
                            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        break

                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if len(line) > MAX_IPC_LINE_BYTES:
                            resp = {"ok": False, "status": "payload_too_large"}
                            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                            return
                        resp = self.handle_line(line)
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        requests_handled += 1
                        if requests_handled >= max_requests:
                            return

                    if len(buf) > MAX_IPC_LINE_BYTES:
                        resp = {"ok": False, "status": "payload_too_large"}
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        return
        except OSError as exc:
            LOGGER.warning("Unix socket client error: %s", exc)

    def _serve_client_released(self, conn: socket.socket, sem: threading.BoundedSemaphore) -> None:
        try:
            self._serve_client(conn)
        finally:
            sem.release()

    def serve_unix_socket(
        self,
        sock_path: str | os.PathLike[str] = DEFAULT_SOCKET_PATH,
        stop_event: threading.Event | None = None,
    ) -> None:
        """Serve newline-delimited JSON IPC requests on a Unix domain socket."""
        path = Path(sock_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.unlink()

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sem = threading.BoundedSemaphore(MAX_IPC_WORKERS)
        try:
            srv.bind(str(path))
            if grp is not None:
                try:
                    karamazov_gid = grp.getgrnam("_karamazov").gr_gid
                    os.chown(path, -1, karamazov_gid)
                except (KeyError, OSError):
                    pass
            os.chmod(path, 0o660)
            srv.listen(32)
            srv.settimeout(0.5)
            with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_IPC_WORKERS) as pool:
                while stop_event is None or not stop_event.is_set():
                    self.expire_bans()
                    try:
                        conn, _ = srv.accept()
                    except TimeoutError:
                        continue
                    if not sem.acquire(blocking=False):
                        try:
                            conn.close()
                        except OSError:
                            pass
                        continue
                    try:
                        pool.submit(self._serve_client_released, conn, sem)
                    except RuntimeError:
                        sem.release()
                        conn.close()
        finally:
            srv.close()
            if path.exists():
                path.unlink()


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    enforcer = KaramazovEnforcer()
    enforcer.serve_unix_socket()


if __name__ == "__main__":
    main()
