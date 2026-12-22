#!/usr/bin/env python3
"""Event sources for systems without Suricata, and the DPI daemon's telemetry.

Everything here turns some other format into the EVE-style events the detectors already read:

* karamazov-dpid telemetry lines (dpi.sock) -> event_type "dpi"
* conntrack -E DESTROY lines (OpenWrt, any Linux) -> event_type "flow", one per finished connection
* dnsmasq query log lines (logread) -> event_type "dns", with NXDOMAIN answers matched to the
  client that asked

Run as a collector, it reads conntrack and/or dnsmasq and forwards the events to the heuristics
engine's EVE socket, the same way Suricata would. With --user only the two readers keep root rights
(conntrack needs them for its event stream); this program, which reads their text, gives them up.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
import ipaddress
import json
import logging
import os
import pwd
import re
import select
import signal
import socket
import subprocess
import time
from typing import Any, Callable, Optional

LOGGER = logging.getLogger("karamazov-collect")

_PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "IPV6-ICMP", 132: "SCTP"}
MAX_LINE_BYTES = 4096
DNS_PENDING_MAX = 4096
DNS_PENDING_TTL_SEC = 10.0


def _clean_ip(raw: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(raw).strip()))
    except ValueError:
        return ""


def _port(raw: Any) -> int:
    try:
        val = int(raw)
    except (TypeError, ValueError, OverflowError):
        return 0
    return val if 0 <= val <= 65535 else 0


def normalize_dpid_event(obj: Any) -> Optional[dict[str, Any]]:
    """karamazov-dpid telemetry -> detector event (protocol numbers become names)."""
    if not isinstance(obj, dict):
        return None
    src, dst = _clean_ip(obj.get("src_ip")), _clean_ip(obj.get("dst_ip"))
    if not src or not dst:
        return None
    raw_proto = obj.get("proto")
    if isinstance(raw_proto, int) and not isinstance(raw_proto, bool):
        proto = _PROTO_NAMES.get(raw_proto, str(raw_proto))
    else:
        proto = str(raw_proto or "TCP").upper()[:16]
    try:
        risk = float(obj.get("risk_score") or 0)
    except (TypeError, ValueError, OverflowError):
        risk = 0.0
    event: dict[str, Any] = {
        "event_type": "dpi",
        "source": "karamazov-dpid",
        "timestamp": time.time(),
        "src_ip": src,
        "src_port": _port(obj.get("src_port")),
        "dest_ip": dst,
        "dest_port": _port(obj.get("dst_port")),
        "proto": proto,
        "app_proto": str(obj.get("app") or "")[:32].lower(),
        "ndpi_risk_score": max(0.0, min(risk, 1000.0)),
        "dpi": {
            "category": str(obj.get("category") or "")[:32],
            "action": str(obj.get("action") or "")[:16],
            "rule_id": obj.get("rule_id") if isinstance(obj.get("rule_id"), int) else -1,
        },
    }
    if isinstance(obj.get("vlan"), int):
        event["vlan"] = [obj["vlan"]]
    sni = str(obj.get("sni") or "")[:256]
    ja4 = str(obj.get("ja4") or "")[:64]
    if sni or ja4:
        event["tls"] = {"sni": sni, "ja4": ja4}
    return event


_CT_TS_RE = re.compile(r"^\[(\d+(?:\.\d+)?)\]\s*")
_CT_KV_RE = re.compile(r"([a-z-]+)=(\S+)")


def parse_conntrack_line(line: str, now: Callable[[], float] = time.time) -> Optional[dict[str, Any]]:
    """One `conntrack -E -e DESTROY -o timestamp` line -> a finished-flow event.

    Byte and packet counts are there only when net.netfilter.nf_conntrack_acct is 1.
    The first src/dst/sport/dport is the original direction (the side that opened the
    connection), the second is the reply direction.
    """
    if not line or "[DESTROY]" not in line:
        return None
    text = line.strip()
    ts = now()
    m = _CT_TS_RE.match(text)
    if m:
        ts = float(m.group(1))
        text = text[m.end():]
    after = text.split("[DESTROY]", 1)[1].split()
    if not after:
        return None
    proto = after[0].upper()
    if proto not in ("TCP", "UDP", "SCTP", "ICMP", "ICMPV6", "UDPLITE", "DCCP"):
        return None
    orig: dict[str, str] = {}
    reply: dict[str, str] = {}
    extra: dict[str, str] = {}
    for key, val in _CT_KV_RE.findall(text):
        if key in ("src", "dst", "sport", "dport", "packets", "bytes"):
            (orig if key not in orig else reply).setdefault(key, val)
        else:
            extra.setdefault(key, val)
    src, dst = _clean_ip(orig.get("src")), _clean_ip(orig.get("dst"))
    if not src or not dst:
        return None
    if ipaddress.ip_address(src).is_loopback or ipaddress.ip_address(dst).is_loopback:
        return None

    # A counter the kernel did not report is left out: zero would read as "nobody answered".
    flow: dict[str, Any] = {}
    for name, counters, key in (
        ("pkts_toserver", orig, "packets"), ("pkts_toclient", reply, "packets"),
        ("bytes_toserver", orig, "bytes"), ("bytes_toclient", reply, "bytes"), ("age", extra, "delta-time"),
    ):
        try:
            flow[name] = max(0, int(counters[key]))
        except (KeyError, ValueError):
            pass
    return {
        "event_type": "flow",
        "source": "conntrack",
        "timestamp": ts,
        "src_ip": src,
        "src_port": _port(orig.get("sport")),
        "dest_ip": dst,
        "dest_port": _port(orig.get("dport")),
        "proto": "IPV6-ICMP" if proto == "ICMPV6" else proto,
        "flow": flow,
    }


_DNSMASQ_RE = re.compile(r"dnsmasq(?:\[\d+\])?:\s+(?:\d+\s+)?(?:[0-9a-fA-F.:]+/\d+\s+)?(.*)$")
_QUERY_RE = re.compile(r"^query\[([A-Za-z0-9]+)\]\s+(\S+)\s+from\s+(\S+)$")
_REPLY_RE = re.compile(r"^(?:reply|cached|config)\s+(\S+)\s+is\s+(\S+)")
_DOMAIN_OK = re.compile(r"^[A-Za-z0-9_.-]{1,253}$")


class DnsmasqLogParser:
    """dnsmasq log-queries lines -> dns events.

    dnsmasq logs the question (with the client) and the answer (without it) on separate lines,
    so recent questions are remembered briefly and an NXDOMAIN answer is credited to whoever asked.
    """

    def __init__(self, now: Callable[[], float] = time.time) -> None:
        self._now = now
        self._pending: OrderedDict[str, tuple[str, str, float]] = OrderedDict()

    def _remember(self, name: str, client: str, rrtype: str) -> None:
        self._pending[name] = (client, rrtype, self._now())
        self._pending.move_to_end(name)
        while len(self._pending) > DNS_PENDING_MAX:
            self._pending.popitem(last=False)

    def parse(self, line: str) -> Optional[dict[str, Any]]:
        m = _DNSMASQ_RE.search(line or "")
        if not m:
            return None
        msg = m.group(1).strip()
        q = _QUERY_RE.match(msg)
        if q:
            rrtype, name, client = q.group(1).upper(), q.group(2).rstrip(".").lower(), _clean_ip(q.group(3))
            if not client or not _DOMAIN_OK.match(name):
                return None
            self._remember(name, client, rrtype)
            return {
                "event_type": "dns",
                "source": "dnsmasq",
                "timestamp": self._now(),
                "src_ip": client,
                "proto": "UDP",
                "dest_port": 53,
                "dns": {"type": "query", "rrname": name, "rrtype": rrtype},
            }
        r = _REPLY_RE.match(msg)
        if r and r.group(2).upper() == "NXDOMAIN":
            name = r.group(1).rstrip(".").lower()
            asked = self._pending.pop(name, None)
            if asked is None or self._now() - asked[2] > DNS_PENDING_TTL_SEC:
                return None
            client, rrtype, _ = asked
            return {
                "event_type": "dns",
                "source": "dnsmasq",
                "timestamp": self._now(),
                "src_ip": client,
                "proto": "UDP",
                "dest_port": 53,
                "dns": {"type": "answer", "rrname": name, "rrtype": rrtype, "rcode": "NXDOMAIN"},
            }
        return None


class CommandLineSource:
    """Runs a command and turns each stdout line into events; restarts it if it exits."""

    def __init__(self, argv: list[str], parse: Callable[[str], Optional[dict[str, Any]]],
                 popen: Callable[..., Any] = subprocess.Popen, now: Callable[[], float] = time.monotonic) -> None:
        self.argv = list(argv)
        self.parse = parse
        self._popen = popen
        self._now = now
        self._proc: Any = None
        self._buf = bytearray()
        self._backoff = 5.0
        self._next_start = 0.0
        self._stdin = subprocess.DEVNULL

    def _ensure_running(self) -> bool:
        if self._proc is not None and self._proc.poll() is None:
            return True
        if self._proc is not None:
            LOGGER.warning("%s exited (%s); restarting in %.0fs", self.argv[0], self._proc.poll(), self._backoff)
            self._proc = None
            self._next_start = self._now() + self._backoff
            self._backoff = min(self._backoff * 2, 300.0)
            return False
        if self._now() < self._next_start:
            return False
        try:
            self._proc = self._popen(self.argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     stdin=self._stdin, start_new_session=self._stdin == subprocess.PIPE, close_fds=True)
            os.set_blocking(self._proc.stdout.fileno(), False)
        except (OSError, ValueError) as exc:
            LOGGER.warning("Cannot start %s: %s", self.argv[0], exc)
            self._proc = None
            self._next_start = self._now() + self._backoff
            self._backoff = min(self._backoff * 2, 300.0)
            return False
        return True

    def fileno(self) -> int:
        if self._proc is None or self._proc.stdout is None:
            return -1
        return self._proc.stdout.fileno()

    def poll_events(self, max_events: int = 256) -> list[dict[str, Any]]:
        if not self._ensure_running():
            return []
        try:
            chunk = self._proc.stdout.read(65536)
        except (BlockingIOError, OSError):
            chunk = None
        if chunk:
            self._buf.extend(chunk)
            self._backoff = 5.0
        events: list[dict[str, Any]] = []
        while len(events) < max_events and b"\n" in self._buf:
            idx = self._buf.index(b"\n")
            raw = bytes(self._buf[:idx])
            del self._buf[: idx + 1]
            if len(raw) > MAX_LINE_BYTES:
                continue
            ev = self.parse(raw.decode("utf-8", errors="replace"))
            if ev is not None:
                events.append(ev)
        if len(self._buf) > MAX_LINE_BYTES * 4 and b"\n" not in self._buf:
            self._buf.clear()
        return events

    def close(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            if self._stdin == subprocess.PIPE:
                self._proc.stdin.close()  # see keep_running_as_root
            else:
                self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    self._proc.kill()
                except PermissionError:
                    pass
        self._proc = None

    def keep_running_as_root(self) -> None:
        """Start now, under a shell that keeps root rights and starts the command again when it ends.

        This program may not signal them once it gave its rights up, so the shell reads a pipe from here: when
        that closes, also because this program was killed, the shell ends itself and the command.
        """
        self.argv = ["/bin/sh", "-c", 'exec 3<&0; { read -r _ <&3; kill 0; } & while :; do "$@" </dev/null 3<&-; sleep 5; done',
                     "sh", *self.argv]
        self._stdin = subprocess.PIPE
        self._ensure_running()


CONNTRACK_ARGV = ["conntrack", "-E", "-e", "DESTROY", "-o", "timestamp"]
LOGREAD_ARGV = ["logread", "-f", "-e", "dnsmasq"]


class EveForwarder:
    """Sends events to the engine's EVE socket, reconnecting when the engine restarts."""

    def __init__(self, sock_path: str) -> None:
        self.sock_path = sock_path
        self._sock: Optional[socket.socket] = None

    def send(self, events: list[dict[str, Any]]) -> bool:
        if not events:
            return True
        payload = "".join(json.dumps(ev, separators=(",", ":")) + "\n" for ev in events).encode()
        for _ in range(2):
            if self._sock is None:
                try:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.settimeout(2.0)
                    s.connect(self.sock_path)
                    self._sock = s
                except OSError:
                    return False
            try:
                self._sock.sendall(payload)
                return True
            except OSError:
                self.close()
        return False

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None


def drop_rights(user: str) -> None:
    entry = pwd.getpwnam(user)
    os.setgroups([])
    os.setresgid(entry.pw_gid, entry.pw_gid, entry.pw_gid)
    os.setresuid(entry.pw_uid, entry.pw_uid, entry.pw_uid)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Karamazov event collector (conntrack, dnsmasq)")
    parser.add_argument("--conntrack", action="store_true", help="forward finished connections")
    parser.add_argument("--dnsmasq", action="store_true", help="forward DNS queries from the dnsmasq log")
    parser.add_argument("--forward", default="/var/run/karamazov/eve.sock")
    parser.add_argument("--user", default="", help="run as this user once conntrack and logread are started")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

    sources: list[CommandLineSource] = []
    if args.conntrack:
        sources.append(CommandLineSource(CONNTRACK_ARGV, parse_conntrack_line))
    if args.dnsmasq:
        sources.append(CommandLineSource(LOGREAD_ARGV, DnsmasqLogParser().parse))
    if not sources:
        LOGGER.error("Nothing to collect: pass --conntrack and/or --dnsmasq")
        return 2
    if args.user:
        for src in sources:
            src.keep_running_as_root()
        drop_rights(args.user)

    stopping = False

    def _stop(_sig: int, _frm: Any) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    out = EveForwarder(args.forward)
    dropped = 0
    try:
        while not stopping:
            batch: list[dict[str, Any]] = []
            for src in sources:
                batch.extend(src.poll_events())
            if batch and not out.send(batch):
                dropped += len(batch)
                if dropped % 1000 < len(batch):
                    LOGGER.warning("Engine socket unavailable; %d events dropped so far", dropped)
            if not batch:
                fds = [s.fileno() for s in sources if s.fileno() >= 0]
                if fds:
                    select.select(fds, [], [], 1.0)
                else:
                    time.sleep(1.0)
    finally:
        for src in sources:
            src.close()
        out.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
