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
import errno
from functools import lru_cache
import ipaddress
import json
import logging
import os
import pwd
import re
import select
import signal
import socket
import struct
import subprocess
import time
from typing import Any, Callable, Optional

LOGGER = logging.getLogger("karamazov-collect")

_PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "IPV6-ICMP", 132: "SCTP"}
MAX_LINE_BYTES = 4096
MAX_ADDRESS_CHARS = 64  # longer than any address with a zone name; keeps the memory of addresses small
DNS_PENDING_MAX = 4096
# Lines that arrive within this time are handled together: one wakeup instead of one per line.
BATCH_SEC = 0.1
MAX_BATCH_EVENTS = 256
EVENT_BUFFER_BYTES = 2 << 20  # what the kernel may hold for us while forwarding goes first (it doubles this)
MAX_EVENT_AGE_SEC = 300.0
DNS_PENDING_TTL_SEC = 10.0


@lru_cache(maxsize=4096)
def _address(text: str | bytes) -> tuple[str, bool]:
    """Text or raw bytes -> (address in its usual spelling, is it loopback); ("", False) if it is not an address.

    Remembered, because the same devices and services come back in nearly every line.
    """
    if len(text) > MAX_ADDRESS_CHARS:
        return "", False
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return "", False
    return str(addr), addr.is_loopback


def _clean_ip(raw: Any) -> str:
    return _address(str(raw).strip())[0]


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
    if isinstance(obj.get("in_iface"), str):
        event["in_iface"] = obj["in_iface"][:32]
    if isinstance(obj.get("vlan"), int):
        event["vlan"] = [obj["vlan"]]
    sni = str(obj.get("sni") or "")[:256]
    ja4 = str(obj.get("ja4") or "")[:64]
    if sni or ja4:
        event["tls"] = {"sni": sni, "ja4": ja4}
    return event


_CT_TS_RE = re.compile(r"^\[(\d+(?:\.\d+)?)\]\s*")
_CT_KV_RE = re.compile(r"([a-z-]+)=(\S+)")


@lru_cache(maxsize=1024)
def _public(ip: str) -> bool:
    return ipaddress.ip_address(ip).is_global


def _forwarded(src: str, dst: str, port: int, server: str, server_port: int) -> tuple[str, int]:
    """Where a connection from the internet really went: for a forwarded port the device behind it, which sends the
    answers, and not the router's own outside address."""
    if server and server != dst and _public(src) and not _public(server):
        return server, server_port
    return dst, port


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
    src, src_loopback = _address(orig.get("src", ""))
    dst, dst_loopback = _address(orig.get("dst", ""))
    if not src or not dst or src_loopback or dst_loopback:
        return None
    dst, dst_port = _forwarded(src, dst, _port(orig.get("dport")), _address(reply.get("src", ""))[0], _port(reply.get("sport")))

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
        "dest_port": dst_port,
        "proto": "IPV6-ICMP" if proto == "ICMPV6" else proto,
        "flow": flow,
    }


_DNSMASQ_RE = re.compile(r"dnsmasq(?:\[\d+\])?:\s+(?:\d+\s+)?(?:[0-9a-fA-F.:]+/\d+\s+)?(.*)$")
# A client may ask for any name, also "x from 192.0.2.1 y", and dnsmasq writes it as it is. What dnsmasq adds comes last.
_QUERY_RE = re.compile(r"^query\[([A-Za-z0-9]+)\] (.+) from (\S+)$")
_REPLY_RE = re.compile(r"^(?:reply|cached|config) (.+) is (\S+)(?: \(EDE: .*\))?$")
MAX_NAME_CHARS = 255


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
            if not client or not name.isprintable() or len(name) > MAX_NAME_CHARS:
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

    def poll_events(self, max_events: int = MAX_BATCH_EVENTS) -> list[dict[str, Any]]:
        if not self._ensure_running():
            return []
        try:
            # What does not fit waits in the pipe, and then in the program that writes to it.
            chunk = self._proc.stdout.read(65536) if len(self._buf) < 65536 else None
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


# Linux numbers from linux/netfilter/nfnetlink*.h; Python has no names for them.
_NETLINK_NETFILTER = 12
_SO_RCVBUFFORCE, _SO_MEMINFO, _MEMINFO_DROPS = 33, 55, 8
_GROUP_DESTROY = 1 << 2  # NFNLGRP_CONNTRACK_DESTROY
_MSG_DESTROY = (1 << 8) | 2  # NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_DELETE
_TUPLE_ORIG, _TUPLE_REPLY, _COUNTERS_ORIG, _COUNTERS_REPLY, _TIMESTAMP = 1, 2, 9, 10, 20
_FLOW_PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP", 33: "DCCP", 58: "IPV6-ICMP", 132: "SCTP", 136: "UDPLITE"}
_ATTR = struct.Struct("=HH")


def _head(size: int, kind: int) -> int:
    """The four bytes in front of an attribute, as _USUAL and _PAIR read them."""
    return int.from_bytes(_ATTR.pack(size, kind), "big")


# How the kernel writes a tuple (addresses, protocol, ports) and a pair of 64-bit numbers. Nearly every message looks
# like this, and comparing the heads at once is much faster than looking for each attribute. Anything else, ICMP for
# instance, is read attribute by attribute.
_NESTED = 0x8000
_USUAL = {n: (struct.Struct(f">II{n}sI{n}sIIB3xIH2xIH2x"), (
    _head(2 * n + 12, _NESTED | 1), _head(n + 4, src), _head(n + 4, dst), _head(28, _NESTED | 2), _head(5, 1), _head(6, 2), _head(6, 3)))
    for n, src, dst in ((4, 1, 2), (16, 3, 4))}
_PAIR, _PAIR_HEADS = struct.Struct(">IQIQ"), (_head(12, 1), _head(12, 2))
_encode = json.JSONEncoder(separators=(",", ":")).encode
_NLMSG = struct.Struct("=IHHII")


def _attrs(buf: bytes, pos: int, end: int) -> dict[int, tuple[int, int]]:
    """Netlink attributes between two offsets: type -> (start, end) of the value. Stops at a bad length."""
    out: dict[int, tuple[int, int]] = {}
    while pos + 4 <= end:
        size, kind = _ATTR.unpack_from(buf, pos)
        if size < 4 or pos + size > end:
            break
        out[kind & 0x3FFF] = (pos + 4, pos + size)  # without the "nested" and "byte order" bits
        pos += (size + 3) & ~3
    return out


def _number(buf: bytes, attrs: dict[int, tuple[int, int]], kind: int) -> Optional[int]:
    span = attrs.get(kind)
    return int.from_bytes(buf[span[0]:span[1]], "big") if span and span[1] - span[0] <= 8 else None


def parse_conntrack_message(buf: bytes, now: Callable[[], float] = time.time) -> list[dict[str, Any]]:
    """Kernel messages about ended connections -> the same events as parse_conntrack_line.

    The time is when the connection ended, not when it was read, if the kernel reports it
    (net.netfilter.nf_conntrack_timestamp, which OpenWrt 23.05 leaves out), otherwise the time of reading.
    """
    events: list[dict[str, Any]] = []
    pos = 0
    while pos + 16 <= len(buf):
        size, kind, _flags, _seq, _pid = _NLMSG.unpack_from(buf, pos)
        if size < 16 or pos + size > len(buf):
            break
        if kind == _MSG_DESTROY and size >= 20:
            event = _finished_flow(buf, _attrs(buf, pos + 20, pos + size), now)
            if event is not None:
                events.append(event)
        pos += (size + 3) & ~3
    return events


def _ends(buf: bytes, span: tuple[int, int]) -> Optional[tuple[bytes, bytes, int, int, int]]:
    """A tuple attribute -> (source, destination, protocol number, source port, destination port)."""
    pos, end = span
    usual, heads = _USUAL[4 if end - pos == 48 else 16]
    if end - pos == usual.size:
        a, b, src, c, dst, d, e, proto, g, sport, h, dport = usual.unpack_from(buf, pos)
        if (a, b, c, d, e, g, h) == heads:
            return src, dst, proto, sport, dport
    parts = _attrs(buf, pos, end)
    if 1 not in parts or 2 not in parts:
        return None
    ip, l4 = _attrs(buf, *parts[1]), _attrs(buf, *parts[2])
    src_at, dst_at = ip.get(1) or ip.get(3), ip.get(2) or ip.get(4)  # IPv4 or IPv6
    if not src_at or not dst_at:
        return None
    return (buf[src_at[0]:src_at[1]], buf[dst_at[0]:dst_at[1]], _number(buf, l4, 1) or 0, _number(buf, l4, 2) or 0,
            _number(buf, l4, 3) or 0)


def _two_numbers(buf: bytes, span: tuple[int, int]) -> tuple[Optional[int], Optional[int]]:
    """Attributes 1 and 2 of a counter or time attribute."""
    if span[1] - span[0] == _PAIR.size:
        a, first, b, second = _PAIR.unpack_from(buf, span[0])
        if (a, b) == _PAIR_HEADS:
            return first, second
    attrs = _attrs(buf, *span)
    return _number(buf, attrs, 1), _number(buf, attrs, 2)


def _finished_flow(buf: bytes, top: dict[int, tuple[int, int]], now: Callable[[], float]) -> Optional[dict[str, Any]]:
    ends = _ends(buf, top[_TUPLE_ORIG]) if _TUPLE_ORIG in top else None
    if ends is None:
        return None
    raw_src, raw_dst, number, src_port, dst_port = ends
    proto = _FLOW_PROTOS.get(number)
    if not proto:
        return None
    src, src_loopback = _address(raw_src)
    dst, dst_loopback = _address(raw_dst)
    if not src or not dst or src_loopback or dst_loopback:
        return None
    answer = _ends(buf, top[_TUPLE_REPLY]) if _TUPLE_REPLY in top else None
    if answer is not None and answer[0] != raw_dst:
        dst, dst_port = _forwarded(src, dst, dst_port, _address(answer[0])[0], answer[3])
    # A counter the kernel did not report is left out: zero would read as "nobody answered".
    flow: dict[str, Any] = {}
    for kind, side in ((_COUNTERS_ORIG, "toserver"), (_COUNTERS_REPLY, "toclient")):
        if kind in top:
            for name, value in zip(("pkts_", "bytes_"), _two_numbers(buf, top[kind])):
                if value is not None:
                    flow[name + side] = value
    ts = now()
    if _TIMESTAMP in top:
        start, stop = _two_numbers(buf, top[_TIMESTAMP])
        if start and stop:
            flow["age"] = max(0, stop - start) // 1_000_000_000
            if abs(ts - stop / 1e9) < MAX_EVENT_AGE_SEC:  # a clock that was just set can be far off
                ts, flow["start"] = stop / 1e9, start / 1e9
    return {
        "event_type": "flow",
        "source": "conntrack",
        "timestamp": ts,
        "src_ip": src,
        "src_port": src_port,
        "dest_ip": dst,
        "dest_port": dst_port,
        "proto": proto,
        "flow": flow,
    }


class ConntrackSocket:
    """Reads ended connections straight from the kernel; opened as root, read without any rights.

    `conntrack -E` prints one line for each, wakes up for every one, and its -b option does not reach the
    socket that receives events (version 1.4.8), so a busy router loses all but the last 200 KB.
    """

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_NETFILTER)
        try:
            self._sock.setblocking(False)
            self._sock.setsockopt(socket.SOL_SOCKET, _SO_RCVBUFFORCE, EVENT_BUFFER_BYTES)
            self._sock.bind((0, _GROUP_DESTROY))
        except OSError:
            self._sock.close()
            raise
        self.lost = 0

    def fileno(self) -> int:
        return self._sock.fileno()

    def poll_events(self, max_events: int = MAX_BATCH_EVENTS) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for _ in range(max_events):
            try:
                data, sender = self._sock.recvfrom(65536)
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno != errno.ENOBUFS:
                    raise
                self._report_loss()
                continue
            if sender[0] == 0:  # the kernel, not another program
                events.extend(parse_conntrack_message(data))
        return events

    def _report_loss(self) -> None:
        info = self._sock.getsockopt(socket.SOL_SOCKET, _SO_MEMINFO, 64)
        lost = struct.unpack_from("=I", info, 4 * _MEMINFO_DROPS)[0] if len(info) > 4 * _MEMINFO_DROPS else self.lost + 1
        if self.lost == 0 or lost - self.lost >= 1000:
            LOGGER.warning("The router is too busy: %d finished connections were not analysed so far", lost)
            self.lost = lost

    def close(self) -> None:
        self._sock.close()

    def keep_running_as_root(self) -> None:
        """Nothing to do: the open socket needs no rights."""


class EveForwarder:
    """Sends events to the engine's EVE socket, reconnecting when the engine restarts."""

    def __init__(self, sock_path: str) -> None:
        self.sock_path = sock_path
        self._sock: Optional[socket.socket] = None

    def send(self, events: list[dict[str, Any]]) -> bool:
        if not events:
            return True
        payload = "".join([_encode(ev) + "\n" for ev in events]).encode()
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

    sources: list[ConntrackSocket | CommandLineSource] = []
    if args.conntrack:
        try:
            sources.append(ConntrackSocket())
        except OSError as exc:
            LOGGER.warning("Cannot read connections from the kernel (%s), using the conntrack command", exc)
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
                    if select.select(fds, [], [], 1.0)[0]:
                        time.sleep(BATCH_SEC)
                else:
                    time.sleep(1.0)
    finally:
        for src in sources:
            src.close()
        out.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
