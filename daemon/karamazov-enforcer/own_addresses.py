#!/usr/bin/env python3
"""The addresses this machine holds right now, whatever its settings say.

A provider can give out another address at any time, so a list made from the settings is not enough. The
enforcer, the behaviour engine and the feed update ask here before they block an address or let a list in.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from typing import Iterable

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

LOGGER = logging.getLogger("karamazov-own-addresses")
MAX_AGE_SEC = 2.0  # a flood of findings must not start a program for each of them
ROUTER_FILES = Path("/tmp")  # OPNsense keeps the gateway of each dynamic interface in <interface>_router[v6]
_IFCONFIG_RE = re.compile(r"^\s+inet6?\s+([0-9a-fA-F:.]+)", re.M)
# Only whole addresses: a "local" route for a network, as a transparent proxy sets one, is not an address of ours.
_FIB_RE = re.compile(r"\|-- ([0-9.]+)\n((?:\s+/\d+ .*\n)+)")
_DEFAULT_ROUTE_RE = re.compile(r"^(?:default|0\.0\.0\.0/0|::/0)\s+([0-9a-fA-F:.]+)\s", re.M)
_DEFAULT_LINE_RE = re.compile(r"^(?:default|::/0)\s.*", re.M)
_DEVICE_RE = re.compile(r"^(\S+?): flags=[^\n]*\n((?:[^\S\n]+[^\n]*\n?)*)", re.M)
_PREFIX_RE = re.compile(r"^\s+inet6\s+([0-9a-fA-F:]+)\s+prefixlen\s+(\d+)", re.M)
_NAMESERVER_RE = re.compile(r"^\s*nameserver\s+([0-9a-fA-F:.]+)\s*$", re.M)

_last: tuple[float, frozenset[IPNetwork]] = (float("-inf"), frozenset())


def _run(*argv: str) -> str:
    return subprocess.run(argv, capture_output=True, text=True, timeout=5, check=True).stdout


def _networks(found: list[str]) -> frozenset[IPNetwork]:
    out = set()
    for text in found:
        try:
            net = ipaddress.ip_network(text)
        except ValueError:
            continue
        if not net.network_address.is_unspecified:
            out.add(net)
    return frozenset(out)


def _read() -> frozenset[IPNetwork]:
    if not sys.platform.startswith("linux"):
        return _networks(_IFCONFIG_RE.findall(_run("/sbin/ifconfig", "-a")))
    # Without starting a program: the services on a router may be confined.
    found = [addr for addr, kinds in _FIB_RE.findall(Path("/proc/net/fib_trie").read_text(encoding="ascii"))
             if "/32 host LOCAL" in kinds]
    try:
        lines = Path("/proc/net/if_inet6").read_text(encoding="ascii").splitlines()
    except FileNotFoundError:  # IPv6 is off
        lines = []
    return _networks(found + [str(ipaddress.IPv6Address(int(line.split()[0], 16))) for line in lines if line.strip()])


def own_networks(max_age: float = MAX_AGE_SEC) -> frozenset[IPNetwork]:
    """Every address of this machine as a /32 or /128. When they cannot be read, the last known ones."""
    global _last
    now = time.monotonic()
    if now - _last[0] >= max_age:
        try:
            _last = (now, _read())
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            LOGGER.warning("The addresses of this machine could not be read: %s", exc)
            _last = (now, _last[1])
    return _last[1]


def is_own(raw_ip: str) -> bool:
    try:
        net = ipaddress.ip_network(raw_ip)
    except ValueError:
        return False
    mapped = net.network_address.ipv4_mapped if net.version == 6 and net.prefixlen == 128 else None
    return (ipaddress.ip_network(mapped) if mapped else net) in own_networks()


def upstream_networks(resolv_conf: Path = Path("/etc/resolv.conf")) -> frozenset[IPNetwork]:
    """The gateways and name servers in use on OPNsense, also those that came with DHCP or PPPoE."""
    found: list[str] = []
    try:
        found += _DEFAULT_ROUTE_RE.findall(_run("/usr/bin/netstat", "-rn"))
    except (OSError, subprocess.SubprocessError) as exc:
        LOGGER.warning("The routes could not be read: %s", exc)
    try:
        found += _NAMESERVER_RE.findall(resolv_conf.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        pass
    for path in (*ROUTER_FILES.glob("*_router"), *ROUTER_FILES.glob("*_routerv6")):
        try:  # anybody can put a file there, so only root's count
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as fh:
                info = os.fstat(fd)
                if stat.S_ISREG(info.st_mode) and info.st_uid == 0:
                    found += fh.read(256).decode("ascii", "replace").split()[:1]
        except OSError:
            continue
    return _networks(found)


def home_networks(outside: Iterable[str] = ()) -> frozenset[IPNetwork]:
    """The public IPv6 networks behind an OPNsense: of every device that does not lead to the internet. The provider gives
    them out, so the settings do not have them.

    outside: devices that the settings know to lead there. More are those with a default route or a gateway from the provider.
    """
    try:
        routes = _run("/usr/bin/netstat", "-rnW")  # without W long names of devices are cut
        devices = dict(_DEVICE_RE.findall(_run("/sbin/ifconfig", "-a")))
    except (OSError, subprocess.SubprocessError) as exc:
        LOGGER.warning("The networks behind this machine could not be read: %s", exc)
        return frozenset()
    # The columns differ between versions of FreeBSD, so any word that is the name of a device counts.
    leading = {word for line in _DEFAULT_LINE_RE.findall(routes) for word in line.split()} & devices.keys()
    if not leading:  # no connection at the moment, so nothing tells the two sides apart
        return frozenset()
    leading |= set(outside) | {path.name.rsplit("_", 1)[0] for path in ROUTER_FILES.glob("*_router*")}
    found = (ipaddress.ip_network(f"{addr}/{size}", strict=False) for name, text in devices.items() if name not in leading
             for addr, size in _PREFIX_RE.findall(text) if 48 <= int(size) <= 126)
    return frozenset(net for net in found if net.is_global)
