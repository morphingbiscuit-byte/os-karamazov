#!/usr/bin/env python3
"""Karamazov on OpenWrt: UCI settings in, daemon configs and nftables table out, plus status.

`karamazov render` reads /etc/config/karamazov (through `uci show`), looks up the router's
own addresses, DNS servers and default gateways, and writes:

  /var/etc/karamazov/heuristics.json   behaviour engine settings
  /var/etc/karamazov/karamazov.json    feed and DNS blocking settings (OPNsense-compatible keys)
  /var/etc/karamazov/protected-nets.conf  addresses that must never be blocked
  /var/etc/karamazov/dpi-interfaces    network adapters for karamazov-dpid, one on each line
  /var/etc/karamazov/karamazov.nft     the "inet karamazov" table, loaded with nft -f
  /var/etc/karamazov/ips.nft           the rules that hand packets to karamazov-ips, or that take them away
  /var/etc/karamazov/ips.home          the networks behind the router, for karamazov-ips

The other subcommands print JSON for the LuCI app and the command line: status, threats, bans,
ban, unban, update-feeds, learn, notify, training.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Optional

LIB_DIR = Path(os.environ.get("KARAMAZOV_LIBEXEC_DIR") or "/usr/libexec/karamazov")
RUN_ETC = Path(os.environ.get("KARAMAZOV_ETC_DIR") or "/var/etc/karamazov")
STATE_DIR = Path("/etc/karamazov/state")
MODEL_DIR = STATE_DIR / "models"
DB_PATH = Path("/var/db/karamazov/karamazov.db")
FEEDS_DIR = Path("/var/db/karamazov/feeds")
CUSTOM_DIR = Path("/var/db/karamazov/custom")
DPI_STATS = Path("/var/run/karamazov/dpi-stats.json")
ENFORCER_SOCK = "/var/run/karamazov/enforcer.sock"
LEASES = Path("/tmp/dhcp.leases")
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
SERVICE_USER = "karamazov"
VERSION = "2.7.1"

Runner = Callable[[list[str]], str]

MODES = ("monitor", "enforce")
DNS_MODES = ("off", "custom", "all")
# Intrusion prevention: detect reads copies of packets, prevent holds the packets until they were read.
IPS_MODES = ("off", "detect", "prevent")
# Packets from the caller go to this queue (or group of copies), answers to the next one.
IPS_NUMBER = 77
IPS_PROGRAM = Path("/usr/sbin/karamazov-ipsd")
DPI_PROGRAM = Path("/usr/sbin/karamazov-dpid")
IPS_LOCAL_RULES = Path("/etc/karamazov/ips-local.rules")
MAX_IPS_EXCEPTIONS = 64
MAX_IPS_DISABLED = 200
IPS_STATS = Path("/var/run/karamazov/ips-stats.json")
# Feed targets a router can use: IP lists (nftables) and domain lists (dnsmasq, heuristics).
OPENWRT_FEED_TARGETS = "pf_blocklist,domain_list"
# The address for notifications has a settings file of its own, which read-only users of LuCI cannot read.
NOTIFY_CONFIG = "karamazov_notify"
OVERVIEW_ROWS = 50
SERIOUS_SCORE = 70  # as in the count of high severity

DEFAULTS: dict[str, str] = {
    "enabled": "0",
    "mode": "monitor",
    "dns_blocking": "off",
    "dns_max_domains": "200000",
    "flow_events": "1",
    "dns_events": "0",
    "dpi": "0",
    "dpi_interface": "br-lan",
    "ips": "off",
    "ips_memory": "4",
    "ml_adaptive": "1", "ml_self_learning": "0", "ml_share_training": "0",
    "include_opt_in": "0",
    "alert_threshold": "40",
    "ban_short_threshold": "70",
    "ban_long_threshold": "90",
    "short_ban_ttl": "900",
    "long_ban_ttl": "86400",
    "allow_internal_ban": "0",
    "block_behaviour": "0",
    "syslog_server": "",
    "syslog_port": "514",
    "db_max_mb": "16",
    "max_devices": "0",
    "notify_url": "",
    "notify_format": "text",
    "notify_score": "70",
    "notify_details": "0",
}


def _run(argv: list[str]) -> str:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


# ---------------------------------------------------------------- UCI

def parse_uci_show(text: str, package: str = "karamazov") -> dict[str, Any]:
    """`uci show <package>` output -> {"named": {name: {type, options}}, "typed": {type: [options...]}}.

    Values are shell-quoted; list options hold several quoted words.
    """
    named: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith(package + ".") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        parts = key.split(".")
        if len(parts) == 2:
            sec = parts[1]
            if sec not in named:
                named[sec] = {"_type": value.strip("'\""), "_opts": {}}
                order.append(sec)
            else:
                named[sec]["_type"] = value.strip("'\"")
            continue
        if len(parts) != 3:
            continue
        sec, opt = parts[1], parts[2]
        try:
            words = shlex.split(value)
        except ValueError:
            continue
        entry = named.setdefault(sec, {"_type": "", "_opts": {}})
        if sec not in order:
            order.append(sec)
        entry["_opts"][opt] = words if len(words) != 1 else words[0]
    typed: dict[str, list[dict[str, Any]]] = {}
    for sec in order:
        typed.setdefault(named[sec]["_type"], []).append(named[sec]["_opts"])
    return {"named": {k: v["_opts"] for k, v in named.items()}, "typed": typed}


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)] if str(value) else []


def _int(opts: dict[str, Any], key: str, lo: int, hi: int) -> int:
    try:
        val = int(str(opts.get(key, DEFAULTS.get(key, lo))))
    except ValueError:
        val = int(DEFAULTS.get(key, lo))
    return max(lo, min(hi, val))


def _bool(opts: dict[str, Any], key: str) -> bool:
    return str(opts.get(key, DEFAULTS.get(key, "0"))).strip().lower() in ("1", "yes", "on", "true", "enabled")


def main_options(uci: dict[str, Any]) -> dict[str, Any]:
    opts = dict(uci["named"].get("main", {}))
    for key, val in DEFAULTS.items():
        opts.setdefault(key, val)
    if str(opts["mode"]) not in MODES:
        opts["mode"] = "monitor"
    if str(opts["dns_blocking"]) not in DNS_MODES:
        opts["dns_blocking"] = "off"
    if str(opts["ips"]) not in IPS_MODES:
        opts["ips"] = "off"
    # Monitor never blocks, so there is no reason to hold packets.
    if opts["ips"] == "prevent" and opts["mode"] != "enforce":
        opts["ips"] = "detect"
    return opts


# As the kernel allows them (15 characters), without what could mean something to a shell.
_DEVICE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:@+-]{0,14}")
MAX_DPI_INTERFACES = 16  # CAPTURE_MAX in capture.h


def device_names(value: Any, limit: int = MAX_DPI_INTERFACES) -> list[str]:
    """Network adapters from a UCI option or list, without repeats and without what cannot be a name."""
    names = [n for word in _as_list(value) for n in word.split() if _DEVICE_RE.fullmatch(n)]
    return list(dict.fromkeys(names))[:limit]


def dpi_interfaces(opts: dict[str, Any]) -> list[str]:
    return device_names(opts.get("dpi_interface"))


# ---------------------------------------------------------------- system facts

def interface_dump(run: Runner = _run) -> list[dict[str, Any]]:
    """netifd's view of every interface (`ubus call network.interface dump`): no ip-full needed."""
    try:
        data = json.loads(run(["ubus", "call", "network.interface", "dump"]) or "{}")
    except ValueError:
        return []
    ifaces = data.get("interface") if isinstance(data, dict) else None
    return [i for i in ifaces if isinstance(i, dict)] if isinstance(ifaces, list) else []


def _ip(raw: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(raw).split("%")[0]))
    except ValueError:
        return ""


def router_addresses(ifaces: list[dict[str, Any]]) -> list[str]:
    """Every address netifd has configured on the router."""
    out: set[str] = set()
    for iface in ifaces:
        for key in ("ipv4-address", "ipv6-address", "ipv6-prefix-assignment"):
            for entry in iface.get(key, []) or []:
                if not isinstance(entry, dict):
                    continue
                addr = _ip(entry.get("address", ""))
                local = entry.get("local-address")
                if isinstance(local, dict):
                    local_ip = _ip(local.get("address", ""))
                    if local_ip:
                        out.add(local_ip)
                if addr and key != "ipv6-prefix-assignment":
                    out.add(addr)
    return sorted(out)


def default_gateways(ifaces: list[dict[str, Any]]) -> list[str]:
    gws: set[str] = set()
    for iface in ifaces:
        for route in iface.get("route", []) or []:
            if isinstance(route, dict) and route.get("mask") == 0 and route.get("target") in ("0.0.0.0", "::"):
                gw = _ip(route.get("nexthop", ""))
                if gw and gw not in ("0.0.0.0", "::"):
                    gws.add(gw)
    return sorted(gws)


def _is_private(net: Any) -> bool:
    return any(net.version == p.version and net.subnet_of(p) for p in map(ipaddress.ip_network, (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))


def interface_networks(ifaces: list[dict[str, Any]]) -> dict[str, dict[str, list[str]]]:
    """For each netifd interface: its network adapter and the networks on it.

    The public network of an interface towards the internet belongs to the provider. Counted as your
    own, its other customers would be taken for your devices, so it is left out.
    """
    out: dict[str, dict[str, list[str]]] = {}
    for iface in ifaces:
        name = str(iface.get("interface") or "")
        upstream = _default_route(iface)
        nets = []
        for key in ("ipv4-address", "ipv6-address", "ipv6-prefix-assignment"):
            for entry in iface.get(key, []) or []:
                try:
                    net = ipaddress.ip_network(f"{entry['address']}/{int(entry['mask'])}", strict=False)
                except (TypeError, KeyError, ValueError):
                    continue
                if not upstream or _is_private(net):
                    nets.append(str(net))
        if name:
            out[name] = {"devices": device_names([_device(iface)]),
                         "networks": sorted(set(nets))}
    return out


def _device(iface: dict[str, Any]) -> str:
    return str(iface.get("l3_device") or iface.get("device") or "")


def _default_route(iface: dict[str, Any]) -> bool:
    return any(isinstance(r, dict) and r.get("mask") == 0 and r.get("target") in ("0.0.0.0", "::")
               for r in iface.get("route", []) or [])


def _net(address: Any, mask: Any) -> str:
    try:
        return str(ipaddress.ip_network(f"{str(address).split('%')[0]}/{int(mask)}", strict=False))
    except (ValueError, TypeError):
        return ""


def wan_devices(ifaces: list[dict[str, Any]]) -> list[str]:
    """The devices that lead to the internet."""
    return sorted({n for n in (_device(i) for i in ifaces if _default_route(i)) if _DEVICE_RE.fullmatch(n)})


def home_networks(ifaces: list[dict[str, Any]]) -> list[str]:
    """The networks behind the router and the router's own addresses.

    Not simply every private address: with a second router in front, the sender of a private address can be outside.
    """
    nets = set(router_addresses(ifaces))
    for iface in ifaces:
        for entry in iface.get("ipv6-prefix-assignment", []) or []:
            if isinstance(entry, dict):
                nets.add(_net(entry.get("address"), entry.get("mask")))
        if _default_route(iface):
            continue
        for key in ("ipv4-address", "ipv6-address"):
            for entry in iface.get(key, []) or []:
                if isinstance(entry, dict):
                    nets.add(_net(entry.get("address"), entry.get("mask")))
        for route in iface.get("route", []) or []:
            if isinstance(route, dict):
                nets.add(_net(route.get("target"), route.get("mask")))
    # Any network this large is a mistake in the settings and would make the whole internet "home".
    return sorted(n for n in nets if n and ("/" not in n or ipaddress.ip_network(n).prefixlen >= 8))


def own_networks(home: list[str]) -> list[str]:
    """The networks behind the router with public addresses. Private ones are never taken for strangers anyway."""
    public = [n for n in map(ipaddress.ip_network, home) if not _is_private(n)]
    return [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses(n for n in public if n.version == v)]


def interface_dns(ifaces: list[dict[str, Any]]) -> list[str]:
    servers: set[str] = set()
    for iface in ifaces:
        for raw in iface.get("dns-server", []) or []:
            ip = _ip(raw)
            if ip:
                servers.add(ip)
    return sorted(servers)


def upstream_dns(paths: tuple[str, ...] = ("/tmp/resolv.conf.d/resolv.conf.auto", "/tmp/resolv.conf.auto")) -> list[str]:
    """The DNS servers the router itself forwards to (from the WAN lease or static config)."""
    servers: set[str] = set()
    for path in paths:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            bits = line.split()
            if len(bits) >= 2 and bits[0] == "nameserver":
                try:
                    servers.add(str(ipaddress.ip_address(bits[1].split("%")[0])))
                except ValueError:
                    pass
    return sorted(servers)


def dnsmasq_forwards(dhcp: dict[str, Any]) -> list[str]:
    """The DNS servers in the settings of dnsmasq: "1.2.3.4", "1.2.3.4#53@wan" or "/example.org/1.2.3.4"."""
    servers: set[str] = set()
    for section in [*dhcp["typed"].get("dnsmasq", []), *dhcp["named"].values()]:
        lines = [f"server={v}" for v in _as_list(section.get("server"))]
        for option in ("serversfile", "resolvfile"):
            lines += _read(Path(str(section.get(option) or "/nonexistent"))).splitlines()
        for line in lines:
            found = re.fullmatch(r"\s*(?:nameserver\s+|server=(?:/.*/)?)([0-9A-Fa-f.:]+)(?:[#@%].*)?\s*", line)
            # A program on the router itself is protected anyway.
            if found and _ip(found[1]) and not ipaddress.ip_address(_ip(found[1])).is_loopback:
                servers.add(_ip(found[1]))
    return sorted(servers)


def lan_dns_ip(addresses: list[str]) -> str:
    """The router's first private IPv4 address: where LAN clients are told to send DNS."""
    for addr in addresses:
        ip = ipaddress.ip_address(addr)
        if ip.version == 4 and ip.is_private and not ip.is_loopback:
            return addr
    return ""


# ---------------------------------------------------------------- renderers

def protected_networks(opts: dict[str, Any], facts: dict[str, list[str]]) -> list[str]:
    nets: set[str] = set()
    for raw in _as_list(opts.get("protected_net")) + facts.get("addresses", []) + \
            facts.get("dns", []) + facts.get("gateways", []):
        try:
            nets.add(str(ipaddress.ip_network(raw.strip(), strict=False)))
        except ValueError:
            continue
    return sorted(nets, key=lambda n: (ipaddress.ip_network(n).version, n))


def render_protected_nets(nets: list[str]) -> str:
    return "# Generated by karamazov render from /etc/config/karamazov and the router's addresses.\n" + \
        "".join(f"{n}\n" for n in nets)


def early_drop(opts: dict[str, Any], facts: dict[str, list[str]]) -> bool:
    """Whether packets from listed addresses may be dropped before connection tracking.

    Not when a device of yours is on the never-block list (or is the DNS server the router asks):
    such a device may talk to any address, and before connection tracking a reply to it cannot be
    told from other traffic.
    """
    if _as_list(opts.get("protected_net")):
        return False
    outside = set(facts.get("addresses", [])) | set(facts.get("gateways", []))
    return not any(ipaddress.ip_address(d).is_private for d in facts.get("dns", []) if d not in outside)


NFT_CHAINS = (("prerouting", "prerouting", -300), ("input", "input", -100),
              ("forward", "forward", -100), ("output", "output", -100))


def _nft_body(protected: list[str], early: bool, enforce: bool) -> str:
    """Sets, chains and rules; leaves the bans and lists of a loaded table in place."""
    sets = []
    for fam, typ in (("4", "ipv4_addr"), ("6", "ipv6_addr")):
        sets += [
            f"\tset protect{fam} {{ type {typ}; flags interval; auto-merge; }}\n",
            # Bans are added and removed one by one, so no auto-merge (it would merge neighbours
            # and make single deletes fail).
            f"\tset ban{fam} {{ type {typ}; flags interval; }}\n",
            f"\tset custom{fam} {{ type {typ}; flags interval; auto-merge; }}\n",
            # Feeds: networks in an interval set, single addresses in a hash set, which loads with a
            # fraction of the memory and is not read back by nft when an address is banned.
            f"\tset feed{fam} {{ type {typ}; flags interval; auto-merge; }}\n",
            f"\tset feedip{fam} {{ type {typ}; }}\n",
        ]
    chains = "".join(f"\tchain {n} {{ type filter hook {h} priority {p}; policy accept; }}\n" for n, h, p in NFT_CHAINS)
    # Monitor blocks nothing by itself. What is on the ban list then was put there by hand, or still runs.
    lists = ("ban", "custom", "feed", "feedip") if enforce else ("ban",)
    # One rule per set: nftables 1.0.2 (OpenWrt 22.03) cannot combine sets in one match.
    drop_from = "".join(f"\t\tip saddr @{n}4 counter drop\n\t\tip6 saddr @{n}6 counter drop\n" for n in lists)
    reject_to = "".join(
        f"\t\tip daddr @{n}4 counter reject with icmpx type admin-prohibited\n"
        f"\t\tip6 daddr @{n}6 counter reject with icmpx type admin-prohibited\n" for n in lists)
    skip_src = "\t\tip saddr @protect4 return\n\t\tip6 saddr @protect6 return\n"
    skip_dst = "\t\tip daddr @protect4 return\n\t\tip6 daddr @protect6 return\n"
    # A protected device may talk to any address, so what comes back passes. Nobody on a list may call it.
    calls = "".join(f"\t\tct direction original {line.strip()}\n" for line in drop_from.splitlines())
    rules = {
        "prerouting": "\t\tiifname \"lo\" return\n" + skip_src + drop_from if early else "",
        "input": "" if early else "\t\tiifname \"lo\" return\n" + skip_src + drop_from,
        "to_protected": "" if early else calls,
        "forward": skip_src + (skip_dst if early else skip_dst.replace("return", "goto to_protected") + drop_from) + reject_to,
        "output": "\t\toifname \"lo\" return\n" + skip_dst + reject_to,
    }
    elements = ""
    for fam, version in (("4", 4), ("6", 6)):
        nets = [n for n in protected if ipaddress.ip_network(n).version == version]
        if nets:
            elements += f"add element inet karamazov protect{fam} {{ " + ", ".join(nets) + " }\n"
    return (
        "table inet karamazov {\n" + "".join(sets) + chains + "\tchain to_protected { }\n}\n"
        "flush set inet karamazov protect4\nflush set inet karamazov protect6\n"
        + "".join(f"flush chain inet karamazov {n}\n" for n in rules)
        + elements
        + "table inet karamazov {\n"
        + "".join(f"\tchain {n} {{\n{text}\t}}\n" for n, text in rules.items() if text) + "}\n"
    )


def render_nft(protected: list[str], early: bool = False, enforce: bool = True) -> str:
    """The "inet karamazov" table.

    Priority -100 runs before firewall4's filter chains (priority 0), so a drop here wins, and
    `fw4 reload` only rebuilds "inet fw4", never this table. Protected addresses (the router,
    its DNS servers and gateways, your own list) are let through before any block rule, so a bad
    feed entry cannot cut the router off. Only a new connection from a listed address to a protected
    device behind the router is dropped. Inbound traffic from a listed address is dropped, with
    `early` before the router looks up a route or tracks the connection (priority -300); traffic
    towards one is rejected, so a client fails fast instead of timing out.
    """
    return ("# Generated by karamazov render. Loaded with nft -f; replaces the whole table.\n"
            "table inet karamazov\ndelete table inet karamazov\n" + _nft_body(protected, early, enforce))


def render_protect_update(protected: list[str], early: bool = False, enforce: bool = True) -> str:
    """Refresh the never-block sets and the rules of a loaded table, keeping bans and feeds in place."""
    return _nft_body(protected, early, enforce)


IPS_CHAINS = (("ips_input", "input"), ("ips_forward", "forward"), ("ips_output", "output"))
# Ports where everything after the first message is encrypted.
IPS_ENCRYPTED = "{ 22, 443, 465, 853, 990, 993, 995, 8443 }"


def render_ips_nft(mode: str, wan: list[str], extra: bool = False) -> str:
    """The chains that hand the first packets of each connection to karamazov-ips.

    They run after the block lists, so nothing that is dropped anyway is read. Without the program, or when it cannot
    keep up, packets pass ("bypass"). Only a connection's beginning is read, and more of it when it was opened from
    the internet, because that is where attacks on devices and servers are. `extra`: the user has rules of their own,
    which may look at the answers from the internet and at server names too.

    Counts start at 1, so nothing is read if the kernel does not count packets, instead of everything.
    """
    head = "table inet karamazov {\n" + "".join(
        f"\tchain {n} {{ type filter hook {h} priority -90; policy accept; }}\n" for n, h in IPS_CHAINS) + "}\n"
    if mode not in ("detect", "prevent"):
        return head + "".join(f"flush chain inet karamazov {n}\ndelete chain inet karamazov {n}\n" for n, _ in IPS_CHAINS)
    ask, answer = ((f"queue num {n} bypass" if mode == "prevent" else f"log group {n} queue-threshold 32")
                   for n in (IPS_NUMBER, IPS_NUMBER + 1))
    outside = "{ " + ", ".join(f'"{w}"' for w in wan) + " }"
    start = '\t\tiifname "lo" return\n'
    tcp = "\t\tct state != established return\n\t\tmeta l4proto != tcp return\n"
    # The answer to a caller from outside shows later that the caller really is at its address.
    proof = f"\t\toifname {outside} tcp flags & (syn | ack) == (syn | ack) limit rate 500/second burst 500 packets {answer}\n"
    # A receiver leaves a byte that is marked as urgent out of the data, so it would read something else than the
    # program. Without the mark, both read the same.
    urgent = "tcp flags & urg == urg @th,104,8 set @th,104,8 & 0xdf\n" if mode == "prevent" else ""
    first = "ct state new tcp flags & (syn | ack) == syn tcp option fastopen exists"
    called = (f"\t\tiifname {outside} meta l4proto udp ct direction original ct original packets 1-4 {ask}\n"
              # The first packet of all is read if it can carry data (TCP Fast Open). Its sender may be made up, so the
              # limit keeps a flood from pushing other connections out of the table. In prevent, nothing passes unread:
              # the caller tries again without data, as the standard asks.
              f"\t\tiifname {outside} {first} limit rate 200/second burst 200 packets {ask}\n"
              + (f"\t\tiifname {outside} {first} drop\n" if mode == "prevent" else "") + tcp +
              "\t\ttcp flags & (syn | rst) != 0 return\n"
              + (f"\t\tiifname {outside} ct direction original ct original packets 1-1000 {urgent}" if urgent else "") +
              f"\t\tiifname {outside} ct direction original ct original packets 1-1000 {ask}\n")
    answers = f"\t\toifname {outside} ct direction reply ct reply packets 1-12 {answer}\n"
    clear = f"\t\tct direction original ct original packets 1-24 {urgent}" if urgent else ""
    calls = f"\t\ttcp dport {IPS_ENCRYPTED} return\n{clear}\t\tct direction original ct original packets 1-24 {ask}\n"
    if extra:
        calls = (f"\t\tct direction reply tcp sport != {IPS_ENCRYPTED} ct reply packets 1-12 {answer}\n"
                 f"\t\ttcp dport {IPS_ENCRYPTED} ct original packets 5-4294967295 return\n"
                 f"{clear}\t\tct direction original ct original packets 1-24 {ask}\n")
    rules = {
        "ips_input": start + called if wan else "",
        "ips_forward": (proof + called + answers if wan else tcp + "\t\ttcp flags & (syn | rst) != 0 return\n") + calls,
        "ips_output": '\t\toifname "lo" return\n' + proof + tcp + "\t\ttcp flags & (syn | rst) != 0 return\n" + answers if wan else "",
    }
    return (head + "".join(f"flush chain inet karamazov {n}\n" for n, _ in IPS_CHAINS) + "table inet karamazov {\n"
            + "".join(f"\tchain {n} {{\n{text}\t}}\n" for n, text in rules.items() if text) + "}\n")


# With flow offloading, fw4 takes a connection out of the firewall after its first packets. While packets are read,
# this many of both directions pass first.
IPS_OFFLOAD_AFTER = 60


def offload_changes(chain: str, reading: bool) -> list[str]:
    """Commands for nft that make fw4's offloading rule wait, or not wait any more. `chain`: from `nft -a list chain`."""
    out = []
    for line in chain.splitlines():
        m = re.match(r"\s*meta l4proto \{ tcp, udp \} (ct packets [^f]{1,20})?flow add @(\w+) # handle (\d+)$", line)
        if m and bool(m[1]) != reading:
            wait = f"ct packets > {IPS_OFFLOAD_AFTER} " if reading else ""
            out.append(f"replace rule inet fw4 forward handle {m[3]} meta l4proto {{ tcp, udp }} {wait}flow add @{m[2]}")
    return out


def ips_mode(opts: dict[str, Any]) -> str:
    """What is really read: nothing while Karamazov is off or karamazov-ips is not installed."""
    return str(opts["ips"]) if _bool(opts, "enabled") and IPS_PROGRAM.exists() else "off"


def cmd_ips_offload(reading: Optional[bool] = None, run: Runner = _run) -> dict[str, Any]:
    if reading is None:
        reading = ips_mode(main_options(parse_uci_show(run(["uci", "-q", "show", "karamazov"])))) != "off"
    changes = offload_changes(run(["nft", "-a", "list", "chain", "inet", "fw4", "forward"]), reading)
    for change in changes:
        run(["nft", change])
    return {"ok": True, "changed": len(changes)}


def custom_lists(opts: dict[str, Any], protected: list[str]) -> tuple[list[str], list[str]]:
    """Your own block lists from UCI: (networks, domains). Protected networks are dropped."""
    prot = [ipaddress.ip_network(n) for n in protected]
    feeds = _import("update_feeds")
    nets: list[str] = []
    for raw in _as_list(opts.get("block_ip")):
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError:
            continue
        # Public addresses only: private, CGNAT (the ISP's own gateways), documentation,
        # link-local and multicast ranges are never yours to block from a router list.
        if not net.is_global or net.is_multicast or net.prefixlen < (8 if net.version == 4 else 32):
            continue
        # A wide range is "global" even with a private network in it.
        if any(net.overlaps(p) for p in feeds.PRIVATE_INTERNAL_NETS | feeds.IMMUTABLE_PROTECTED_NETS if p.version == net.version):
            continue
        if any(net.overlaps(p) for p in prot if p.version == net.version):
            continue
        nets.append(str(net))
    domains = []
    for raw in _as_list(opts.get("block_domain")):
        name = _import("dns_blocklist").normalize_domain(raw)
        if name:
            domains.append(name)
    return sorted(set(nets)), sorted(set(domains))


# What the engine takes as the name of a zone (zones.py), in any case. UNZONED is its word for all other traffic.
_ZONE_NAME_RE = re.compile(r"(?!UNZONED\Z)[A-Z][A-Z0-9_]{0,15}")


def zone_names(zones: list[dict[str, Any]]) -> list[str]:
    """The name of each zone for the engine. It leaves out a zone whose name it cannot take or knows already, and the
    devices in it would get the mode at the top. Such a zone gets a number for a name and keeps its own mode."""
    asked, names = [str(z["name"]).upper() for z in zones], []
    for i, name in enumerate(asked, 1):
        if not _ZONE_NAME_RE.fullmatch(name) or name in names:
            name = f"ZONE_{i}"
            while name in asked or name in names:
                name += "_"
        names.append(name)
    return names


def zone_list(uci: dict[str, Any], interfaces: dict[str, dict[str, list[str]]]) -> list[dict[str, Any]]:
    """The zones, each with the networks and adapters of the interfaces that it names."""
    zones = []
    for z in uci["typed"].get("zone", []):
        name = str(z.get("name", "")).strip() or "(no name)"
        chosen = [w for v in _as_list(z.get("interface")) for w in v.split()]
        found = [interfaces[i] for i in chosen if i in interfaces]
        zones.append({"name": name, "mode": str(z.get("mode", "monitor")), "interfaces": chosen,
                      "networks": list(dict.fromkeys(_as_list(z.get("network")) + [n for f in found for n in f["networks"]])),
                      "devices": list(dict.fromkeys(_as_list(z.get("device")) + [d for f in found for d in f["devices"]]))})
    return zones


def render_heuristics(uci: dict[str, Any], facts: dict[str, Any]) -> dict[str, Any]:
    opts = main_options(uci)
    alert = _int(opts, "alert_threshold", 1, 100)
    ban_short = max(alert, _int(opts, "ban_short_threshold", 1, 100))
    ban_long = max(ban_short, _int(opts, "ban_long_threshold", 1, 100))
    zones = zone_list(uci, facts.get("interfaces", {}))
    cfg: dict[str, Any] = {
        "mode": opts["mode"] if _bool(opts, "enabled") else "monitor",
        "thresholds": {"alert": alert, "ban_short": ban_short, "ban_long": ban_long},
        "short_ban_ttl": _int(opts, "short_ban_ttl", 60, 86400),
        "long_ban_ttl": _int(opts, "long_ban_ttl", 3600, 30 * 86400),
        "allow_internal_ban": _bool(opts, "allow_internal_ban"),
        "block_behaviour": _bool(opts, "block_behaviour"),
        # No CrowdSec on a stock router: a failed cscli call would roll every ban back.
        "crowdsec_push": False,
        "enforcer_sock": ENFORCER_SOCK,
        "syslog_server_ip": str(opts.get("syslog_server", "")),
        "syslog_port": _int(opts, "syslog_port", 1, 65535),
        "db_path": str(DB_PATH),
        # /var is RAM on OpenWrt: keep the findings database small.
        "max_db_bytes": _int(opts, "db_max_mb", 1, 256) * 1024 * 1024,
        "eve_sock": "/var/run/karamazov/eve.sock",
        "eve_json": "/var/run/karamazov/no-suricata.json",
        "dpi_sock": "/var/run/karamazov/dpi.sock",
        "zones": [{**z, "name": name} for z, name in zip(zones, zone_names(zones))],
        # A device with a public address is still not a stranger, whether a zone has its network or not.
        "own_networks": own_networks(facts.get("home", [])),
        # Traffic outside any zone follows the global mode unless default_zone_mode says
        # otherwise; the global mode stays the ceiling (monitor never blocks).
        "default_zone_mode": str(opts.get("default_zone_mode") or opts["mode"])
        if str(opts.get("default_zone_mode") or opts["mode"]) in MODES else "monitor",
        "dns_resolver_ip": lan_dns_ip(facts.get("addresses", [])),
        "dns_allowlist": " ".join(_as_list(opts.get("dns_allowlist"))),
        "ml": {
            "enabled": True,
            "model_path": str(MODEL_DIR / "active.karamazovml"),
            "self_learning": _bool(opts, "ml_self_learning"),
            "adaptive": _bool(opts, "ml_adaptive"),
            "share_training": _bool(opts, "ml_share_training"),
            "adaptive_max_hosts": device_limit(opts),
            # Flash storage: save the learning sample hourly, not every 10 minutes.
            "reservoir_save_sec": 3600,
        },
    }
    return cfg


def device_limit(opts: dict[str, Any], meminfo: Path = Path("/proc/meminfo")) -> int:
    """How many devices to keep a memory of: option max_devices, or by the router's RAM."""
    wanted = _int(opts, "max_devices", 0, 1024)
    if wanted:
        return max(16, wanted)
    try:
        total = next(int(line.split()[1]) // 1024 for line in meminfo.read_text(encoding="ascii").splitlines()
                     if line.startswith("MemTotal:"))
    except (OSError, ValueError, IndexError, StopIteration):
        return 64
    # The kernel keeps some RAM for itself, so a "512 MB" router reports a little less.
    return next((n for mb, n in ((3600, 1024), (1800, 512), (900, 256), (440, 128)) if total >= mb), 64)


def render_karamazov_json(uci: dict[str, Any]) -> dict[str, Any]:
    opts = main_options(uci)
    custom = []
    for f in uci["typed"].get("feed", []):
        if not _bool({"x": f.get("enabled", "1")}, "x"):
            continue
        custom.append({"name": str(f.get("name", "")), "url": str(f.get("url", "")), "type": str(f.get("type", "ip"))})
    return {
        "general": {"enabled": _bool(opts, "enabled"), "mode": opts["mode"]},
        "dns": {
            "blocking": opts["dns_blocking"],
            "allowlist": " ".join(_as_list(opts.get("dns_allowlist"))),
            "maxDomains": _int(opts, "dns_max_domains", 1000, 1_000_000),
        },
        "feeds": {
            "includeOptIn": _bool(opts, "include_opt_in"),
            "disabledFeeds": _as_list(opts.get("disabled_feed")),
            "custom": custom,
        },
    }


def gather_facts(run: Runner = _run) -> dict[str, Any]:
    ifaces = interface_dump(run)
    return {
        "wan_devices": wan_devices(ifaces),
        "home": home_networks(ifaces),
        "addresses": router_addresses(ifaces),
        "dns": sorted({*interface_dns(ifaces), *upstream_dns(),
                       *dnsmasq_forwards(parse_uci_show(run(["uci", "-q", "show", "dhcp"]), "dhcp"))}),
        "gateways": default_gateways(ifaces),
        "interfaces": interface_networks(ifaces),
    }


def _write(path: Path, content: str, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # A fresh name that nobody can guess: a fixed one could be a link planted by another user.
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            os.fchmod(fh.fileno(), mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def ips_exceptions(opts: dict[str, Any]) -> list[str]:
    """Addresses and networks whose connections are reported and never cut off. Not everything at once: that is what
    `detect` is for."""
    nets: list[str] = []
    for raw in _as_list(opts.get("ips_exception")):
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError:
            continue
        if net.prefixlen and str(net) not in nets:
            nets.append(str(net))
    return nets[:MAX_IPS_EXCEPTIONS]


def ips_disabled_rules(opts: dict[str, Any]) -> list[str]:
    """The numbers of rules that the user switched off."""
    numbers = [str(int(n)) for raw in _as_list(opts.get("ips_disabled_rule")) for n in raw.split()
               if re.fullmatch(r"[0-9]{1,9}", n)]
    return list(dict.fromkeys(numbers))[:MAX_IPS_DISABLED]


def has_local_rules(path: Optional[Path] = None) -> bool:
    try:
        text = (path or IPS_LOCAL_RULES).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return any(line.strip() and not line.lstrip().startswith("#") for line in text.splitlines())


def ips_status(opts: dict[str, Any], run: Runner = _run) -> dict[str, Any]:
    out: dict[str, Any] = {"mode": opts["ips"]}
    if opts["ips"] == "off":
        return out
    try:
        with _import("live_model").open_plain(IPS_STATS) as fh:  # written by the service user
            stats = json.loads(fh.read(4096))
        # Written every ten seconds; an old file is from a program that does not run any more.
        if abs(time.time() - int(stats["time"])) < 60:
            out.update({k: v for k, v in stats.items() if isinstance(v, (int, bool))})
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        pass
    out["chains_loaded"] = "chain ips_forward" in run(["nft", "list", "chain", "inet", "karamazov", "ips_forward"])
    # Packets that fw4 offloads at once are never read.
    out["offload_hides_traffic"] = bool(offload_changes(run(["nft", "-a", "list", "chain", "inet", "fw4", "forward"]), True))
    return out


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def cmd_render(run: Runner = _run, out_dir: Path = RUN_ETC, custom_dir: Path = CUSTOM_DIR,
               reload: Optional[Callable[..., dict[str, Any]]] = None) -> dict[str, Any]:
    """reload: tells a running enforcer that your own block list changed. One that starts now reads it by itself."""
    uci = parse_uci_show(run(["uci", "-q", "show", "karamazov"]))
    opts = main_options(uci)
    facts = gather_facts(run)
    protected = protected_networks(opts, facts)
    early = early_drop(opts, facts)
    enforce = opts["mode"] == "enforce"
    # Read by the unprivileged engine (the directory itself is karamazov-only, 0750).
    _write(out_dir / "heuristics.json", json.dumps(render_heuristics(uci, facts), indent=2) + "\n", 0o644)
    settings = render_karamazov_json(uci)
    _write(out_dir / "karamazov.json", json.dumps(settings, indent=2) + "\n", 0o644)
    # The service compares it with what the last download used.
    _write(out_dir / "feeds-wanted", json.dumps(settings["feeds"]) + "\n", 0o644)
    _write(out_dir / "protected-nets.conf", render_protected_nets(protected), 0o644)
    _write(out_dir / "dpi-interfaces", "".join(f"{i}\n" for i in dpi_interfaces(opts)), 0o644)
    _write(out_dir / "karamazov.nft", render_nft(protected, early, enforce), 0o600)
    _write(out_dir / "protect-update.nft", render_protect_update(protected, early, enforce), 0o600)
    _write(out_dir / "ips.nft", render_ips_nft(ips_mode(opts), facts["wan_devices"], has_local_rules()), 0o600)
    _write(out_dir / "ips.spare", ",".join(ips_exceptions(opts)) + "\n", 0o644)
    _write(out_dir / "ips.without", ",".join(ips_disabled_rules(opts)) + "\n", 0o644)
    _write(out_dir / "ips.home", ",".join(facts["home"]) + "\n", 0o644)
    nets, domains = custom_lists(opts, protected)
    own = "".join(f"{n}\n" for n in nets)
    changed = own != _read(custom_dir / "blocklist.txt")
    _write(custom_dir / "blocklist.txt", own, 0o644)
    _write(custom_dir / "domains.txt", "".join(f"{d}\n" for d in domains), 0o644)
    if changed and reload is not None:
        reload({"action": "reload_custom_table"}, timeout=30.0)
    return {"ok": True, "protected": len(protected), "custom_ips": len(nets), "custom_domains": len(domains),
            "dir": str(out_dir)}


# ---------------------------------------------------------------- runtime queries

def enforcer_call(payload: dict[str, Any], sock_path: str = ENFORCER_SOCK, timeout: float = 5.0) -> dict[str, Any]:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(sock_path)
            s.sendall((json.dumps(payload) + "\n").encode())
            buf = b""
            while not buf.endswith(b"\n") and len(buf) < 4 * 1024 * 1024:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        return json.loads(buf.decode() or "{}")
    except (OSError, ValueError) as exc:
        return {"ok": False, "status": "enforcer_unreachable", "error": str(exc)[:200]}


def _import(name: str) -> Any:
    for d in (LIB_DIR / "scripts", LIB_DIR / "karamazov-ml", LIB_DIR):
        if d.is_dir() and str(d) not in sys.path:
            sys.path.insert(0, str(d))
    return __import__(name)


def _as_service() -> None:
    """The findings, marks and models are files of the service user: root's rights are given up before they are opened."""
    _import("drop_root").drop_root(SERVICE_USER)


def running_services(run: Runner = _run) -> set[str]:
    try:
        data = json.loads(run(["ubus", "call", "service", "list", json.dumps({"name": "karamazov"})]) or "{}")
    except ValueError:
        return set()
    inst = data.get("karamazov", {}).get("instances", {}) if isinstance(data, dict) else {}
    return {name for name, i in inst.items() if i.get("running")} if isinstance(inst, dict) else set()


def dpid_stats(path: Path = DPI_STATS) -> dict[str, Any]:
    """What karamazov-dpid wrote last, or nothing."""
    try:
        with _import("live_model").open_plain(path) as fh:
            stats = json.loads(fh.read(65536))
        return stats if isinstance(stats, dict) else {}
    except (OSError, ValueError, RecursionError, ImportError):
        return {}


def _count(value: Any) -> int:
    return value if type(value) is int and value > 0 else 0


def capture_status(opts: dict[str, Any], running: bool, path: Path = DPI_STATS) -> list[dict[str, Any]]:
    """Each chosen adapter and whether karamazov-dpid reads it now: watching, missing, unreadable or stopped."""
    rows = dpid_stats(path).get("interfaces") if running else None
    told = {r["name"]: r for r in (rows if isinstance(rows, list) else []) if isinstance(r, dict) and isinstance(r.get("name"), str)}
    out = []
    for name in dpi_interfaces(opts):
        row = told.get(name, {})
        state = row.get("state")
        out.append({"name": name, "state": state if state in ("watching", "missing", "unreadable") else
                    "starting" if running else "stopped",
                    "packets": _count(row.get("packets")), "dropped": _count(row.get("dropped"))})
    return out


def dpi_rules_left_out(path: Path = DPI_STATS) -> dict[str, int]:
    """How many lines of dpi-policy.conf karamazov-dpid could not use, and the number of the first one."""
    stats = dpid_stats(path)
    return {"count": _count(stats.get("rules_left_out")), "first": _count(stats.get("first_left_out"))}


def setup_notes(uci: dict[str, Any], protected: list[str], status: dict[str, Any],
                names_logged: bool) -> list[dict[str, Any]]:
    """Settings that do less than they seem to, and parts that do not work. The web page has a text for each id."""
    opts = main_options(uci)
    if not _bool(opts, "enabled"):
        return []
    monitor = opts["mode"] != "enforce"
    asked = uci["named"].get("main", {})
    notes: list[dict[str, Any]] = []

    def note(when: Any, what: str, items: Optional[list[str]] = None) -> None:
        if when:
            notes.append({"id": what, "items": [str(i)[:80] for i in (items or [])[:10]]})

    services = status["services"]
    note(not services["enforcer"], "enforcer_stopped")
    note(not services["heuristics"], "engine_stopped")
    dpi = _bool(opts, "dpi")
    dns = _bool(opts, "dns_events")
    note(not (_bool(opts, "flow_events") or dns or dpi or opts["ips"] != "off"), "nothing_watched")
    note(dpi and not DPI_PROGRAM.exists(), "dpi_missing")
    rules = status.get("dpi_rules_left_out") or {}
    unused = [rules["count"], rules["first"]] if rules.get("count") else []
    note(dpi and unused, "dpi_rules_left_out", unused)
    note(opts["ips"] != "off" and not IPS_PROGRAM.exists(), "ips_missing")
    note(str(asked.get("ips")) == "prevent" and monitor, "ips_monitor")
    note(dns and not names_logged, "dns_log_off")
    note(opts["dns_blocking"] != "off" and monitor, "dns_monitor")
    note(monitor and any(z.get("mode") == "enforce" for z in uci["typed"].get("zone", [])), "zone_monitor")
    zones = zone_list(uci, {})
    renamed = [f"{z['name']} -> {name}" for z, name in zip(zones, zone_names(zones)) if z["name"].upper() != name]
    note(renamed, "zone_names", renamed)
    alert, short, long = (_int(opts, k, 1, 100) for k in ("alert_threshold", "ban_short_threshold", "ban_long_threshold"))
    note(short < alert or long < short, "scores_order")
    left_out = [v for v in _as_list(opts.get("block_ip")) if not custom_lists({"block_ip": [v]}, protected)[0]]
    left_out += [v for v in _as_list(opts.get("block_domain")) if not custom_lists({"block_domain": [v]}, protected)[1]]
    note(left_out, "lists_left_out", left_out)
    wrong = [v for v in _as_list(opts.get("protected_net")) if not protected_networks({"protected_net": [v]}, {})]
    note(wrong, "protected_left_out", wrong)
    cut = status.get("dns_left_out")
    note(cut, "dns_list_cut", [cut])
    note(status.get("model_missing"), "model_missing")
    feeds = status.get("feeds") or {}
    note(not feeds.get("updated_at_utc"), "feeds_never")
    failed = [str(f.get("name") or f.get("id")) for f in feeds.get("catalog") or [] if f.get("status") in ("failed", "stale_cached")]
    note(failed, "feeds_failed", failed)
    return notes


def lease_names(path: Optional[Path] = None) -> dict[str, str]:
    """Address -> name that the device gave when it asked dnsmasq for an address. Anybody can choose any name."""
    names = {}
    for line in _read(path or LEASES).splitlines()[:4096]:
        words = line.split()
        if len(words) >= 4 and _ip(words[2]) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", words[3]):
            names[_ip(words[2])] = words[3]
    return names


def _has_content(path: Path) -> bool:
    try:
        return path.stat().st_size > 0
    except OSError:
        return False


def cmd_status(run: Runner = _run) -> dict[str, Any]:
    uci = parse_uci_show(run(["uci", "-q", "show", "karamazov"]))
    opts = main_options(uci)
    running = running_services(run)
    out: dict[str, Any] = {
        "version": VERSION,
        "enabled": _bool(opts, "enabled"),
        "mode": opts["mode"],
        "dns_blocking": opts["dns_blocking"],
        "services": {n: n in running for n in ("enforcer", "heuristics", "collect", "dpid", "ips")},
        "ips": ips_status(opts, run),
    }
    out["dpi_interfaces"] = capture_status(opts, out["services"]["dpid"]) if _bool(opts, "dpi") else []
    out["dpi_rules_left_out"] = dpi_rules_left_out() if out["services"]["dpid"] else {}
    facts = gather_facts(run)
    out["zones"] = [{k: z[k] for k in ("name", "mode", "interfaces", "networks")}
                    for z in zone_list(uci, facts["interfaces"])]
    # Not the whole table: nft would read every address of the feeds for it.
    out["firewall_table_loaded"] = "table inet karamazov" in run(["nft", "list", "chain", "inet", "karamazov", "input"])
    names_logged = run(["uci", "-q", "get", "dhcp.@dnsmasq[0].logqueries"]).strip() == "1"
    out["dns_left_out"] = _import("dnsmasq_blocklist").left_out() if opts["dns_blocking"] == "all" else 0
    out["model_missing"] = _bool(opts, "enabled") and not _has_content(MODEL_DIR / "active.karamazovml")
    _as_service()  # nothing below needs root
    try:
        qdb = _import("query_db")
        out["summary"] = qdb.query_summary(DB_PATH, FEEDS_DIR)
        out["feeds"] = out["summary"].pop("feeds")
        # Only the feeds that a router uses.
        out["feeds"]["catalog"] = [f for f in out["feeds"]["catalog"] if f["target"] in OPENWRT_FEED_TARGETS.split(",")]
    except Exception as exc:  # noqa: BLE001
        out["summary_error"] = str(exc)[:200]
    out["active_bans"] = enforcer_call({"action": "ping"}).get("active_bans")
    try:
        lm = _import("live_model")
        out["self_learning"] = lm.self_learning_status(MODEL_DIR)
        out["self_learning"]["enabled"] = _bool(opts, "ml_self_learning")
    except Exception as exc:  # noqa: BLE001
        out["self_learning_error"] = str(exc)[:200]
    try:
        out["adaptive"] = {**_import("adaptive_model").adaptive_status(MODEL_DIR), "enabled": _bool(opts, "ml_adaptive")}
    except Exception as exc:  # noqa: BLE001
        out["adaptive_error"] = str(exc)[:200]
    out["notes"] = setup_notes(uci, protected_networks(opts, facts), out, names_logged)
    return out


def cmd_threats(limit: int, search: str = "") -> dict[str, Any]:
    _as_service()
    qdb = _import("query_db")
    return qdb.query_events(DB_PATH, limit=limit, offset=0, search=search)


def recent_findings() -> dict[str, Any]:
    """The newest findings, and older serious ones, so that many small ones do not push those out."""
    out = cmd_threats(OVERVIEW_ROWS)
    rows = out.get("items") or []
    if (out.get("total") or 0) > len(rows):
        there = {f["id"] for f in rows}
        older = _import("query_db").query_events(DB_PATH, limit=OVERVIEW_ROWS, min_score=SERIOUS_SCORE)["items"]
        out["items"] = rows + [f for f in older if f["id"] not in there]
    return out


def cmd_overview(with_silenced: bool = False) -> dict[str, Any]:
    """What the web page shows, from one program start: on a router the start takes longer than the work."""
    parts: dict[str, Callable[[], dict[str, Any]]] = {
        "bans": lambda: enforcer_call({"action": "list"}), "status": cmd_status, "threats": recent_findings}
    if with_silenced:
        parts["silenced"] = cmd_silenced
    out: dict[str, Any] = {"ok": True}
    # Only root may ask for the bans, and status gives root up when its own part is done.
    for name, ask in parts.items():
        try:
            out[name] = ask()
        except Exception as exc:  # noqa: BLE001 - the others are still shown
            out[name] = {"ok": False, "error": str(exc)[:200]}
    shown = {str(f.get(k)) for f in out["threats"].get("items") or [] for k in ("src_ip", "dst_ip")}
    out["names"] = {ip: name for ip, name in lease_names().items() if ip in shown}
    return out


def cmd_ban(target: str, seconds: int) -> dict[str, Any]:
    """Block an address by hand, in Monitor too. The enforcer refuses the router's own, protected and private ones."""
    return enforcer_call({"action": "ban", "ip": target, "ttl": max(60, min(30 * 86400, seconds)), "reason": "manual_ui"})


def cmd_notify(test: bool = False, run: Runner = _run) -> dict[str, Any]:
    """Read the settings as root, then do everything else, the network too, as the service user."""
    opts = main_options(parse_uci_show(run(["uci", "-q", "show", "karamazov"])))
    # The init script moves an address of older versions out of the main settings; until then it still counts.
    address = parse_uci_show(run(["uci", "-q", "show", NOTIFY_CONFIG]), NOTIFY_CONFIG)["named"].get("main", {}).get("notify_url")
    settings = {"url": address or opts["notify_url"], "format": opts["notify_format"], "minScore": opts["notify_score"],
                "details": _bool(opts, "notify_details")}
    notifier = _import("notifier")
    try:
        gone = _import("drop_root").drop_root(SERVICE_USER)
    except OSError as exc:
        return {"ok": False, "error": str(exc)[:200]}
    if not gone and os.geteuid() == 0:
        return {"ok": False, "error": f"there is no user {SERVICE_USER}"}
    if test:
        return notifier.test(settings, CA_BUNDLE)
    if not _bool(opts, "enabled"):
        return {"ok": True, "status": "off", "sent": 0}
    return notifier.run(settings, DB_PATH, ca_bundle=CA_BUNDLE)


def cmd_false_alarm(finding_id: int, value: bool) -> dict[str, Any]:
    _as_service()
    return _import("false_alarms").mark(DB_PATH, finding_id, value, model_dir=MODEL_DIR)


def cmd_silenced() -> dict[str, Any]:
    _as_service()
    return _import("false_alarms").silenced(DB_PATH, model_dir=MODEL_DIR)


def cmd_unsilence(silence_id: str) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{16}", silence_id):
        return {"ok": False, "error": "Invalid id"}
    _as_service()
    return _import("false_alarms").unsilence(DB_PATH, silence_id, model_dir=MODEL_DIR)


def cmd_confirm_attack(finding_id: int, value: bool) -> dict[str, Any]:
    _as_service()
    return _import("false_alarms").confirm(DB_PATH, finding_id, value, model_dir=MODEL_DIR)


def cmd_update_feeds(run_cmd: Callable[..., Any] = subprocess.run,
                     reload: Callable[..., dict[str, Any]] = enforcer_call, out_dir: Path = RUN_ETC,
                     run: Runner = _run) -> dict[str, Any]:
    script = LIB_DIR / "scripts" / "update_feeds.py"
    wanted = _read(out_dir / "feeds-wanted")
    argv = [sys.executable, str(script),
            "--manifest", str(LIB_DIR / "scripts" / "feeds_manifest.json"),
            "--feeds-dir", str(FEEDS_DIR), "--staging-root", "/var/db/karamazov/staging",
            "--rules-dir", "/var/db/karamazov/unused-rules", "--clamav-dir", "/var/db/karamazov/unused-clamav",
            "--protected-nets", str(RUN_ETC / "protected-nets.conf"), "--custom-yara", "",
            "--config", str(RUN_ETC / "karamazov.json"),
            "--firewall", "nft", "--targets", OPENWRT_FEED_TARGETS,
            "--ca-bundle", CA_BUNDLE, "--leave-table",
            # The service may be stopped before the download ends: see refresh_dns.
            "--dns-backend", "none"]
    proc = run_cmd(argv, capture_output=True, text=True, timeout=1800, check=False)
    try:
        res = json.loads((proc.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "error": (proc.stderr or "")[-500:]}
    if res.get("ok"):
        # Until this is the same as feeds-wanted, the service starts another download.
        _write(out_dir / "feeds-used", wanted, 0o644)
    if res.get("ok") or res.get("rebuilt"):
        # Only now that the updater has given its memory back: both together, with nft, ran a router
        # with 256 MB out of memory.
        loaded = reload({"action": "reload_feed_table"}, timeout=150.0)
        if not loaded.get("ok"):
            res["firewall_error"] = str(loaded.get("error") or loaded.get("status") or "")[:200]
        res["dns"] = refresh_dns(out_dir, run)
    return res


def refresh_dns(out_dir: Path = RUN_ETC, run: Runner = _run) -> dict[str, Any]:
    """Put the new names into dnsmasq, unless the service is stopped by now: stopped means not blocking. The next start does it."""
    stopped = out_dir / "stopped"  # made by the service before it takes the list away
    if stopped.exists() or not running_services(run):
        return {"ok": True, "status": "stopped"}
    dns = _import("dnsmasq_blocklist")
    try:
        cfg = json.loads(_read(out_dir / "karamazov.json") or "{}")
        res = dns.apply(cfg)
        if stopped.exists():  # it took the list away just before this one was written
            res = dns.apply({})
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": str(exc)[:200]}
    return res


def cmd_training(command: str, code: str = "") -> dict[str, Any]:
    """The training data that the user agreed to share. Its files belong to the service user, and so does this job."""
    _import("drop_root").drop_root("karamazov")
    if command != "preview":  # that one contacts nobody
        _import("update_feeds").ensure_idna()  # python3-light cannot look up any name without it
    return _import("training_share").run(command, MODEL_DIR, code)


def cmd_learn() -> dict[str, Any]:
    _as_service()
    lm = _import("live_model")
    try:
        return lm.self_learn(MODEL_DIR)
    except (OSError, ValueError) as exc:
        return {"status": "error", "reason": str(exc)[:200]}


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="karamazov", description="Karamazov for OpenWrt")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("render", help="write daemon configs and the nftables table from UCI")
    p_off = sub.add_parser("ips-offload", help="make flow offloading wait until karamazov-ips has read a connection's first packets")
    p_off.add_argument("wait", nargs="?", choices=("on", "off"), help="default: as the settings say")
    sub.add_parser("status", help="services, counts, feeds and learning state as JSON")
    p_ov = sub.add_parser("overview", help="status, recent findings and bans together as JSON, for the web page")
    p_ov.add_argument("--silenced", action="store_true", help="also what silenced prints")
    p_th = sub.add_parser("threats", help="recent findings as JSON")
    p_th.add_argument("--limit", type=int, default=50)
    p_th.add_argument("--search", default="")
    sub.add_parser("bans", help="active bans as JSON")
    p_ba = sub.add_parser("ban", help="block an address on the internet for a while, in monitor mode too")
    p_ba.add_argument("target")
    p_ba.add_argument("seconds", type=int, nargs="?", default=86400, help="60 to 2592000, default one day")
    p_un = sub.add_parser("unban", help="lift a ban")
    p_un.add_argument("target")
    p_fa = sub.add_parser("false-alarm", help="mark a finding as a false alarm, or take the mark back")
    p_fa.add_argument("id", type=int)
    p_fa.add_argument("set", nargs="?", choices=("yes", "no"), default="yes")
    sub.add_parser("silenced", help="what false-alarm marks keep quiet, and until when, as JSON")
    p_si = sub.add_parser("unsilence", help="take back one entry of that list")
    p_si.add_argument("id")
    p_ca = sub.add_parser("confirm-attack", help="confirm a finding as a real attack, or take that back")
    p_ca.add_argument("id", type=int)
    p_ca.add_argument("set", nargs="?", choices=("yes", "no"), default="yes")
    sub.add_parser("update-feeds", help="download feeds now and refresh the firewall and DNS lists")
    sub.add_parser("learn", help="one self-learning attempt (normally run daily by cron)")
    p_tr = sub.add_parser("training", help="shared training data: show the next report, send it when due, delete everything, "
                                           "or use an invitation")
    p_tr.add_argument("action", choices=("preview", "send", "delete", "join"))
    p_tr.add_argument("code", nargs="?", default="")
    p_no = sub.add_parser("notify", help="tell the address in the settings about new serious findings (normally run by cron)")
    p_no.add_argument("--test", action="store_true", help="send a test message instead")
    args = parser.parse_args(argv)

    if args.cmd == "render":
        res: dict[str, Any] = cmd_render(reload=enforcer_call)
    elif args.cmd == "ips-offload":
        res = cmd_ips_offload(None if args.wait is None else args.wait == "on")
    elif args.cmd == "status":
        res = cmd_status()
    elif args.cmd == "overview":
        res = cmd_overview(args.silenced)
    elif args.cmd == "threats":
        res = cmd_threats(max(1, min(args.limit, 500)), args.search[:128])
    elif args.cmd == "bans":
        res = enforcer_call({"action": "list"})
    elif args.cmd == "ban":
        res = cmd_ban(args.target, args.seconds)
    elif args.cmd == "notify":
        res = cmd_notify(args.test)
    elif args.cmd == "unban":
        res = enforcer_call({"action": "unban", "ip": args.target})
    elif args.cmd == "false-alarm":
        res = cmd_false_alarm(args.id, args.set == "yes")
    elif args.cmd == "silenced":
        res = cmd_silenced()
    elif args.cmd == "unsilence":
        res = cmd_unsilence(args.id)
    elif args.cmd == "confirm-attack":
        res = cmd_confirm_attack(args.id, args.set == "yes")
    elif args.cmd == "update-feeds":
        res = cmd_update_feeds()
    elif args.cmd == "training":
        res = cmd_training(args.action, args.code[:64])
    else:
        res = cmd_learn()
    print(json.dumps(res, default=str))
    return 0 if res.get("ok", True) is not False else 1


if __name__ == "__main__":
    raise SystemExit(main())
