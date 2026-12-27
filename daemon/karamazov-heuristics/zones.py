#!/usr/bin/env python3
"""User-defined zones: place each event in a zone by capture interface, then by subnet.

The admin defines zones in the Web UI (name, interfaces, mode). The template renders each
zone with the device names and interface networks it covers. Traffic that matches no zone
is UNZONED and gets the configured default mode; nothing falls back to a built-in zone.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable

UNZONED = "UNZONED"
VALID_MODES = ("disabled", "monitor", "enforce")
ZONE_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,15}\Z")
_DEVICE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}\Z")
MAX_ZONES = 64
MAX_NETWORKS_PER_ZONE = 64

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def normalize_zone_name(raw: Any) -> str:
    """Upper-case a zone name; return "" if it is not a valid name."""
    if not isinstance(raw, str):
        return ""
    name = raw.strip().upper()
    return name if ZONE_NAME_RE.match(name) else ""


def _normalize_mode(raw: Any, default: str = "monitor") -> str:
    mode = str(raw or "").strip().lower()
    return mode if mode in VALID_MODES else default


def _normalize_device(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    # Suricata names netmap host-stack rings "igb1^"; the zone belongs to the NIC.
    dev = raw.strip().rstrip("^")
    return dev if _DEVICE_RE.match(dev) else ""


def _parse_networks(raw: Iterable[Any]) -> list[Network]:
    nets: list[Network] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            continue
        try:
            nets.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            continue
        if len(nets) >= MAX_NETWORKS_PER_ZONE:
            break
    return nets


@dataclass(frozen=True)
class Zone:
    name: str
    mode: str = "monitor"
    icap: bool = False
    devices: tuple[str, ...] = ()
    networks: tuple[Network, ...] = field(default_factory=tuple)


class ZoneMap:
    """Resolve events to zones; built from the rendered heuristics.json / karamazov.json."""

    def __init__(self, zones: Iterable[Zone] = (), default_mode: str = "monitor") -> None:
        self.default_mode = _normalize_mode(default_mode)
        self.zones: dict[str, Zone] = {}
        self._by_device: dict[str, str] = {}
        prefixes: list[tuple[Network, str]] = []
        for zone in zones:
            if zone.name in self.zones or len(self.zones) >= MAX_ZONES:
                continue
            self.zones[zone.name] = zone
            for dev in zone.devices:
                self._by_device.setdefault(dev, zone.name)
            prefixes.extend((net, zone.name) for net in zone.networks)
        # Longest prefix first, so a /24 inside a /16 wins.
        self._prefixes = sorted(prefixes, key=lambda p: p[0].prefixlen, reverse=True)
        # Networks behind the router that belong to no zone. They only say whose an address is, not what to watch or block.
        self.own_networks: list[Network] = []
        self._zone_of = lru_cache(maxsize=4096)(self._find_zone)  # the same few hosts repeat on every flow

    @classmethod
    def from_config(cls, cfg: dict[str, Any]) -> "ZoneMap":
        raw_zones = cfg.get("zones") if isinstance(cfg, dict) else None
        zones: list[Zone] = []
        if isinstance(raw_zones, dict):
            # Older hand-edited form: {"NAME": "mode"} with no interface data.
            for name, mode in raw_zones.items():
                norm = normalize_zone_name(name)
                if norm and str(mode).strip().lower() in VALID_MODES:
                    zones.append(Zone(name=norm, mode=_normalize_mode(mode)))
        elif isinstance(raw_zones, list):
            for entry in raw_zones:
                if not isinstance(entry, dict):
                    continue
                norm = normalize_zone_name(entry.get("name"))
                if not norm:
                    continue
                devices = entry.get("devices") if isinstance(entry.get("devices"), list) else []
                networks = entry.get("networks") if isinstance(entry.get("networks"), list) else []
                zones.append(Zone(
                    name=norm,
                    mode=_normalize_mode(entry.get("mode")),
                    icap=entry.get("icap") is True,
                    devices=tuple(d for d in (_normalize_device(x) for x in devices) if d),
                    networks=tuple(_parse_networks(networks)),
                ))
        default = cfg.get("default_zone_mode", "monitor") if isinstance(cfg, dict) else "monitor"
        found = cls(zones, default_mode=default)
        own = cfg.get("own_networks") if isinstance(cfg, dict) else None
        found.own_networks = _parse_networks(own) if isinstance(own, list) else []
        return found

    @property
    def modes(self) -> dict[str, str]:
        return {name: z.mode for name, z in self.zones.items()}

    @property
    def icap_networks(self) -> list[Network]:
        return [net for z in self.zones.values() if z.icap for net in z.networks]

    def zone_for_device(self, raw_device: Any) -> str:
        return self._by_device.get(_normalize_device(raw_device), "")

    def zone_for_ip(self, raw_ip: Any) -> str:
        if not isinstance(raw_ip, str) or not raw_ip or len(raw_ip) > 64 or not self._prefixes:
            return ""
        return self._zone_of(raw_ip)

    def is_own(self, raw_ip: str, *, router: bool = True) -> bool:
        """True for an address in a zone's network or another one behind the router. A zone that covers everything says
        nothing about who owns an address. Without router, single addresses do not count: they are the router's own, and
        the traffic of every device can carry them."""
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            return False
        addr = getattr(addr, "ipv4_mapped", None) or addr  # ::ffff:203.0.113.5
        return any(net.version == addr.version and addr in net and net.prefixlen >= (8 if addr.version == 4 else 16)
                   and (router or net.num_addresses > 1)
                   for net in (*(net for net, _name in self._prefixes), *self.own_networks))

    def _find_zone(self, raw_ip: str) -> str:
        try:
            addr = ipaddress.ip_address(raw_ip.strip())
        except ValueError:
            return ""
        for net, name in self._prefixes:
            if addr.version == net.version and addr in net:
                return name
        return ""

    def resolve(self, event: dict[str, Any]) -> str:
        """Source zone: explicit tag, then capture interface, then source subnet, else UNZONED."""
        if "vlan_zone" in event and (explicit := normalize_zone_name(event["vlan_zone"])):
            return explicit
        return (
            (self._by_device and self.zone_for_device(event.get("in_iface")))
            or self.zone_for_ip(event.get("src_ip"))
            or UNZONED
        )

    def resolve_dst(self, event: dict[str, Any]) -> str:
        """Destination zone by explicit tag or destination subnet; "" when outside every zone."""
        if explicit := event.get("dst_vlan_zone") or event.get("dst_zone"):
            if explicit := normalize_zone_name(explicit):
                return explicit
        return self.zone_for_ip(event.get("dst_ip") or event.get("dest_ip"))
