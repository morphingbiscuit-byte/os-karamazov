#!/usr/bin/env python3
"""The detectors that read each event, and the fields they read."""

from __future__ import annotations

from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
import hashlib
import ipaddress
import logging
import math
from pathlib import Path
import re
import time
from typing import Any, Callable, Sequence

from flow_rules import FlowRules, plain_ping
from login_rules import OUTSIDE_LOGINS, OpenTunnels, caller
from stealth_rules import STATE_FILE as STEALTH_RULES_FILE, StealthRules
from zones import ZoneMap
from intel import SOURCE_CUSTOM, DomainIntel

LOGGER = logging.getLogger("karamazov-heuristics.detectors")

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
# Printable ASCII without the characters the patterns below look for. Only "javascript:" can still be in it.
_HARMLESS_RE = re.compile(r"""[^\x00-\x1f"'<=>\\\x7f-\U0010ffff]*""")
_HOST_PORT_RE = re.compile(r":[0-9]*\s*\Z")
_XSS_CHAR_RE = re.compile(r'[<>"\'\\]')
_EVENT_HANDLER_RE = re.compile(r"(?i)\b(on[a-z]+)\s*=")
_JS_URI_RE = re.compile(r"(?i)javascript\s*:")

_INTERNAL_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

_OFFENSIVE_SCANNER_UA_RE = re.compile(
    r"(?:\bffuf\b|fuzz faster u fool|\bnuclei\b|\bsqlmap/|\bbbot\b|\bnikto\b)",
    re.IGNORECASE,
)
_OOB_DNS_MARKERS = (
    ".oast.",
    ".interact.sh",
    ".interactsh.com",
    ".burpcollaborator.",
    ".dnslog.",
    ".ceye.io",
    ".canarytokens.",
)
# What dnsmasq logs for a name with bytes that cannot be printed, or with a dot inside a label. Tunnels ask for many of them.
UNREADABLE_NAME, UNREADABLE_BURST = "<name unprintable>", 20
_HEX_OOB_LABEL_RE = re.compile(r"^[0-9a-f]{16,}\Z")
_KNOWN_DOH_RESOLVER_IPS = frozenset(
    {
        "1.1.1.1",  # NOSONAR (S1313) public DoH resolver, a detection signature
        "1.0.0.1",  # NOSONAR (S1313) public DoH resolver, a detection signature
        "8.8.8.8",  # NOSONAR (S1313) public DoH resolver, a detection signature
        "8.8.4.4",  # NOSONAR (S1313) public DoH resolver, a detection signature
        "9.9.9.9",  # NOSONAR (S1313) public DoH resolver, a detection signature
        "149.112.112.112",  # NOSONAR (S1313) public DoH resolver, a detection signature
    }
)
_DEPRECATED_TLS_VERSIONS = frozenset(
    {
        "tlsv1",  # as Suricata writes 1.0
        "tlsv1.0",
        "tlsv1.1",
        "tls 1.0",
        "tls 1.1",
        "tls1.0",
        "tls1.1",
        "sslv3",
        "ssl 3.0",
        "sslv2",
    }
)
_DEFAULT_DOH_PROVIDERS = frozenset(
    {
        "dns.google",
        "dns.google.com",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "dns.quad9.net",
        "doh.opendns.com",
        "dns.adguard.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "dns.switch.ch",
    }
)

_DEFAULT_DNS_ALLOWLIST = frozenset(
    {
        "in-addr.arpa",
        "ip6.arpa",
        "local",
        "localhost",
    }
)

_DEFAULT_CANARY_PORTS = frozenset({31337})

# Signs of trouble inside the own network, which an outage of the internet connection does not explain.
LOCAL_SIGNALS = frozenset({"local_dsts", "local_unanswered", "admin_targets", "admin_repeats"})
# What the adaptive model reports when addresses are new, as they all are after a change of provider.
ADDRESS_BEHAVIOURS = frozenset({"transfer", "steady_contact", "spread", "rare_port", "connections"})

# nDPI adds up points per flow: 100 for a self-signed certificate, 150 for a severe risk.
DPI_RISK_MIN = 150

# Web UI detector groups (heuristics.json "detectors" keys) and the findings each one controls.
# Findings outside every group (port_proto_mismatch, ml_zeroday_flow) always run.
DETECTOR_GROUPS: dict[str, tuple[str, ...]] = {
    "beacon": ("c2_beacon",),
    "dga": ("dga_dns_tunnel",),
    "ja4": ("ja4_anomaly", "ech_tls_downgrade"),
    "nrd": ("nrd_nod",),
    "exfil": ("exfil_asymmetry",),
    "doh": ("rogue_doh_dot",),
    "deception": ("deception_canary",),
    "recon": ("lateral_recon", "automated_recon"),
}
# Sensitivity at which a group's scores stay exactly as designed (the Web UI defaults).
DEFAULT_GROUP_SENSITIVITY: dict[str, int] = {
    "beacon": 70,
    "dga": 75,
    "ja4": 70,
    "nrd": 65,
    "exfil": 75,
    "doh": 80,
    "deception": 95,
    "recon": 80,
}
_DETECTOR_TO_GROUP: dict[str, str] = {
    det: group for group, dets in DETECTOR_GROUPS.items() for det in dets
}

_PORT_EXPECTED_PROTO: dict[int, frozenset[str]] = {
    443: frozenset({"tls", "https", "ssl", "http2", "quic", "doh", "unknown", ""}),
    53: frozenset({"dns", "mdns", "doq", "doh", "unknown", ""}),
    22: frozenset({"ssh", "unknown", ""}),
    80: frozenset({"http", "http2", "websocket", "unknown", ""}),
    25: frozenset({"smtp", "esmtp", "tls", "unknown", ""}),
    587: frozenset({"smtp", "esmtp", "tls", "unknown", ""}),
}
_PORT_EXPLICIT_CONTRADICTION: dict[int, frozenset[str]] = {
    443: frozenset({"ssh", "socks", "socks4", "socks5", "http", "ftp", "telnet", "smtp", "irc", "rdp"}),
    80: frozenset({"ssh", "socks", "socks4", "socks5", "tls", "rdp", "ftp"}),
    22: frozenset({"http", "tls", "https", "socks", "socks4", "socks5", "dns"}),
    53: frozenset({"ssh", "http", "https", "tls", "socks", "socks4", "socks5", "ftp", "rdp"}),
}
# Only these names say something about the port. Suricata's "failed" (not recognised) and nDPI's names of
# applications ("youtube") do not.
_PORT_JUDGED_PROTO = frozenset().union(*_PORT_EXPECTED_PROTO.values(), *_PORT_EXPLICIT_CONTRADICTION.values()) - {"unknown", ""}

_VOWELS = frozenset("aeiouyAEIOUY")
_MAX_VALID_TS = 4102444800.0  # 2100-01-01T00:00:00Z


def sanitize_telemetry_text(text: Any, max_len: int = 256) -> str:
    """Strip control chars and neutralize XSS/SQL characters in untrusted telemetry."""
    if text is None:
        return ""
    raw = text if isinstance(text, str) else str(text)
    if _HARMLESS_RE.fullmatch(raw) and (":" not in raw or "javascript" not in raw.lower()):  # nearly always
        cleaned = raw.strip()
        return cleaned[:max_len] if max_len > 0 else cleaned
    raw = raw.encode("utf-8", "ignore").decode("utf-8")
    cleaned = _CONTROL_CHAR_RE.sub("", raw)
    cleaned = _XSS_CHAR_RE.sub("_", cleaned)
    cleaned = _EVENT_HANDLER_RE.sub(r"\1_blocked_", cleaned)
    cleaned = _JS_URI_RE.sub("javascript_blocked_", cleaned)
    cleaned = cleaned.strip()
    if max_len > 0 and len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned


_clean_known = lru_cache(maxsize=1024)(sanitize_telemetry_text)


def _clean_short(text: Any, max_len: int) -> str:
    """The same for what repeats from finding to finding: names of rules, zones, fields and addresses."""
    return _clean_known(text, max_len) if type(text) is str and len(text) <= 64 else sanitize_telemetry_text(text, max_len)


def sanitize_evidence(value: Any, depth: int = 0) -> Any:
    """Recursively sanitize untrusted string values inside an evidence dictionary."""
    if depth > 4:
        return sanitize_telemetry_text(value)
    if isinstance(value, dict):
        return {
            _clean_short(k, 64): sanitize_evidence(v, depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_evidence(item, depth + 1) for item in value[:64]]
    if isinstance(value, str):
        return sanitize_telemetry_text(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return sanitize_telemetry_text(value)


def shannon_entropy(s: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not s:
        return 0.0
    counts = Counter(s)
    total = float(len(s))
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def _clamp_score(score: int | float) -> int:
    return max(0, min(100, int(round(score))))


def _parse_timestamp(raw_ts: Any) -> float:
    if type(raw_ts) is float and -1e15 < raw_ts < 1e15:
        return raw_ts
    if isinstance(raw_ts, (int, float)):
        try:
            if abs(float(raw_ts)) < 1e15:  # false for nan and inf; a larger one overflows the interval maths
                return float(raw_ts)
        except OverflowError:  # an integer too long for a float
            pass
    if isinstance(raw_ts, str) and raw_ts.strip():
        s = raw_ts.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        if len(s) >= 5 and (s[-5] in ("+", "-")) and s[-4:].isdigit():
            s = s[:-2] + ":" + s[-2:]
        try:
            return datetime.fromisoformat(s).timestamp()
        except ValueError:
            pass
    return time.time()


def _started(raw: Any, ts: float, age: int) -> float:
    """When a connection began. Suricata writes the record 15 seconds to ten minutes after the end, when it has
    forgotten the connection, so the time of the record and the age do not tell."""
    if type(raw) is float and -1e15 < raw <= ts:  # as our own collector and Suricata's reader give it
        return raw or ts - age
    if raw:
        try:
            start = _parse_timestamp(raw) if isinstance(raw, float) else datetime.fromisoformat(raw).timestamp()
            if start <= ts:
                return start
        except (TypeError, ValueError, OverflowError):
            pass
    return ts - age


def _parse_port(raw_port: Any) -> int:
    if type(raw_port) is int:
        return raw_port if 0 <= raw_port <= 65535 else 0
    try:
        port = int(raw_port)
        return port if 0 <= port <= 65535 else 0
    except (TypeError, ValueError, OverflowError):  # int(Infinity) overflows
        return 0


def _parse_int(raw_val: Any) -> int:
    if type(raw_val) is int and 0 <= raw_val <= 1 << 63:
        return raw_val
    try:
        return min(max(0, int(raw_val)), 1 << 63)
    except (TypeError, ValueError, OverflowError):
        return 0


@lru_cache(maxsize=4096)
def _is_internal_ip(raw_ip: str) -> bool:
    if not raw_ip:
        return False
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if any(addr in doc for doc in _INTERNAL_DOC_NETS):
        return False
    return bool(addr.is_private or addr.is_link_local or addr.is_loopback)


def _is_external(raw_ip: str) -> bool:
    try:
        return ipaddress.ip_address(raw_ip).is_global
    except ValueError:
        return False


def _normalize_domain(raw_domain: str) -> str:
    if not raw_domain:
        return ""
    return raw_domain.strip().lower().rstrip(".")


def _without_port(http_host: str) -> str:
    """Only a Host header has a port. In a DNS name or an SNI a colon is part of the name."""
    return http_host if http_host.startswith("[") else _HOST_PORT_RE.sub("", http_host)


def _extract_apex(domain: str) -> str:
    parts = [p for p in domain.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def _is_domain_allowlisted(domain: str, allowlist: frozenset[str]) -> bool:
    for suffix in allowlist:
        s = suffix.lower().removeprefix("*").lstrip(".")
        if domain == s or domain.endswith("." + s):
            return True
    return False


def _has_dga_char_skew(label: str) -> bool:
    alpha_chars = [c for c in label if c.isalpha()]
    digits = sum(1 for c in label if c.isdigit())
    if len(label) == 0:
        return False
    digit_ratio = digits / float(len(label))
    if digit_ratio > 0.30:
        return True
    if not alpha_chars:
        return True
    vowel_count = sum(1 for c in alpha_chars if c in _VOWELS)
    vowel_ratio = vowel_count / float(len(alpha_chars))
    if vowel_ratio < 0.18 or vowel_ratio > 0.75:
        return True
    consec = 0
    for c in label:
        if c.isalpha() and c not in _VOWELS:
            consec += 1
            if consec >= 5:
                return True
        else:
            consec = 0
    return False


def _classify_ja4_browser(ja4: str) -> str:
    """Return 'browser', 'non_browser', or 'unknown' based on JA4 structure."""
    if not ja4:
        return "unknown"
    parts = ja4.split("_")
    prefix = parts[0].lower()
    if len(prefix) >= 10:
        alpn = prefix[8:10]
        if prefix.startswith(("t10", "t11", "t12")) or alpn == "00":
            return "non_browser"
        if prefix.startswith("t13d") and alpn in ("h2", "h1"):
            return "browser"
    return "unknown"


class _BoundedLRU(OrderedDict):
    """Fixed-capacity OrderedDict evicting oldest entries on overflow."""

    def __init__(self, max_items: int = 16384) -> None:
        super().__init__()
        self.max_items = max(16, int(max_items))

    def get_or_create(self, key: Any, factory: Callable[[], Any]) -> Any:
        if key in self:
            self.move_to_end(key)
            return self[key]
        val = factory()
        self[key] = val
        if len(self) > self.max_items:
            self.popitem(last=False)
        return val

    def touch(self, key: Any, value: Any = True) -> bool:
        """Return True if key was already present, else insert and return False."""
        existed = key in self
        self[key] = value
        self.move_to_end(key)
        if len(self) > self.max_items:
            self.popitem(last=False)
        return existed


def compute_evidence_hash(
    detector: str,
    src_ip: str,
    dst_ip: str,
    vlan_zone: str,
    score: int,
    mitre_id: str,
    evidence_snippet: str,
) -> str:
    """Compute deterministic SHA-256 forensic receipt over canonical finding fields."""
    canonical = (
        f"{detector}|{src_ip}|{dst_ip}|{vlan_zone}|{score}|{mitre_id}|{evidence_snippet}"
    )
    return hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()


@dataclass(slots=True)
class Finding:
    """Structured security finding emitted by a heuristic detector."""

    detector: str
    mitre_id: str
    score: int
    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    vlan_zone: str
    sni: str
    ja4: str
    summary: str
    ts: float
    evidence: dict[str, Any] = field(default_factory=dict)
    evidence_snippet: str = ""
    evidence_hash: str = ""

    def __post_init__(self) -> None:
        self.detector = _clean_short(self.detector, 64)
        self.mitre_id = _clean_short(self.mitre_id, 32)
        self.score = _clamp_score(self.score)
        self.src_ip = _clean_short(self.src_ip, 64)
        self.dst_ip = _clean_short(self.dst_ip, 64)
        self.dst_port = _parse_port(self.dst_port)
        self.proto = _clean_short(self.proto, 16)
        self.vlan_zone = _clean_short(self.vlan_zone, 32)
        self.sni = _clean_short(self.sni, 256)
        self.ja4 = _clean_short(self.ja4, 128)
        raw_summary = self.summary
        self.summary = sanitize_telemetry_text(raw_summary, max_len=256)
        try:
            ts_val = float(self.ts)
        except (TypeError, ValueError):
            ts_val = time.time()
        if not math.isfinite(ts_val):
            ts_val = time.time()
        self.ts = max(0.0, min(_MAX_VALID_TS, ts_val))
        self.evidence = sanitize_evidence(self.evidence) if isinstance(self.evidence, dict) else {}
        raw_snippet = self.evidence_snippet if self.evidence_snippet else self.summary
        self.evidence_snippet = self.summary if raw_snippet is raw_summary else sanitize_telemetry_text(raw_snippet, max_len=256)
        self.evidence_hash = compute_evidence_hash(
            self.detector,
            self.src_ip,
            self.dst_ip,
            self.vlan_zone,
            self.score,
            self.mitre_id,
            self.evidence_snippet,
        )


ML_UNCALIBRATED_CUTOFF = 0.78

# The optional part of an event, and what its fields are when none of it is there.
_DETAIL_KEYS = frozenset({
    "tls", "http", "dns", "sni", "http_host", "http_uri", "uri", "url", "http_status", "http_content_type", "content_type",
    "user_agent", "http_method", "dns_query", "dns_rrtype", "dns_rcode", "ja4",
    "tls_version", "alert", "av", "dpi", "ndpi_risk_score",
})
WITHOUT_DETAILS = frozenset({"port_proto_mismatch", "rogue_doh_dot", "deception_canary", "ml_zeroday_flow", "verdict"})
_NO_DETAILS: dict[str, Any] = {
    **dict.fromkeys((
        "sni", "http_host", "http_uri", "http_content_type", "user_agent", "http_method", "dns_query", "dns_rrtype",
        "dns_rcode", "ja4", "tls_version", "tls_subject", "tls_issuer", "dns_type"), ""),
    "http_status": 0, "verdict": {}, "ndpi_risk_score": 0.0, "asked": False,
}


# The behaviours that Incidents may let block without a second kind of evidence, if the kernel recorded the connections.
MAY_BLOCK = OUTSIDE_LOGINS | {"flood"}


# Classes of rules about an attack on a service: as karamazov-ipsd writes them, and as Suricata does.
ATTEMPTS = frozenset({"web-application-attack", "attempted-admin", "attempted-user", "web application attack",
                      "attempted administrator privilege gain", "attempted user privilege gain"})


class HeuristicDetectors:
    """Stateful bounded sliding-window behavioral detectors plus the domain blocklist check."""

    def __init__(
        self,
        configured_dns_ips: Sequence[str] | set[str] | None = None,
        canary_ports: Sequence[int] | set[int] | None = None,
        dns_allowlist: Sequence[str] | set[str] | None = None,
        doh_providers: Sequence[str] | set[str] | None = None,
        ml_scorer: Callable[[Sequence[float]], Any] | None = None,
        ml_sample_sink: Callable[[Sequence[float], str], Any] | None = None,
        adaptive: Any = None,
        exfil_threshold_bytes: int = 10 * 1024 * 1024,
        nod_novelty_window_sec: float = 3600.0,
        max_tracked_hosts: int = 1024,  # each may hold many names or fingerprints, and a router has little memory
        disabled_groups: Sequence[str] | set[str] | None = None,
        group_sensitivity: dict[str, int] | None = None,
        beacon_min_callbacks: int = 10,
        recon_port_threshold: int = 15,
        recon_host_threshold: int = 8,
        nxdomain_burst: int = 25,
        exfil_ratio: float = 5.0,
        zone_map: ZoneMap | None = None,
        domain_intel: DomainIntel | None = None,
        flow_rules_state: Path | None = None,
        max_rule_devices: int = 256,
    ) -> None:
        # Without a zone map (tests, ad-hoc use) only explicit vlan_zone tags place an event.
        self.zone_map = zone_map if zone_map is not None else ZoneMap()
        self.domain_intel = domain_intel
        # Tuning knobs are clamped to the Web UI ranges; deque sizes bound the upper limits.
        self.beacon_min_callbacks = max(5, min(60, int(beacon_min_callbacks)))
        self.recon_port_threshold = max(5, min(500, int(recon_port_threshold)))
        self.recon_host_threshold = max(3, min(500, int(recon_host_threshold)))
        self.nxdomain_burst = max(5, min(120, int(nxdomain_burst)))
        self.exfil_ratio = max(2.0, min(100.0, float(exfil_ratio)))
        self.disabled_groups: frozenset[str] = frozenset(
            g for g in (disabled_groups or ()) if g in DETECTOR_GROUPS
        )
        # A disabled group is skipped entirely, so it neither alerts nor keeps tracking state.
        detects = [(name, detect) for name, detect in (
            ("threat_intel_domain", self._detect_threat_intel_domain),
            ("dga_dns_tunnel", self._detect_dga_dns_tunnel),
            ("nrd_nod", self._detect_nrd_nod),
            ("ja4_anomaly", self._detect_ja4_anomaly),
            ("ech_tls_downgrade", self._detect_ech_tls_downgrade),
            ("port_proto_mismatch", self._detect_port_proto_mismatch),
            ("lateral_recon", self._detect_lateral_recon),
            ("rogue_doh_dot", self._detect_rogue_doh_dot),
            ("automated_recon", self._detect_automated_recon),
            ("deception_canary", self._detect_deception_canary),
            ("ml_zeroday_flow", self._detect_ml_fusion),
            ("verdict", self._detect_verdict),
        ) if _DETECTOR_TO_GROUP.get(name) not in self.disabled_groups]
        self._pipeline = tuple(detect for _, detect in detects)
        # The others read only fields that an event without any of _DETAIL_KEYS leaves empty.
        self._plain_pipeline = tuple(detect for name, detect in detects if name in WITHOUT_DETAILS)
        self.group_weights: dict[str, float] = {}
        for group, value in (group_sensitivity or {}).items():
            if group in DEFAULT_GROUP_SENSITIVITY:
                sens = max(1, min(100, int(value)))
                self.group_weights[group] = sens / float(DEFAULT_GROUP_SENSITIVITY[group])
        self.configured_dns_ips: frozenset[str] = frozenset(
            configured_dns_ips if configured_dns_ips is not None else ("198.51.100.53",)
        )
        self.canary_ports: frozenset[int] = frozenset(
            canary_ports if canary_ports is not None else _DEFAULT_CANARY_PORTS
        )
        self.dns_allowlist: frozenset[str] = _DEFAULT_DNS_ALLOWLIST | frozenset(
            _normalize_domain(d) for d in (dns_allowlist or ())
        )
        self.doh_providers: frozenset[str] = _DEFAULT_DOH_PROVIDERS | frozenset(
            _normalize_domain(d) for d in (doh_providers or ())
        )
        self.ml_scorer = ml_scorer
        self.ml_sample_sink = ml_sample_sink
        self.adaptive = adaptive  # AdaptiveModel, or None when it is off
        self.exfil_threshold_bytes = int(exfil_threshold_bytes)
        self.nod_novelty_window_sec = max(0.0, float(nod_novelty_window_sec))

        self.flow_rules = FlowRules(
            lambda ip: _is_internal_ip(ip) or self.zone_map.is_own(ip, router=False),
            zone_of=self.zone_map.zone_for_ip,
            state_path=flow_rules_state,
            max_devices=max_rule_devices,
            beacon_min_callbacks=self.beacon_min_callbacks,
            port_threshold=self.recon_port_threshold,
            host_threshold=self.recon_host_threshold,
            exfil_ratio=self.exfil_ratio,
            exfil_bytes=self.exfil_threshold_bytes,
        )
        self.stealth_rules = StealthRules(
            self.flow_rules, state_path=flow_rules_state and flow_rules_state.with_name(STEALTH_RULES_FILE))
        self._nxdomain_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._dga_names: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._txt_null_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._unreadable_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._http_post_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._http_error_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._hex_oob_subdomains: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._automated_ja4_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._open_tunnels = OpenTunnels()
        self._automated_4xx_uri_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)

    def _extract_fields(self, event: dict[str, Any]) -> dict[str, Any]:
        """Every field the detectors read. Most events are plain connections, so the rest is filled only on demand."""
        get = event.get
        flow_obj = get("flow")
        if not isinstance(flow_obj, dict):
            flow_obj = {}
        f = dict(_NO_DETAILS)
        f["ts"] = _parse_timestamp(get("ts") if "ts" in event else get("timestamp"))
        kind = get("event_type")
        f["event_type"] = "flow" if kind == "flow" else str(kind or "")[:32].lower()
        f["src_ip"] = str(get("src_ip") or "")[:64]
        f["dst_ip"] = str(get("dst_ip") or get("dest_ip") or "")[:64]
        f["dst_port"] = _parse_port(get("dst_port") or get("dest_port") or 0)
        proto = get("proto")
        f["proto"] = proto if proto == "TCP" or proto == "UDP" else str(proto or "TCP")[:16].upper()
        app = get("app_proto") or get("ndpi_proto")
        f["app_proto"] = str(app)[:32].lower() if app else ""
        f["vlan_zone"] = self.zone_map.resolve(event)
        f["dst_vlan_zone"] = self.zone_map.resolve_dst(event)
        f["bytes_out"] = _parse_int(
            get("bytes_out") if "bytes_out" in event
            else (flow_obj.get("bytes_toserver") or get("payload_bytes") or get("payload_len") or 0))
        f["bytes_in"] = _parse_int(get("bytes_in") if "bytes_in" in event else (flow_obj.get("bytes_toclient") or 0))
        # None: the source does not count packets, which is not the same as no reply.
        f["pkts_in"] = _parse_int(flow_obj["pkts_toclient"]) if "pkts_toclient" in flow_obj else None
        f["pkts_out"] = _parse_int(flow_obj["pkts_toserver"]) if "pkts_toserver" in flow_obj else None
        # Only the kernel's own table shows that a connection really passed here. Suricata reports what it
        # reads on the line, which is good enough for a notice and not for a block without any other evidence.
        f["kernel"] = get("source") == "conntrack" and not self._open_tunnels()
        f["age"] = _parse_int(flow_obj.get("age"))
        f["begun"] = _started(flow_obj.get("start"), f["ts"], f["age"])
        f["timed"] = bool(flow_obj.get("start"))  # otherwise begun is a guess
        # Suricata decapsulates GRE, VXLAN, Teredo and IP-in-IP and reports the inner addresses, which a sender outside
        # can choose. It marks such packet-derived events with pkt_src; flow records carry no mark. Findings from a
        # tunnel never block by themselves and never confirm another finding, because the source may be forged.
        pkt_src = str(get("pkt_src") or "")
        f["tunnelled"] = "tunnel" in pkt_src or "encapsulation" in pkt_src
        if not _DETAIL_KEYS.isdisjoint(event):
            self._extract_details(event, f)
        return f

    @staticmethod
    def _extract_details(event: dict[str, Any], f: dict[str, Any]) -> None:
        get, flow = event.get, event.get("flow")
        tls_obj, http_obj, dns_obj = (x if isinstance(x, dict) else {} for x in (get("tls"), get("http"), get("dns")))
        dns_query = get("dns_query") or dns_obj.get("rrname") or ""
        if not dns_query and isinstance(dns_obj.get("query"), list) and dns_obj["query"]:
            first_q = dns_obj["query"][0]
            if isinstance(first_q, dict):
                dns_query = first_q.get("rrname", "")
        try:
            ndpi_risk = float(get("ndpi_risk_score") or 0.0)
            if not math.isfinite(ndpi_risk):
                ndpi_risk = 0.0
        except (TypeError, ValueError, OverflowError):
            ndpi_risk = 0.0
        f.update({
            "sni": str(get("sni") or tls_obj.get("sni") or "")[:256],
            "http_host": _without_port(str(get("http_host") or http_obj.get("hostname") or "")[:256]),
            "http_uri": str(get("http_uri") or http_obj.get("url") or get("uri") or get("url") or "")[:512],
            "http_status": _parse_int(get("http_status") if "http_status" in event else (http_obj.get("status") or 0)),
            "http_content_type": str(
                get("http_content_type") or http_obj.get("content_type") or get("content_type") or "")[:128].lower(),
            "user_agent": str(get("user_agent") or http_obj.get("http_user_agent") or "")[:512],
            "http_method": str(get("http_method") or http_obj.get("http_method") or "")[:16].upper(),
            "dns_query": str(dns_query or "")[:256],
            "dns_rrtype": str(get("dns_rrtype") or dns_obj.get("rrtype") or "")[:16].upper(),
            "dns_rcode": str(get("dns_rcode") or dns_obj.get("rcode") or "")[:16].upper(),
            "ja4": str(get("ja4") or tls_obj.get("ja4") or "")[:64],
            "tls_version": str(get("tls_version") or tls_obj.get("version") or "")[:32],
            "tls_subject": str(tls_obj.get("subject") or "")[:256],
            "tls_issuer": str(tls_obj.get("issuerdn") or "")[:256],
            "dns_type": str(dns_obj.get("type") or "")[:16].lower(),
            # Verdicts other parts of the system already reached; only the matching event types carry them.
            "verdict": next((event[k] for k in ("alert", "av", "dpi") if isinstance(get(k), dict)), {}),
            "ndpi_risk_score": ndpi_risk,
            # Suricata: this packet answers a call of the other side, so its sender is real. Without a connection, as in
            # UDP, anybody can write any sender on the first packet.
            "asked": get("direction") == "to_client" or isinstance(flow, dict) and bool(f["dst_ip"]) and flow.get("src_ip") == f["dst_ip"],
        })

    def _mk_finding(
        self,
        f: dict[str, Any],
        detector: str,
        mitre_id: str,
        score: int,
        summary: str,
        evidence: dict[str, Any],
        evidence_snippet: str = "",
    ) -> Finding:
        weight = self.group_weights.get(_DETECTOR_TO_GROUP.get(detector, ""))
        if weight is not None:
            score = _clamp_score(round(score * weight))
        if f.get("tunnelled") and "tunnelled" not in evidence:
            evidence = {**evidence, "tunnelled": True}
        return Finding(
            detector=detector,
            mitre_id=mitre_id,
            score=score,
            src_ip=f["src_ip"],
            dst_ip=f["dst_ip"],
            dst_port=f["dst_port"],
            proto=f["proto"],
            vlan_zone=f["vlan_zone"],
            sni=f["sni"],
            ja4=f["ja4"],
            summary=summary,
            ts=f["ts"],
            evidence=evidence,
            evidence_snippet=evidence_snippet or summary,
        )

    def _detect_flow_rules(self, f: dict[str, Any]) -> list[Finding]:
        """Beacons, uploads, scans, logins, lateral movement and DNS volume, judged against what is usual here."""
        return [
            self._mk_finding(
                {**f, **r["of"]} if "of" in r else f,  # it is about a connection whose record came before this one
                r["detector"], r["mitre_id"], r["score"], r["summary"],
                {**r["evidence"], "about": r["about"], **({"by_kernel": True} if f["kernel"] and r["evidence"].get("behaviour") in MAY_BLOCK else {})})
            for r in (*self.flow_rules.observe(f), *self.stealth_rules.observe(f))
            if _DETECTOR_TO_GROUP.get(r["detector"]) not in self.disabled_groups
        ]

    def _detect_verdict(self, f: dict[str, Any]) -> Finding | None:
        """A Suricata alert, an antivirus verdict or a high packet inspection risk, so that it joins the incident."""
        v, kind = f["verdict"], f["event_type"]
        if kind == "alert":
            # Severity 1 only: the lower ones are mostly policy and information rules.
            if _parse_int(v.get("severity")) != 1:
                return None
            sid = _parse_int(v.get("signature_id"))
            stopped = " and the traffic was stopped" if v.get("action") == "blocked" else ""
            category = str(v.get("category") or "")[:64]
            # A device here attacks somebody outside. The other end is the victim, so nothing may be held against it.
            inside = self.is_inside(f["src_ip"])
            victim = category.lower() in ATTEMPTS and inside and not self.is_inside(f["dst_ip"])
            return self._mk_finding(
                f, "ids_alert", "T1071", 75, f"Intrusion rule matched{stopped}: {str(v.get('signature') or 'no name')[:160]} (rule {sid})",
                {"behaviour": "signature", "signature_id": sid, "category": category, "about": f"{sid}|{f['dst_ip']}",
                 **({} if v.get("proven", inside or f["proto"] == "TCP" or f["asked"]) is True else {"unconfirmed": True}),
                 **({"victim": True} if victim else {})})
        if kind == "av":
            # Told from the device's side: Suricata names the sender of a file first.
            inside = f["src_ip"] if self.is_inside(f["src_ip"]) else f["dst_ip"]
            other = f["dst_ip"] if inside == f["src_ip"] else f["src_ip"]
            name, sha = str(v.get("signature") or "")[:96], str(v.get("sha256") or "")[:64]
            return self._mk_finding(
                {**f, "src_ip": inside, "dst_ip": other,
                 "vlan_zone": self.zone_map.zone_for_ip(inside) or f["vlan_zone"]},
                "av_verdict", "T1105", _parse_int(v.get("score")), f"Malicious file stopped: {name}",
                {"behaviour": "malicious_file", "signature": name, "stage": str(v.get("stage") or "")[:16],
                 "exact": v.get("stage") in ("sha256", "yara", "clamav") and not name.startswith(("Heuristics.", "PUA.")), "sha256": sha, "about": f"{sha}|{other}"})
        if kind == "dpi" and f["ndpi_risk_score"] >= DPI_RISK_MIN:
            app = f["app_proto"] or "unknown"
            return self._mk_finding(
                f, "dpi_verdict", "T1071", 55, f"Packet inspection sees high risk in {app} traffic",
                {"behaviour": "risky_traffic", "risk": round(f["ndpi_risk_score"]), "app": app,
                 "about": f"{app}|{f['dst_ip']}"})
        return None

    def is_inside(self, ip: str) -> bool:
        return _is_internal_ip(ip) or bool(self.zone_map.zone_for_ip(ip)) or self.zone_map.is_own(ip)

    def _detect_threat_intel_domain(self, f: dict[str, Any]) -> Finding | None:
        """A DNS name, TLS SNI or HTTP host on a threat feed or on the admin's own domain list."""
        if self.domain_intel is None:
            return None
        for seen_in, value in (("sni", f["sni"]), ("http_host", f["http_host"]), ("dns_query", f["dns_query"])):
            domain = _normalize_domain(value)
            if not domain or _is_domain_allowlisted(domain, self.dns_allowlist):
                continue
            hit = self.domain_intel.match(domain)
            if hit is None:
                continue
            source, listed = hit
            # A DNS answer's peer is the resolver, never the threat: keep it out of the ban target
            # so a public resolver is not banned. The connection that follows carries the real server.
            target = f if seen_in != "dns_query" or f["sni"] or f["http_host"] else dict(f, dst_ip="")
            return self._mk_finding(
                target,
                detector="threat_intel_domain",
                mitre_id="T1071",
                score=95 if source == SOURCE_CUSTOM else 88,
                summary=f"{domain} is on the {'custom' if source == SOURCE_CUSTOM else 'threat feed'} domain list ({listed}) via {seen_in}",
                evidence={"domain": domain, "listed": listed, "source": source, "field": seen_in},
            )
        return None

    def _detect_dga_dns_tunnel(self, f: dict[str, Any]) -> Finding | None:
        if f["event_type"] != "dns" and not f["dns_query"]:
            return None

        ts = f["ts"]
        qname = _normalize_domain(f["dns_query"])
        reasons: list[str] = []
        mitre_id = "T1568.002"
        score = 0

        if qname and not _is_domain_allowlisted(qname, self.dns_allowlist):
            labels = [lbl for lbl in qname.split(".") if lbl]
            candidate_labels = labels[:-1] if len(labels) >= 2 else labels
            longest_lbl = max(candidate_labels, key=len, default="")
            # Content networks use random-looking names as well, but theirs exist. Generated ones mostly do not.
            if len(longest_lbl) >= 12 and f["src_ip"] and f["dns_rcode"] == "NXDOMAIN":
                ent = shannon_entropy(longest_lbl)
                if ent > 3.8 and _has_dga_char_skew(longest_lbl):
                    missing: OrderedDict[str, float] = self._dga_names.get_or_create(f["src_ip"], OrderedDict)
                    missing[qname] = ts
                    missing.move_to_end(qname)
                    while len(missing) > 64 or ts - next(iter(missing.values())) > 600.0:
                        missing.popitem(last=False)
                    if len(missing) >= 4:
                        reasons.append(f"dga_names={len(missing)}")
                        score = max(score, 76 if len(missing) < 10 else 85)

            hex_labels = [lbl for lbl in candidate_labels if _HEX_OOB_LABEL_RE.fullmatch(lbl)]
            if hex_labels:
                padded_qname = f".{qname}."
                if any(marker in padded_qname for marker in _OOB_DNS_MARKERS):
                    reasons.append(f"oob_hex_label={len(hex_labels[0])}")
                    mitre_id = "T1071.004"
                    score = max(score, 82)
                else:
                    apex = _extract_apex(qname)
                    hex_seen: OrderedDict[str, float] = self._hex_oob_subdomains.get_or_create(
                        (f["src_ip"] or "_any_", apex), OrderedDict
                    )
                    hex_seen[hex_labels[0]] = ts
                    hex_seen.move_to_end(hex_labels[0])
                    # A burst, not three names spread over weeks.
                    while len(hex_seen) > 32 or ts - next(iter(hex_seen.values())) > 600.0:
                        hex_seen.popitem(last=False)
                    if len(hex_seen) >= 3:
                        reasons.append(f"oob_hex_burst={len(hex_seen)}")
                        mitre_id = "T1071.004"
                        score = max(score, 80)

        if f["src_ip"] and f["dns_rcode"] == "NXDOMAIN":
            nx_win: deque[float] = self._nxdomain_windows.get_or_create(
                f["src_ip"], lambda: deque(maxlen=128)
            )
            nx_win.append(ts)
            while nx_win and (ts - nx_win[0]) > 60.0:
                nx_win.popleft()
            if len(nx_win) > self.nxdomain_burst:
                reasons.append(f"nxdomain_burst={len(nx_win)}")
                score = max(score, 78)

        if f["src_ip"] and qname == UNREADABLE_NAME and f["dns_type"] == "query":
            hidden: deque[float] = self._unreadable_windows.get_or_create(f["src_ip"], lambda: deque(maxlen=128))
            hidden.append(ts)
            while ts - hidden[0] > 600.0:
                hidden.popleft()
            if len(hidden) >= UNREADABLE_BURST:
                reasons.append(f"unreadable_names={len(hidden)}")
                mitre_id = "T1071.004"
                score = max(score, 76)

        if f["src_ip"] and qname and f["dns_rrtype"] in ("TXT", "NULL"):
            apex = _extract_apex(qname)
            txt_win: deque[float] = self._txt_null_windows.get_or_create(
                (f["src_ip"], apex), lambda: deque(maxlen=128)
            )
            txt_win.append(ts)
            while txt_win and (ts - txt_win[0]) > 60.0:
                txt_win.popleft()
            if len(txt_win) > 15:
                reasons.append(f"txt_null_burst={len(txt_win)}")
                mitre_id = "T1071.004"
                score = max(score, 84)

        if not reasons:
            return None

        score = max(65, min(90, score + (4 if len(reasons) > 1 else 0)))
        return self._mk_finding(
            f,
            detector="dga_dns_tunnel",
            mitre_id=mitre_id,
            score=score,
            summary=f"DGA/DNS tunnel indicators for {qname or 'unknown'}: {', '.join(reasons)}",
            evidence={"behaviour": "dns_names", "dns_query": qname, "reasons": reasons,
                      "about": f"{_extract_apex(qname) if qname else ''}|{reasons[0].split('=', 1)[0]}"},
        )

    def _detect_nrd_nod(self, f: dict[str, Any]) -> Finding | None:
        """A domain nobody here has used before, visited by something other than a browser or sent data right away."""
        raw_dom = f["sni"] or f["http_host"] or f["dns_query"]
        if not raw_dom:
            return None
        domain = _normalize_domain(raw_dom)
        if not domain or _is_domain_allowlisted(domain, self.dns_allowlist):
            return None
        apex = _extract_apex(domain)
        if not self.flow_rules.new_name(apex, self.nod_novelty_window_sec):
            return None

        non_browser_ja4 = _classify_ja4_browser(f["ja4"]) == "non_browser"
        post_burst = False
        if f["http_method"] == "POST" and f["src_ip"]:
            ts = f["ts"]
            post_win: deque[float] = self._http_post_windows.get_or_create(
                (f["src_ip"], apex), lambda: deque(maxlen=64)
            )
            post_win.append(ts)
            while post_win and (ts - post_win[0]) > 60.0:
                post_win.popleft()
            post_burst = len(post_win) >= 3

        if not (non_browser_ja4 or post_burst):
            return None

        score = 68 if non_browser_ja4 and post_burst else 58
        return self._mk_finding(
            f,
            detector="nrd_nod",
            mitre_id="T1583.001",
            score=score,
            summary=f"First contact with {domain}, " + (
                "from a program that is no browser" if non_browser_ja4 else "which was sent data several times at once"),
            evidence={
                "domain": domain,
                "non_browser_ja4": non_browser_ja4,
                "post_burst": post_burst,
            },
        )

    def _detect_ja4_anomaly(self, f: dict[str, Any]) -> Finding | None:
        """Tools for remote control often ship with a certificate that names localhost and signed itself."""
        subject = f["tls_subject"].lower()
        if "cn=localhost" not in subject or subject != f["tls_issuer"].lower() or self.is_inside(f["dst_ip"]):
            return None
        return self._mk_finding(
            f,
            detector="ja4_anomaly",
            mitre_id="T1573.002",
            score=72,
            summary="An outside server showed a certificate for localhost that it signed itself",
            evidence={"reasons": ["self_signed_localhost"], "sni": _normalize_domain(f["sni"])},
        )

    def _detect_ech_tls_downgrade(self, f: dict[str, Any]) -> Finding | None:
        version = f["tls_version"].strip().lower()
        if version not in _DEPRECATED_TLS_VERSIONS:
            return None
        return self._mk_finding(
            f,
            detector="ech_tls_downgrade",
            mitre_id="T1573",
            score=64,
            summary=f"TLS inspection alert: deprecated_tls={version}",
            evidence={"reasons": [f"deprecated_tls={version}"], "tls_version": f["tls_version"]},
        )

    def _detect_port_proto_mismatch(self, f: dict[str, Any]) -> Finding | None:
        port = f["dst_port"]
        app_proto = f["app_proto"]
        if not port or app_proto not in _PORT_JUDGED_PROTO:
            return None

        contradict = _PORT_EXPLICIT_CONTRADICTION.get(port)
        expected = _PORT_EXPECTED_PROTO.get(port)
        mismatch = False
        if contradict is not None and app_proto in contradict:
            mismatch = True
        elif expected is not None and app_proto not in expected:
            mismatch = True

        if not mismatch:
            return None

        return self._mk_finding(
            f,
            detector="port_proto_mismatch",
            mitre_id="T1571",
            score=78,
            summary=f"Port-protocol mismatch: {app_proto} observed on dst_port {port}",
            evidence={"app_proto": app_proto, "dst_port": port},
        )

    def _detect_lateral_recon(self, f: dict[str, Any]) -> Finding | None:
        src_ip = f["src_ip"]
        ts = f["ts"]

        reasons: list[str] = []
        mitre_id = "T1046"
        score = 0

        if f["user_agent"] and _OFFENSIVE_SCANNER_UA_RE.search(f["user_agent"]):
            reasons.append("scanner_user_agent")
            mitre_id = "T1595.002"
            score = max(score, 80)

        if src_ip and f["http_status"] in (403, 404):
            err_win: deque[float] = self._http_error_windows.get_or_create(
                src_ip, lambda: deque(maxlen=256)
            )
            err_win.append(ts)
            while err_win and (ts - err_win[0]) > 60.0:
                err_win.popleft()
            if len(err_win) >= 15:
                reasons.append(f"http_fuzz_4xx_burst={len(err_win)}")
                mitre_id = "T1595.002"
                score = max(score, 78)

        if not reasons:
            return None

        score = max(72, min(92, score + (4 if len(reasons) > 1 else 0)))
        return self._mk_finding(
            f,
            detector="lateral_recon",
            mitre_id=mitre_id,
            score=score,
            summary=f"Probing from {src_ip}: {', '.join(reasons)}",
            evidence={"behaviour": "probe", "reasons": reasons, "about": "|".join(r.split("=", 1)[0] for r in reasons)},
        )

    def _detect_rogue_doh_dot(self, f: dict[str, Any]) -> Finding | None:
        if f["dst_ip"] and f["dst_ip"] in self.configured_dns_ips:
            return None

        if f["dst_port"] != 853 and f["app_proto"] not in ("doh", "dot", "doq") and not (
                f["sni"] or f["http_host"] or f["http_uri"] or f["http_content_type"]):  # nearly always
            return None

        sni = _normalize_domain(f["sni"])
        host = _normalize_domain(f["http_host"])
        uri_lower = f["http_uri"].lower()
        is_dot = f["dst_port"] == 853
        is_proto_enc_dns = f["app_proto"] in ("doh", "dot", "doq")
        is_doh_sni = (sni in self.doh_providers) or (host in self.doh_providers)
        is_doh_uri = "/dns-query" in uri_lower or "application/dns-message" in f["http_content_type"]
        is_known_doh_ip = f["dst_ip"] in _KNOWN_DOH_RESOLVER_IPS and (
            is_dot
            or is_doh_uri
            or is_proto_enc_dns
            or sni in _KNOWN_DOH_RESOLVER_IPS
            or host in _KNOWN_DOH_RESOLVER_IPS
        )

        if not f["dst_ip"] and not (is_doh_uri or is_doh_sni or is_proto_enc_dns):
            return None

        if not (is_dot or is_proto_enc_dns or is_doh_sni or is_doh_uri or is_known_doh_ip):
            return None

        score = 74 if (is_dot or is_doh_sni or is_doh_uri or is_known_doh_ip) else 68
        return self._mk_finding(
            f,
            detector="rogue_doh_dot",
            mitre_id="T1071.004",
            score=score,
            summary=f"Encrypted DNS bypass to {f['dst_ip'] or host or 'unknown'}:{f['dst_port']} (sni={sni or 'none'})",
            evidence={
                "dst_ip": f["dst_ip"],
                "dst_port": f["dst_port"],
                "sni": sni,
                "http_uri": f["http_uri"],
                "app_proto": f["app_proto"],
            },
        )

    def _detect_automated_recon(self, f: dict[str, Any]) -> Finding | None:
        """Detect automated scanning tools via multi-JA4 egress switching or slow 403/404 scans."""
        src_ip = f["src_ip"]
        if not src_ip:
            return None

        ts = f["ts"]
        ja4 = f["ja4"].strip()
        is_4xx = f["http_status"] in (403, 404)
        raw_uri = f["http_uri"].strip()
        norm_uri = raw_uri.split("?", 1)[0].strip() if raw_uri else ""

        if not ja4 and not (is_4xx and norm_uri):
            return None

        ja4_map: OrderedDict[str, float] | None
        if ja4:
            ja4_map = self._automated_ja4_windows.get_or_create(src_ip, OrderedDict)
            ja4_map[ja4] = ts
            ja4_map.move_to_end(ja4)
            while len(ja4_map) > 64:
                ja4_map.popitem(last=False)
        else:
            ja4_map = self._automated_ja4_windows.get(src_ip)

        uri_map: OrderedDict[bytes, float] | None
        if is_4xx and norm_uri:
            uri_map = self._automated_4xx_uri_windows.get_or_create(src_ip, OrderedDict)
            uri_key = hashlib.blake2s(
                norm_uri.encode("utf-8", errors="replace"),
                digest_size=8,
            ).digest()
            uri_map[uri_key] = ts
            uri_map.move_to_end(uri_key)
            while len(uri_map) > 64:
                uri_map.popitem(last=False)
        else:
            uri_map = self._automated_4xx_uri_windows.get(src_ip)

        # Prune expired entries (5-min JA4 window, 15-min 403/404 URI window)
        if ja4_map is not None:
            ja4_cutoff = ts - 300.0
            for stale_ja4 in [k for k, v in ja4_map.items() if v < ja4_cutoff]:
                del ja4_map[stale_ja4]

        if uri_map is not None:
            uri_cutoff = ts - 900.0
            for stale_uri in [k for k, v in uri_map.items() if v < uri_cutoff]:
                del uri_map[stale_uri]

        distinct_ja4 = len(ja4_map) if ja4_map is not None else 0
        distinct_4xx_uris = len(uri_map) if uri_map is not None else 0

        multi_stack_probe = distinct_ja4 >= 3 and distinct_4xx_uris >= 8
        slow_low_scan = distinct_4xx_uris >= 25
        if not (multi_stack_probe or slow_low_scan):
            return None

        reasons: list[str] = []
        score = 75
        if multi_stack_probe:
            reasons.append(f"multi_ja4_5m={distinct_ja4}")
            reasons.append(f"distinct_4xx_uris_15m={distinct_4xx_uris}")
            score = max(score, 84)
        if slow_low_scan:
            reasons.append(f"slow_low_4xx_uris_15m={distinct_4xx_uris}")
            score = max(score, 78)
        if multi_stack_probe and slow_low_scan:
            score = min(92, score + 6)

        snippet = (
            f"TA0043/T1595.002 src={src_ip} ja4_5m={distinct_ja4} "
            f"uris_15m={distinct_4xx_uris} uri={norm_uri[:64]}"
        )
        return self._mk_finding(
            f,
            detector="automated_recon",
            mitre_id="T1595.002",
            score=score,
            summary=f"Automated recon from {src_ip}: {', '.join(reasons)}",
            evidence={
                "mitre_tactic": "TA0043",
                "mitre_technique": "T1595.002",
                "distinct_ja4_5m": distinct_ja4,
                "distinct_4xx_uris_15m": distinct_4xx_uris,
                "reasons": reasons,
            },
            evidence_snippet=snippet,
        )

    def _detect_deception_canary(self, f: dict[str, Any]) -> Finding | None:
        # A decoy port means something on this network only; elsewhere it is somebody else's service.
        if f["dst_port"] not in self.canary_ports or _is_external(f["dst_ip"]):
            return None

        return self._mk_finding(
            f,
            detector="deception_canary",
            mitre_id="T1046",
            score=95,
            summary=f"Deception canary triggered on {f['dst_ip']}:{f['dst_port']}",
            evidence={"dst_port": f["dst_port"]},
        )

    def _flow_vector(self, f: dict[str, Any]) -> list[float]:
        asym = f["bytes_out"] / float(max(f["bytes_out"] + f["bytes_in"], 1))
        qname_ent = min(1.0, shannon_entropy(f["dns_query"]) / 5.0) if f["dns_query"] else 0.30
        return [
            0.15,
            min(1.0, f["bytes_out"] / float(max(self.exfil_threshold_bytes, 1))),
            0.40,
            0.45,
            min(1.0, asym),
            0.55,
            0.08,
            0.08,
            0.05,
            0.04,
            0.04,
            qname_ent,
            0.90 if f["dns_rcode"] == "NXDOMAIN" else 0.03,
            0.85 if _classify_ja4_browser(f["ja4"]) == "non_browser" else 0.05,
            0.0,
            min(1.0, max(0.0, f["ndpi_risk_score"] / DPI_RISK_MIN)),
        ]

    def _detect_ml_fusion(self, f: dict[str, Any]) -> Finding | None:
        if self.ml_scorer is None and self.ml_sample_sink is None:
            return None
        vec = self._flow_vector(f)
        f["_ml_vector"] = vec  # offered to self-learning if no detector flags this event
        if self.ml_scorer is None:
            return None
        try:
            raw = self.ml_scorer(vec)
            # A live model returns (score, cut-off calibrated for that model); a bare float uses
            # the conservative fixed cut-off.
            if isinstance(raw, tuple):
                ml_score, cutoff = float(raw[0]), float(raw[1])
            elif raw is None:
                return None
            else:
                ml_score, cutoff = float(raw), ML_UNCALIBRATED_CUTOFF
        except Exception:  # noqa: BLE001
            return None

        if not (math.isfinite(ml_score) and math.isfinite(cutoff)) or ml_score <= cutoff:
            return None

        # How far past the cut-off, mapped to 50-65: enough to alert, and the responder never
        # bans on an ml_ finding alone.
        excess = (ml_score - cutoff) / max(1e-6, 1.0 - cutoff)
        score = min(65, max(50, int(round(50 + 15 * excess))))
        return self._mk_finding(
            f,
            detector="ml_zeroday_flow",
            mitre_id="T1071",
            score=score,
            summary=f"Unusual flow for this network (anomaly score {ml_score:.3f}, cut-off {cutoff:.3f})",
            evidence={"ml_iforest_score": round(ml_score, 4), "ml_cutoff": round(cutoff, 4)},
        )

    def _detect_adaptive(self, f: dict[str, Any]) -> list[Finding]:
        """Alerts of the per-device model; one may be about another device than this event's."""
        if plain_ping(f) and not self.flow_rules.is_inside(f["dst_ip"]) and self.flow_rules.pinged_before(f):
            return []
        try:
            alerts = self.adaptive.observe(f)
            if not alerts:
                return []
            moved = {"widespread": True} if self.flow_rules.network_moved else {}
            down = self.flow_rules.lately_offline(f)
            return [
                self._mk_finding(
                    {**f, "proto": "", "sni": "", "ja4": "",
                     **{k: a[k] for k in ("src_ip", "vlan_zone", "dst_ip", "dst_port")}},
                    detector="ml_adaptive_device",
                    mitre_id=a["mitre_id"],
                    score=a["score"],
                    summary=a["summary"],
                    evidence={**a["evidence"], **(moved if a["evidence"].get("behaviour") in ADDRESS_BEHAVIOURS else {}),
                              **({"offline": True} if down and LOCAL_SIGNALS.isdisjoint(a["evidence"].get("signals", ())) else {})},
                )
                for a in alerts
                # Lookups at a name server that several devices use are many and regular as a matter of course.
                if a["dst_port"] != 53 or a["evidence"].get("behaviour") not in ADDRESS_BEHAVIOURS | {"repeated_login"}
                or not self.stealth_rules.only_looks_up(a["src_ip"], a["dst_ip"])
            ]
        except Exception:  # noqa: BLE001 - a model error must not end detection, nor switch the model off
            errors = self.adaptive.counts["errors"] = self.adaptive.counts["errors"] + 1
            if errors <= 10 or errors % 1000 == 0:
                LOGGER.exception("The adaptive model could not use an event (%d so far)", errors)
            return []

    def process_event(self, event: dict[str, Any]) -> list[Finding]:
        """Evaluate a single EVE or karamazov-dpid telemetry event across all detectors."""
        if not isinstance(event, dict):
            return []
        f = self._extract_fields(event)
        candidates = [detect(f) for detect in (
            self._plain_pipeline if _DETAIL_KEYS.isdisjoint(event) else self._pipeline)]
        findings = [finding for finding in candidates if finding is not None]
        findings += self._detect_flow_rules(f)
        if self.adaptive is not None:
            findings += self._detect_adaptive(f)
        # Self-learning only ever sees flows that nothing flagged, of local devices that something has answered: a made-up
        # address gets no answer. The sample takes little from each source, and one device can have all addresses of a /64.
        if not findings and self.ml_sample_sink is not None and f.get("_ml_vector") is not None and self.flow_rules.is_real(f["src_ip"]):
            try:
                self.ml_sample_sink(f["_ml_vector"], caller(f["src_ip"]))
            except Exception:  # noqa: BLE001 - learning must never break detection
                pass
        return findings
