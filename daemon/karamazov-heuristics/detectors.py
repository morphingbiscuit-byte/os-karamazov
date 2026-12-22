#!/usr/bin/env python3
"""10-detector behavioral zero-day heuristic engine + ML iForest fusion."""

from __future__ import annotations

from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
import hashlib
import ipaddress
import logging
import math
import re
import time
from typing import Any, Callable, Sequence

from zones import UNZONED, ZoneMap
from intel import SOURCE_CUSTOM, DomainIntel

LOGGER = logging.getLogger("karamazov-heuristics.detectors")

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_XSS_CHAR_RE = re.compile(r'[<>"\'\\]')
_EVENT_HANDLER_RE = re.compile(r"(?i)\b(on[a-z]+)\s*=")
_JS_URI_RE = re.compile(r"(?i)javascript\s*:")

_INTERNAL_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

_SENSITIVE_LATERAL_PORTS = frozenset({22, 135, 139, 445, 3389, 5985})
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
_WEAK_CIPHER_TOKENS = ("RC4", "NULL", "EXPORT", "DES", "MD5")

_NON_BROWSER_UA_TOKENS = (
    "python-requests",
    "python-urllib",
    "curl/",
    "go-http-client",
    "wget/",
    "powershell",
    "libwww-perl",
    "okhttp",
    "aiohttp",
    "httpx",
    "java/",
)
_BROWSER_UA_TOKENS = (
    "mozilla/5.0",
    "chrome/",
    "firefox/",
    "safari/",
    "edg/",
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
    "recon": ("lateral_recon", "ai_agent_recon"),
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

_VOWELS = frozenset("aeiouyAEIOUY")
_MAX_VALID_TS = 4102444800.0  # 2100-01-01T00:00:00Z


def sanitize_telemetry_text(text: Any, max_len: int = 256) -> str:
    """Strip control chars and neutralize XSS/SQL characters in untrusted telemetry."""
    if text is None:
        return ""
    raw = text if isinstance(text, str) else str(text)
    raw = raw.encode("utf-8", "ignore").decode("utf-8")
    cleaned = _CONTROL_CHAR_RE.sub("", raw)
    cleaned = _XSS_CHAR_RE.sub("_", cleaned)
    cleaned = _EVENT_HANDLER_RE.sub(r"\1_blocked_", cleaned)
    cleaned = _JS_URI_RE.sub("javascript_blocked_", cleaned)
    cleaned = cleaned.strip()
    if max_len > 0 and len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned


def sanitize_evidence(value: Any, depth: int = 0) -> Any:
    """Recursively sanitize untrusted string values inside an evidence dictionary."""
    if depth > 4:
        return sanitize_telemetry_text(value)
    if isinstance(value, dict):
        return {
            sanitize_telemetry_text(k, max_len=64): sanitize_evidence(v, depth + 1)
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


def _parse_port(raw_port: Any) -> int:
    try:
        port = int(raw_port)
        return port if 0 <= port <= 65535 else 0
    except (TypeError, ValueError, OverflowError):  # int(Infinity) overflows
        return 0


def _parse_int(raw_val: Any) -> int:
    try:
        return min(max(0, int(raw_val)), 1 << 63)
    except (TypeError, ValueError, OverflowError):
        return 0


def _mean_std(values: Sequence[float]) -> tuple[float, float]:
    """Mean and population deviation in floats; the statistics module's exact fractions cost 20x more per flow."""
    mean = math.fsum(values) / len(values)
    return mean, math.sqrt(math.fsum((v - mean) ** 2 for v in values) / len(values))


@lru_cache(maxsize=8192)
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


def _normalize_domain(raw_domain: str) -> str:
    dom = raw_domain.strip().lower().rstrip(".")
    if ":" in dom and not dom.startswith("["):
        dom = dom.split(":", 1)[0]
    return dom


def _extract_apex(domain: str) -> str:
    parts = [p for p in domain.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def _is_domain_allowlisted(domain: str, allowlist: frozenset[str]) -> bool:
    for suffix in allowlist:
        s = suffix.lower().lstrip(".")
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
        self.detector = sanitize_telemetry_text(self.detector, max_len=64)
        self.mitre_id = sanitize_telemetry_text(self.mitre_id, max_len=32)
        self.score = _clamp_score(self.score)
        self.src_ip = sanitize_telemetry_text(self.src_ip, max_len=64)
        self.dst_ip = sanitize_telemetry_text(self.dst_ip, max_len=64)
        self.dst_port = _parse_port(self.dst_port)
        self.proto = sanitize_telemetry_text(self.proto, max_len=16)
        self.vlan_zone = sanitize_telemetry_text(self.vlan_zone, max_len=32)
        self.sni = sanitize_telemetry_text(self.sni, max_len=256)
        self.ja4 = sanitize_telemetry_text(self.ja4, max_len=128)
        self.summary = sanitize_telemetry_text(self.summary, max_len=256)
        try:
            ts_val = float(self.ts)
        except (TypeError, ValueError):
            ts_val = time.time()
        if not math.isfinite(ts_val):
            ts_val = time.time()
        self.ts = max(0.0, min(_MAX_VALID_TS, ts_val))
        self.evidence = sanitize_evidence(self.evidence) if isinstance(self.evidence, dict) else {}
        raw_snippet = self.evidence_snippet if self.evidence_snippet else self.summary
        self.evidence_snippet = sanitize_telemetry_text(raw_snippet, max_len=256)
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

_rust_log = logging.getLogger("karamazov.ml.rust")


def load_karamazovml_iforest_scorer(model_path: str) -> Callable[[Sequence[float]], float]:
    """Load a verified .karamazovml file and return an iForest flow scoring callback."""
    from train_karamazov_ml import load_and_verify_karamazovml, score_iforest

    model = load_and_verify_karamazovml(model_path)

    def python_scorer(features_16: Sequence[float]) -> float:
        return score_iforest(model, features_16)

    # The Python loader above always verifies the file first. The Rust scorer is opt-in
    # (KARAMAZOV_ML_BACKEND=rust|auto) and any failure keeps the Python scorer.
    try:
        from rust_backend import RustModel, requested_backend

        if requested_backend() == "python":
            return python_scorer
        rust_model = RustModel.from_file(model_path)
    except Exception:
        _rust_log.warning("Rust backend requested but could not start; using the Python scorer", exc_info=True)
        return python_scorer
    if rust_model is None:
        _rust_log.warning("Rust backend requested but the library or model was not usable; using the Python scorer")
        return python_scorer

    warned = False

    def rust_scorer(features_16: Sequence[float]) -> float:
        nonlocal warned
        try:
            return rust_model.score_iforest(features_16)
        except Exception:
            if not warned:
                warned = True
                _rust_log.warning("Rust scorer failed; using the Python scorer", exc_info=True)
            return python_scorer(features_16)

    return rust_scorer


class HeuristicDetectors:
    """Stateful bounded sliding-window behavioral detectors plus the domain blocklist check."""

    def __init__(
        self,
        configured_dns_ips: Sequence[str] | set[str] | None = None,
        canary_ports: Sequence[int] | set[int] | None = None,
        nrd_domains: Sequence[str] | set[str] | None = None,
        dns_allowlist: Sequence[str] | set[str] | None = None,
        doh_providers: Sequence[str] | set[str] | None = None,
        suspicious_ja4x: Sequence[str] | set[str] | None = None,
        browser_ja4s: Sequence[str] | set[str] | None = None,
        non_browser_ja4s: Sequence[str] | set[str] | None = None,
        ml_scorer: Callable[[Sequence[float]], Any] | None = None,
        ml_sample_sink: Callable[[Sequence[float], str], Any] | None = None,
        adaptive: Any = None,
        exfil_threshold_bytes: int = 10 * 1024 * 1024,
        nod_novelty_window_sec: float = 3600.0,
        max_tracked_flows: int = 16384,
        max_tracked_hosts: int = 8192,
        max_nod_cache: int = 32768,
        disabled_groups: Sequence[str] | set[str] | None = None,
        group_sensitivity: dict[str, int] | None = None,
        beacon_min_callbacks: int = 10,
        recon_port_threshold: int = 15,
        recon_host_threshold: int = 8,
        nxdomain_burst: int = 25,
        exfil_ratio: float = 5.0,
        zone_map: ZoneMap | None = None,
        domain_intel: DomainIntel | None = None,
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
        self.nrd_domains: set[str] = {_normalize_domain(d) for d in (nrd_domains or ())}
        self.dns_allowlist: frozenset[str] = _DEFAULT_DNS_ALLOWLIST | frozenset(
            _normalize_domain(d) for d in (dns_allowlist or ())
        )
        self.doh_providers: frozenset[str] = _DEFAULT_DOH_PROVIDERS | frozenset(
            _normalize_domain(d) for d in (doh_providers or ())
        )
        self.suspicious_ja4x: frozenset[str] = frozenset(suspicious_ja4x or ())
        self.browser_ja4s: frozenset[str] = frozenset(browser_ja4s or ())
        self.non_browser_ja4s: frozenset[str] = frozenset(non_browser_ja4s or ())
        self.ml_scorer = ml_scorer
        self.ml_sample_sink = ml_sample_sink
        self.adaptive = adaptive  # AdaptiveModel, or None when it is off
        self.exfil_threshold_bytes = int(exfil_threshold_bytes)
        self.nod_novelty_window_sec = max(0.0, float(nod_novelty_window_sec))

        self._beacon_flows: _BoundedLRU = _BoundedLRU(max_tracked_flows)
        self._nxdomain_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._txt_null_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._nod_seen_cache: _BoundedLRU = _BoundedLRU(max_nod_cache)
        self._http_post_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._ja4l_baselines: _BoundedLRU = _BoundedLRU(max_tracked_flows)
        self._lateral_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._http_error_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._hex_oob_subdomains: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._exfil_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._ai_agent_ja4_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)
        self._ai_agent_4xx_uri_windows: _BoundedLRU = _BoundedLRU(max_tracked_hosts)

    def _extract_fields(self, event: dict[str, Any]) -> dict[str, Any]:
        tls_obj = event.get("tls") if isinstance(event.get("tls"), dict) else {}
        http_obj = event.get("http") if isinstance(event.get("http"), dict) else {}
        dns_obj = event.get("dns") if isinstance(event.get("dns"), dict) else {}
        flow_obj = event.get("flow") if isinstance(event.get("flow"), dict) else {}

        dns_query = event.get("dns_query") or dns_obj.get("rrname") or ""
        if not dns_query and isinstance(dns_obj.get("query"), list) and dns_obj["query"]:
            first_q = dns_obj["query"][0]
            if isinstance(first_q, dict):
                dns_query = first_q.get("rrname", "")

        raw_ts = event.get("ts") if "ts" in event else event.get("timestamp")
        bytes_out = _parse_int(
            event.get("bytes_out")
            if "bytes_out" in event
            else (flow_obj.get("bytes_toserver") or event.get("payload_bytes") or event.get("payload_len") or 0)
        )
        bytes_in = _parse_int(
            event.get("bytes_in")
            if "bytes_in" in event
            else (flow_obj.get("bytes_toclient") or 0)
        )
        try:
            ndpi_risk = float(event.get("ndpi_risk_score") or 0.0)
            if not math.isfinite(ndpi_risk):
                ndpi_risk = 0.0
        except (TypeError, ValueError, OverflowError):
            ndpi_risk = 0.0

        return {
            "ts": _parse_timestamp(raw_ts),
            "event_type": str(event.get("event_type") or "")[:32].lower(),
            "src_ip": str(event.get("src_ip") or "")[:64],
            "dst_ip": str(event.get("dst_ip") or event.get("dest_ip") or "")[:64],
            "dst_port": _parse_port(event.get("dst_port") or event.get("dest_port") or 0),
            "proto": str(event.get("proto") or "TCP")[:16].upper(),
            "vlan_zone": self.zone_map.resolve(event),
            "dst_vlan_zone": self.zone_map.resolve_dst(event),
            "sni": str(event.get("sni") or tls_obj.get("sni") or "")[:256],
            "http_host": str(event.get("http_host") or http_obj.get("hostname") or "")[:256],
            "http_uri": str(
                event.get("http_uri")
                or http_obj.get("url")
                or event.get("uri")
                or event.get("url")
                or ""
            )[:512],
            "http_status": _parse_int(
                event.get("http_status")
                if "http_status" in event
                else (http_obj.get("status") or 0)
            ),
            "http_content_type": str(
                event.get("http_content_type")
                or http_obj.get("content_type")
                or event.get("content_type")
                or ""
            )[:128].lower(),
            "user_agent": str(event.get("user_agent") or http_obj.get("http_user_agent") or "")[:512],
            "http_method": str(event.get("http_method") or http_obj.get("http_method") or "")[:16].upper(),
            "dns_query": str(dns_query or "")[:256],
            "dns_rrtype": str(event.get("dns_rrtype") or dns_obj.get("rrtype") or "")[:16].upper(),
            "dns_rcode": str(event.get("dns_rcode") or dns_obj.get("rcode") or "")[:16].upper(),
            "ja4": str(event.get("ja4") or tls_obj.get("ja4") or "")[:64],
            "ja4s": str(event.get("ja4s") or tls_obj.get("ja4s") or "")[:64],
            "ja4h": str(event.get("ja4h") or http_obj.get("ja4h") or "")[:64],
            "ja4x": str(event.get("ja4x") or tls_obj.get("ja4x") or "")[:64],
            "ja4l": event.get("ja4l") if "ja4l" in event else event.get("ja4l_rtt_ms"),
            "ja4ssh": str(event.get("ja4ssh") or "")[:64],
            "tls_version": str(event.get("tls_version") or tls_obj.get("version") or "")[:32],
            "tls_cipher": str(event.get("tls_cipher") or tls_obj.get("cipher") or "")[:128],
            "tls_subject": str(event.get("tls_subject") or tls_obj.get("subject") or "")[:256],
            "self_signed": bool(event.get("self_signed") or tls_obj.get("self_signed", False)),
            "ech_present": bool(event.get("ech_present") or tls_obj.get("ech_present", False)),
            "app_proto": str(event.get("app_proto") or event.get("ndpi_proto") or "")[:32].lower(),
            "bytes_out": bytes_out,
            "bytes_in": bytes_in,
            # None: the source does not count packets, which is not the same as no reply.
            "pkts_in": _parse_int(flow_obj["pkts_toclient"]) if "pkts_toclient" in flow_obj else None,
            "age": _parse_int(flow_obj.get("age")),
            "dns_type": str(dns_obj.get("type") or "")[:16].lower(),
            "is_nrd": bool(event.get("is_nrd", False)),
            "canary_hit": bool(event.get("canary_hit", False)),
            "ml_features": event.get("ml_features"),
            "ndpi_risk_score": ndpi_risk,
        }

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

    def _detect_c2_beacon(self, f: dict[str, Any]) -> Finding | None:
        if not f["src_ip"] or not f["dst_ip"] or f["dst_port"] <= 0:
            return None
        if f["event_type"] == "dns":
            return None

        key = (f["src_ip"], f["dst_ip"], f["dst_port"])
        history: deque[tuple[float, int]] = self._beacon_flows.get_or_create(
            key, lambda: deque(maxlen=64)
        )
        history.append((f["ts"], f["bytes_out"]))

        if len(history) < self.beacon_min_callbacks:
            return None

        ordered = sorted(history, key=lambda item: item[0])
        iats = [ordered[i][0] - ordered[i - 1][0] for i in range(1, len(ordered))]
        positive_iats = [dt for dt in iats if dt >= 0.0]
        if len(positive_iats) < self.beacon_min_callbacks - 1:
            return None

        iat_mean, iat_std = _mean_std(positive_iats)
        if iat_mean < 1.0:
            return None
        iat_cv = iat_std / iat_mean

        sizes = [item[1] for item in ordered]
        size_mean, size_std = _mean_std(sizes)
        size_cv = 0.0 if size_mean <= 0.0 else size_std / size_mean

        low_jitter = iat_cv < 0.15 and size_cv < 0.25
        mod_jitter = (
            len(history) >= self.beacon_min_callbacks + 2
            and not _is_internal_ip(f["dst_ip"])
            and 0.15 <= iat_cv < 0.30
            and size_cv < 0.15
        )
        if not (low_jitter or mod_jitter):
            return None

        if low_jitter:
            score = max(75, min(90, 75 + int((0.15 - iat_cv) * 100.0)))
        else:
            score = max(72, min(82, 72 + int((0.30 - iat_cv) * 60.0)))
        return self._mk_finding(
            f,
            detector="c2_beacon",
            mitre_id="T1071",
            score=score,
            summary=f"RITA C2 beacon pattern ({len(history)} callbacks, mean={iat_mean:.2f}s, cv={iat_cv:.3f})",
            evidence={
                "callbacks": len(history),
                "iat_mean_sec": round(iat_mean, 4),
                "iat_cv": round(iat_cv, 4),
                "size_cv": round(size_cv, 4),
            },
        )

    def _detect_threat_intel_domain(self, f: dict[str, Any]) -> Finding | None:
        """A DNS name, TLS SNI or HTTP host on a threat feed or on the admin's own domain list."""
        if self.domain_intel is None:
            return None
        for field, value in (("sni", f["sni"]), ("http_host", f["http_host"]), ("dns_query", f["dns_query"])):
            domain = _normalize_domain(value)
            if not domain or _is_domain_allowlisted(domain, self.dns_allowlist):
                continue
            hit = self.domain_intel.match(domain)
            if hit is None:
                continue
            source, listed = hit
            # A DNS answer's peer is the resolver, never the threat: keep it out of the ban target
            # so a public resolver is not banned. The connection that follows carries the real server.
            target = f if field != "dns_query" or f["sni"] or f["http_host"] else dict(f, dst_ip="")
            return self._mk_finding(
                target,
                detector="threat_intel_domain",
                mitre_id="T1071",
                score=95 if source == SOURCE_CUSTOM else 88,
                summary=f"{domain} is on the {'custom' if source == SOURCE_CUSTOM else 'threat feed'} domain list ({listed}) via {field}",
                evidence={"domain": domain, "listed": listed, "source": source, "field": field},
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
            max_label_len = max((len(lbl) for lbl in labels), default=0)
            sub_prefix = ".".join(labels[:-2]) if len(labels) > 2 else (labels[0] if labels else "")
            if max_label_len > 50 or len(sub_prefix) > 50:
                reasons.append(f"tunnel_label_len={max(max_label_len, len(sub_prefix))}")
                mitre_id = "T1071.004"
                score = max(score, 82)

            candidate_labels = labels[:-1] if len(labels) >= 2 else labels
            longest_lbl = max(candidate_labels, key=len, default="")
            if len(longest_lbl) >= 12:
                ent = shannon_entropy(longest_lbl)
                if ent > 3.8 and _has_dga_char_skew(longest_lbl):
                    reasons.append(f"dga_entropy={ent:.2f}")
                    score = max(score, 76 if ent < 4.2 else 85)

            hex_labels = [lbl for lbl in candidate_labels if _HEX_OOB_LABEL_RE.fullmatch(lbl)]
            if hex_labels:
                padded_qname = f".{qname}."
                if any(marker in padded_qname for marker in _OOB_DNS_MARKERS):
                    reasons.append(f"oob_hex_label={len(hex_labels[0])}")
                    mitre_id = "T1071.004"
                    score = max(score, 82)
                else:
                    apex = _extract_apex(qname)
                    hex_seen: set[str] = self._hex_oob_subdomains.get_or_create(
                        (f["src_ip"] or "_any_", apex), set
                    )
                    if len(hex_seen) < 32:
                        hex_seen.add(hex_labels[0])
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
            evidence={"dns_query": qname, "reasons": reasons},
        )

    def _detect_nrd_nod(self, f: dict[str, Any]) -> Finding | None:
        raw_dom = f["sni"] or f["http_host"] or f["dns_query"]
        if not raw_dom:
            return None
        domain = _normalize_domain(raw_dom)
        if not domain or _is_domain_allowlisted(domain, self.dns_allowlist):
            return None
        apex = _extract_apex(domain)

        is_nrd = f["is_nrd"] or (domain in self.nrd_domains) or (apex in self.nrd_domains)
        ts = f["ts"]
        first_seen_ts = self._nod_seen_cache.get(apex)
        if first_seen_ts is None:
            self._nod_seen_cache.touch(apex, ts)
            is_nod = True
        else:
            self._nod_seen_cache.touch(apex, first_seen_ts)
            is_nod = 0.0 <= (ts - float(first_seen_ts)) <= self.nod_novelty_window_sec

        if not (is_nrd or is_nod):
            return None

        non_browser_ja4 = False
        if f["ja4"]:
            if f["ja4"] in self.non_browser_ja4s:
                non_browser_ja4 = True
            elif f["ja4"] not in self.browser_ja4s and _classify_ja4_browser(f["ja4"]) == "non_browser":
                non_browser_ja4 = True

        post_burst = False
        if f["http_method"] == "POST" and f["src_ip"]:
            ts = f["ts"]
            post_win: deque[float] = self._http_post_windows.get_or_create(
                (f["src_ip"], apex), lambda: deque(maxlen=64)
            )
            post_win.append(ts)
            while post_win and (ts - post_win[0]) > 60.0:
                post_win.popleft()
            if len(post_win) >= 3 or is_nrd:
                post_burst = True

        if not (non_browser_ja4 or post_burst):
            return None

        score = 68 if is_nrd else 58
        if non_browser_ja4 and post_burst:
            score += 10
        score = max(55, min(80, score))
        tag = "NRD" if is_nrd else "NOD"
        return self._mk_finding(
            f,
            detector="nrd_nod",
            mitre_id="T1583.001",
            score=score,
            summary=f"{tag} domain {domain} paired with suspicious client profile",
            evidence={
                "domain": domain,
                "is_nrd": is_nrd,
                "is_nod": is_nod,
                "non_browser_ja4": non_browser_ja4,
                "post_burst": post_burst,
            },
        )

    def _detect_ja4_anomaly(self, f: dict[str, Any]) -> Finding | None:
        reasons: list[str] = []
        mitre_id = "T1573.002"
        score = 0

        sni = _normalize_domain(f["sni"])
        host = _normalize_domain(f["http_host"])
        if sni and host:
            if sni != host and not sni.endswith("." + host) and not host.endswith("." + sni):
                reasons.append("sni_host_domain_fronting")
                mitre_id = "T1090.004"
                score = max(score, 82)

        ua_lower = f["user_agent"].lower()
        ja4 = f["ja4"]
        if ja4 and ua_lower:
            ja4_kind = (
                "browser"
                if ja4 in self.browser_ja4s
                else ("non_browser" if ja4 in self.non_browser_ja4s else _classify_ja4_browser(ja4))
            )
            ua_is_non_browser = any(tok in ua_lower for tok in _NON_BROWSER_UA_TOKENS)
            ua_is_browser = (not ua_is_non_browser) and any(
                tok in ua_lower for tok in _BROWSER_UA_TOKENS
            )
            if (ja4_kind == "browser" and ua_is_non_browser) or (
                ja4_kind == "non_browser" and ua_is_browser
            ):
                reasons.append("ja4_ua_spoofing_mismatch")
                score = max(score, 78)

        subj_lower = f["tls_subject"].lower()
        if (f["ja4x"] and f["ja4x"] in self.suspicious_ja4x) or (
            f["self_signed"] and "cn=localhost" in subj_lower
        ):
            reasons.append("suspicious_ja4x_or_self_signed_localhost")
            score = max(score, 72)

        if f["ja4l"] is not None and f["src_ip"] and f["dst_ip"]:
            try:
                rtt = float(f["ja4l"])
                if math.isfinite(rtt) and rtt >= 0.0:
                    rtt_win: deque[float] = self._ja4l_baselines.get_or_create(
                        (f["src_ip"], f["dst_ip"]), lambda: deque(maxlen=32)
                    )
                    if len(rtt_win) >= 3:
                        baseline = math.fsum(rtt_win) / len(rtt_win)
                        if rtt > max(baseline * 3.0, baseline + 50.0):
                            reasons.append(f"ja4l_rtt_jump={rtt:.1f}ms_vs_{baseline:.1f}ms")
                            mitre_id = "T1090.004"
                            score = max(score, 70)
                    rtt_win.append(rtt)
            except (TypeError, ValueError):
                pass

        if f["ja4ssh"] and f["dst_port"] not in (22, 2222):
            reasons.append(f"ja4ssh_on_port_{f['dst_port']}")
            score = max(score, 80)

        if not reasons:
            return None

        score = max(65, min(88, score + (4 if len(reasons) > 1 else 0)))
        return self._mk_finding(
            f,
            detector="ja4_anomaly",
            mitre_id=mitre_id,
            score=score,
            summary=f"JA4+ correlation anomaly: {', '.join(reasons)}",
            evidence={
                "reasons": reasons,
                "sni": sni,
                "http_host": host,
                "user_agent": f["user_agent"],
            },
        )

    def _detect_ech_tls_downgrade(self, f: dict[str, Any]) -> Finding | None:
        reasons: list[str] = []
        score = 0

        if f["ech_present"]:
            reasons.append("ech_outer_sni_hiding")
            score = max(score, 52)

        ver_norm = f["tls_version"].strip().lower()
        if ver_norm in _DEPRECATED_TLS_VERSIONS:
            reasons.append(f"deprecated_tls={ver_norm}")
            score = max(score, 64)

        cipher_upper = f["tls_cipher"].upper()
        for weak in _WEAK_CIPHER_TOKENS:
            if weak in cipher_upper:
                reasons.append(f"weak_cipher={weak}")
                score = max(score, 66)
                break

        if not reasons:
            return None

        score = max(45, min(70, score))
        return self._mk_finding(
            f,
            detector="ech_tls_downgrade",
            mitre_id="T1573",
            score=score,
            summary=f"TLS inspection alert: {', '.join(reasons)}",
            evidence={"reasons": reasons, "tls_version": f["tls_version"]},
        )

    def _detect_port_proto_mismatch(self, f: dict[str, Any]) -> Finding | None:
        port = f["dst_port"]
        app_proto = f["app_proto"]
        if not port or not app_proto or app_proto == "unknown":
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
        dst_ip = f["dst_ip"]
        dst_port = f["dst_port"]
        ts = f["ts"]

        reasons: list[str] = []
        mitre_id = "T1046"
        score = 0
        unique_ports: set[int] = set()
        unique_internal_ips: set[str] = set()

        if src_ip and dst_ip:
            win: deque[tuple[float, str, int, str]] = self._lateral_windows.get_or_create(
                src_ip, lambda: deque(maxlen=512)
            )
            win.append((ts, dst_ip, dst_port, f["dst_vlan_zone"]))
            while win and (ts - win[0][0]) > 60.0:
                win.popleft()

            unique_ports = {item[2] for item in win if item[2] > 0}
            unique_internal_ips = {item[1] for item in win if _is_internal_ip(item[1])}

            cross_vlan_probe = (
                dst_port in _SENSITIVE_LATERAL_PORTS
                and bool(f["dst_vlan_zone"])
                and f["dst_vlan_zone"] != f["vlan_zone"]
                and _is_internal_ip(src_ip)
                and _is_internal_ip(dst_ip)
            )

            if len(unique_ports) >= self.recon_port_threshold:
                reasons.append(f"unique_dst_ports={len(unique_ports)}")
                score = max(score, 80)
            if len(unique_internal_ips) >= self.recon_host_threshold:
                reasons.append(f"unique_internal_ips={len(unique_internal_ips)}")
                score = max(score, 82)
            if cross_vlan_probe:
                reasons.append(f"cross_vlan_probe={f['vlan_zone']}->{f['dst_vlan_zone']}:{dst_port}")
                mitre_id = "T1021"
                score = max(score, 86)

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
            summary=f"Lateral/recon velocity from {src_ip}: {', '.join(reasons)}",
            evidence={
                "unique_dst_ports": len(unique_ports),
                "unique_internal_ips": len(unique_internal_ips),
                "reasons": reasons,
            },
        )

    def _detect_exfil_asymmetry(self, f: dict[str, Any]) -> Finding | None:
        # Any zone: what matters is an internal host sending far more than it receives.
        if not _is_internal_ip(f["src_ip"]):
            return None
        if f["bytes_out"] <= 0 and f["bytes_in"] <= 0:
            return None

        ts = f["ts"]
        win: deque[tuple[float, int, int]] = self._exfil_windows.get_or_create(
            f["src_ip"], lambda: deque(maxlen=512)
        )
        win.append((ts, f["bytes_out"], f["bytes_in"]))
        while win and (ts - win[0][0]) > 600.0:
            win.popleft()

        total_out = sum(item[1] for item in win)
        total_in = sum(item[2] for item in win)
        ratio = total_out / float(max(total_in, 1))
        if total_out <= self.exfil_threshold_bytes or ratio <= self.exfil_ratio:
            return None

        score = max(70, min(88, 72 + int(min(16.0, ratio))))
        return self._mk_finding(
            f,
            detector="exfil_asymmetry",
            mitre_id="T1041",
            score=score,
            summary=(
                f"Exfiltration asymmetry in {f['vlan_zone']}: "
                f"out={total_out}B in={total_in}B ratio={ratio:.1f}x"
            ),
            evidence={
                "bytes_out_600s": total_out,
                "bytes_in_600s": total_in,
                "ratio": round(ratio, 2),
            },
        )

    def _detect_rogue_doh_dot(self, f: dict[str, Any]) -> Finding | None:
        if f["dst_ip"] and f["dst_ip"] in self.configured_dns_ips:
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

    def _detect_ai_agent_recon(self, f: dict[str, Any]) -> Finding | None:
        """Detect autonomous AI pentest agents via multi-JA4 egress switching or slow 403/404 scans."""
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
            ja4_map = self._ai_agent_ja4_windows.get_or_create(src_ip, OrderedDict)
            ja4_map[ja4] = ts
            ja4_map.move_to_end(ja4)
            while len(ja4_map) > 64:
                ja4_map.popitem(last=False)
        else:
            ja4_map = self._ai_agent_ja4_windows.get(src_ip)

        uri_map: OrderedDict[bytes, float] | None
        if is_4xx and norm_uri:
            uri_map = self._ai_agent_4xx_uri_windows.get_or_create(src_ip, OrderedDict)
            uri_key = hashlib.blake2s(
                norm_uri.encode("utf-8", errors="replace"),
                digest_size=8,
            ).digest()
            uri_map[uri_key] = ts
            uri_map.move_to_end(uri_key)
            while len(uri_map) > 64:
                uri_map.popitem(last=False)
        else:
            uri_map = self._ai_agent_4xx_uri_windows.get(src_ip)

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
            detector="ai_agent_recon",
            mitre_id="T1595.002",
            score=score,
            summary=f"Autonomous AI agent recon from {src_ip}: {', '.join(reasons)}",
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
        if not f["canary_hit"] and f["dst_port"] not in self.canary_ports:
            return None

        return self._mk_finding(
            f,
            detector="deception_canary",
            mitre_id="T1046",
            score=95,
            summary=f"Deception canary triggered on {f['dst_ip']}:{f['dst_port']}",
            evidence={
                "canary_hit": f["canary_hit"],
                "dst_port": f["dst_port"],
            },
        )

    def _build_default_ml_vector(self, f: dict[str, Any]) -> list[float]:
        asym = f["bytes_out"] / float(max(f["bytes_out"] + f["bytes_in"], 1))
        qname_ent = min(1.0, shannon_entropy(f["dns_query"]) / 5.0) if f["dns_query"] else 0.30
        sni_mismatch = (
            1.0
            if (f["sni"] and f["http_host"] and _normalize_domain(f["sni"]) != _normalize_domain(f["http_host"]))
            else 0.0
        )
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
            sni_mismatch,
            min(1.0, max(0.0, f["ndpi_risk_score"])),
        ]

    def _detect_ml_fusion(self, f: dict[str, Any]) -> Finding | None:
        vec = self._ml_vector(f)
        f["_ml_vector"] = vec  # offered to self-learning if no detector flags this event
        if self.ml_scorer is None or vec is None:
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
        try:
            return [
                self._mk_finding(
                    {**f, "proto": "", "sni": "", "ja4": "",
                     **{k: a[k] for k in ("src_ip", "vlan_zone", "dst_ip", "dst_port")}},
                    detector="ml_adaptive_device",
                    mitre_id=a["mitre_id"],
                    score=a["score"],
                    summary=a["summary"],
                    evidence=a["evidence"],
                )
                for a in self.adaptive.observe(f)
            ]
        except Exception:  # noqa: BLE001 - a model error must not end detection, nor switch the model off
            errors = self.adaptive.counts["errors"] = self.adaptive.counts["errors"] + 1
            if errors <= 10 or errors % 1000 == 0:
                LOGGER.exception("The adaptive model could not use an event (%d so far)", errors)
            return []

    def _ml_vector(self, f: dict[str, Any]) -> list[float] | None:
        raw_vec = f["ml_features"]
        try:
            if (
                isinstance(raw_vec, Sequence)
                and not isinstance(raw_vec, (str, bytes, bytearray))
                and len(raw_vec) == 16
            ):
                vec = [float(x) for x in raw_vec]
                return vec if all(math.isfinite(v) for v in vec) else None
            return self._build_default_ml_vector(f)
        except (ValueError, TypeError, KeyError):
            return None

    def process_event(self, event: dict[str, Any]) -> list[Finding]:
        """Evaluate a single EVE or karamazov-dpid telemetry event across all detectors."""
        if not isinstance(event, dict):
            return []
        f = self._extract_fields(event)
        pipeline = (
            ("threat_intel_domain", self._detect_threat_intel_domain),
            ("c2_beacon", self._detect_c2_beacon),
            ("dga_dns_tunnel", self._detect_dga_dns_tunnel),
            ("nrd_nod", self._detect_nrd_nod),
            ("ja4_anomaly", self._detect_ja4_anomaly),
            ("ech_tls_downgrade", self._detect_ech_tls_downgrade),
            ("port_proto_mismatch", self._detect_port_proto_mismatch),
            ("lateral_recon", self._detect_lateral_recon),
            ("exfil_asymmetry", self._detect_exfil_asymmetry),
            ("rogue_doh_dot", self._detect_rogue_doh_dot),
            ("ai_agent_recon", self._detect_ai_agent_recon),
            ("deception_canary", self._detect_deception_canary),
            ("ml_zeroday_flow", self._detect_ml_fusion),
        )
        # A disabled group is skipped entirely, so it neither alerts nor keeps tracking state.
        candidates = [
            detect(f)
            for name, detect in pipeline
            if _DETECTOR_TO_GROUP.get(name) not in self.disabled_groups
        ]
        findings = [finding for finding in candidates if finding is not None]
        if self.adaptive is not None:
            findings += self._detect_adaptive(f)
        # Self-learning only ever sees flows that nothing flagged.
        if not findings and self.ml_sample_sink is not None and f.get("_ml_vector") is not None and f.get("src_ip"):
            try:
                self.ml_sample_sink(f["_ml_vector"], str(f["src_ip"]))
            except Exception:  # noqa: BLE001 - learning must never break detection
                pass
        return findings
