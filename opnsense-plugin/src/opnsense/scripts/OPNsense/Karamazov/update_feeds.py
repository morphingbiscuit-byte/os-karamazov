#!/usr/bin/env python3
"""Atomic HTTPS-only threat feed updater, validator, and rollback manager."""

from __future__ import annotations

import argparse
import base64
from bisect import bisect_right
import codecs
import contextlib
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fcntl
import hashlib
import heapq
import http.client
import io
import ipaddress
import itertools
import filecmp
import json
import logging
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any, Callable, Iterable, Iterator, Union
import urllib.error
import urllib.parse
import urllib.request
import zipfile

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
DnsResolver = Callable[[str], list[str]]
Fetcher = Callable[..., bytes]
CmdRunner = Callable[[list[str]], Any]

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import feed_guard  # noqa: E402
import isolate  # noqa: E402

LOGGER = logging.getLogger("karamazov-feeds")

DEFAULT_MANIFEST_PATH = Path(__file__).resolve().with_name("feeds_manifest.json")
DEFAULT_FEEDS_DIR = Path("/var/db/karamazov/feeds")
# clamd's own DatabaseDirectory (see karamazov-clamd.conf): extra signatures only count if clamd
# reads them, and it picks up changes there on its periodic self-check.
DEFAULT_CLAMAV_DIR = Path("/var/db/clamav")
DEFAULT_STAGING_ROOT = Path("/var/db/karamazov/staging")
DEFAULT_SURICATA_RULES_DIR = Path("/usr/local/etc/suricata/rules.d")
# Rulesets installed by the OPNsense IDS (Services > Intrusion Detection > Download).
DEFAULT_OPNSENSE_RULES_DIR = Path("/usr/local/etc/suricata/opnsense.rules")
DEFAULT_SURICATA_CONF = Path("/usr/local/etc/suricata/suricata.yaml")
DEFAULT_PROTECTED_NETS_PATH = Path("/usr/local/etc/karamazov/protected-nets.conf")
DEFAULT_CUSTOM_YARA_PATH = Path("/usr/local/etc/karamazov/custom.yar")
DEFAULT_BASE_YARA_PATH = Path("/usr/local/share/karamazov/yara/karamazov-malware.yar")
DEFAULT_CA_BUNDLE = Path("/usr/local/share/certs/ca-root-nss.crt")

DEFAULT_TIMEOUT_SEC = 20.0
MAX_DOWNLOAD_SEC = 600.0
MAX_ADDRESSES_TRIED = 4
DEFAULT_MAX_FEED_BYTES = 32 * 1024 * 1024
MAX_ALLOWED_FEED_BYTES = 128 * 1024 * 1024
MAX_REDIRECTS = 3
DOWNLOAD_CHUNK_BYTES = 65536
MAX_ARCHIVE_MEMBERS = 256
MAX_ARCHIVE_MEMBER_BYTES = 48 * 1024 * 1024  # ET Open emerging-all.rules is about 40 MiB
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_RATIO = 100

_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}\Z")
_TARGET_TOKEN_RE = re.compile(r"^[0-9a-fA-F.:/]{2,49}\Z")
_CIDR_TOKEN_RE = re.compile(r"^[0-9a-fA-F.:/]+\Z")
_SPAMHAUS_SBL_RE = re.compile(r";\s*SBL\d+\s*\Z", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}\Z)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,63}|[xX][nN]--[a-zA-Z0-9-]{1,58}[a-zA-Z0-9])\Z"
)
_SURI_ACTION_RE = re.compile(
    r"^(alert|drop|reject|pass)\s+(tcp|udp|icmp|icmpv4|icmpv6|ip|ip4|ipv4|ip6|ipv6|sctp|http|http1|http2|tls|ssl|dns|mdns|doh2"
    r"|quic|smb|dcerpc|ssh|smtp|ftp|ftp-data|imap|pop3|ldap|krb5|snmp|sip|rfb|rdp|vnc|telnet|tftp|nfs|ntp|dhcp|ike|mqtt"
    r"|websocket|pgsql|modbus|dnp3|enip|bittorrent-dht|tcp-pkt|tcp-stream|pkthdr)\s+"
)
_SURI_HEADER_RE = re.compile(r"^[a-z]{4,10}\s+[a-z0-9_-]{2,20}\s+\S.*\(.*\)\Z")  # a rule, if perhaps of a newer Suricata
# What narrows a rule down: without it, a rule from any to any is about all traffic.
_SURI_NARROW_RE = re.compile(r"\b(?:(?:content|pcre|ja3[a-z.]*|ja4[a-z.]*|app-layer-[a-z]+|byte_test|[a-z0-9_]+\.[a-z0-9_.]+)\s*[:;]"
                             r"|(?:flowbits|xbits)\s*:\s*isset\s*,)")
_SURI_BYPASS_RE = re.compile(r"\bbypass\s*;", re.IGNORECASE)
_SURI_SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
_SURI_FORBIDDEN_KW_RE = re.compile(r"\b(?:lua|luajit|dataset|datarep)\s*:", re.IGNORECASE)
_YARA_IMPORT_RE = re.compile(r'^\s*import\s+"([A-Za-z0-9_.-]+)"\s*$')
_CLAMAV_HDB_RE = re.compile(r"^[a-fA-F0-9]{32,64}:(?:\d+|\*):[A-Za-z0-9._:/-]+(?::\d+)?\Z")
_CLAMAV_NDB_RE = re.compile(r"^[A-Za-z0-9._:/-]+:\d+:(?:\*|\d+):[a-fA-F0-9*()\[\]{}?-]+(?::\d+:\d+)?\Z")
_HTML_SNIFF_RE = re.compile(
    r"^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b|<title\b)",
    re.IGNORECASE,
)

# Immutable nets that can never be banned or contacted as feed origins.
IMMUTABLE_PROTECTED_NETS: frozenset[IPNetwork] = frozenset(
    (
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("169.254.0.0/16"),  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("::/128"),
        ipaddress.ip_network("224.0.0.0/4"),  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
        ipaddress.ip_network("ff00::/8"),
        ipaddress.ip_network("255.255.255.255/32"),
    )
)

# RFC 1918 / ULA / CGNAT ranges excluded from automated blocklists and SSRF origins.
PRIVATE_INTERNAL_NETS: frozenset[IPNetwork] = frozenset(
    (
        ipaddress.ip_network("10.0.0.0/8"),  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
        ipaddress.ip_network("172.16.0.0/12"),  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
        ipaddress.ip_network("192.168.0.0/16"),  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
        ipaddress.ip_network("100.64.0.0/10"),  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
        ipaddress.ip_network("fc00::/7"),
    )
)

# IPv6 transition/special/site-local infrastructure prefixes blocked against SSRF and bans.
_SSRF_TRANSITION_NETS: frozenset[IPNetwork] = frozenset(
    (
        ipaddress.ip_network("64:ff9b::/96"),
        ipaddress.ip_network("2002::/16"),
        ipaddress.ip_network("100::/64"),
        ipaddress.ip_network("fec0::/10"),
    )
)

# Documentation ranges allowed in unit-test blocklist fixtures unless configured as protected.
_DOC_TEST_NETS: frozenset[IPNetwork] = frozenset(
    (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    )
)

_V4_MAPPED_V6_NET = ipaddress.ip_network("::ffff:0.0.0.0/96")
_FORBIDDEN_HOSTNAMES = frozenset({"localhost", "localhost.localdomain"})
_FORBIDDEN_SUFFIXES = (".localhost", ".local", ".internal", ".arpa")
_SENSITIVE_REDIRECT_HEADERS = frozenset(
    {"authorization", "key", "x-apikey", "x-otx-api-key", "proxy-authorization", "cookie"}
)


class FeedUpdateError(Exception):
    """Base error for feed download, security, or validation failures."""


class FeedSecurityError(FeedUpdateError):
    """Raised when URL scheme, SSRF, checksum, or signature checks fail."""


class FeedDownloadError(FeedUpdateError):
    """Raised when feed transport or size limits fail."""


class FeedValidationError(FeedUpdateError):
    """Raised when staged rules, YARA, or blocklists fail validation."""


@dataclass
class FeedUpdateResult:
    ok: bool
    updated_feeds: int = 0
    failed_feeds: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    stripped_protected_cidrs: int = 0
    guarded_domains: int = 0
    rolled_back: bool = False
    reloaded_suricata: bool = False
    rebuilt: bool = False  # the lists in use were written, be it from kept copies
    metadata: dict[str, Any] = field(default_factory=dict)


SURICATA_TEST_TIMEOUT_SEC = 300.0  # it loads every rule, which takes a small box a while


def default_cmd_runner(argv: list[str], timeout_sec: float | None = None) -> subprocess.CompletedProcess[str]:
    """Execute a validated command argv list with shell=False."""
    if not isinstance(argv, list) or not argv:
        raise ValueError("argv must be a non-empty list of strings")
    return subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_sec or (SURICATA_TEST_TIMEOUT_SEC if "-T" in argv else 30.0),
        check=False,
    )


def _idna_codec(name: str) -> codecs.CodecInfo | None:
    """Host names in ASCII, for a Python without unicodedata."""
    if name != "idna":
        return None

    def encode(text: str, errors: str = "strict") -> tuple[bytes, int]:
        if any(len(label) > 63 for label in text.split(".")):
            raise UnicodeError("label too long")
        return text.encode("ascii"), len(text)

    return codecs.CodecInfo(encode, lambda data, errors="strict": (bytes(data).decode("ascii"), len(data)), name=name)


def ensure_idna() -> None:
    """socket and ssl need this codec for every host name. OpenWrt has it only with python3-codecs."""
    try:
        codecs.lookup("idna")
    except LookupError:
        codecs.register(_idna_codec)


ensure_idna()


def default_dns_resolver(hostname: str, port: int = 443) -> list[str]:
    """Resolve hostname to a deduplicated list of IP address strings."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            ip_str = sockaddr[0]
            if "%" in ip_str:
                continue
            if ip_str not in ips:
                ips.append(ip_str)
    return ips


def _unwrap_v4_mapped(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_ssrf_blocked_ip(raw_ip: str, *, allow_local_test: bool = False) -> bool:
    """Return True if raw_ip targets loopback, link-local, private, or reserved space."""
    if allow_local_test:
        return False
    if not isinstance(raw_ip, str) or "%" in raw_ip:
        return True
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return True

    unwrapped = _unwrap_v4_mapped(addr)
    net = ipaddress.ip_network(f"{unwrapped}/{unwrapped.max_prefixlen}", strict=False)
    if any(net.overlaps(base) for base in IMMUTABLE_PROTECTED_NETS):
        return True
    if any(net.overlaps(priv) for priv in PRIVATE_INTERNAL_NETS):
        return True
    if any(net.overlaps(tr) for tr in _SSRF_TRANSITION_NETS):
        return True
    if any(net.overlaps(doc) for doc in _DOC_TEST_NETS):
        return False
    return bool(
        unwrapped.is_loopback
        or unwrapped.is_private
        or unwrapped.is_link_local
        or getattr(unwrapped, "is_site_local", False)
        or unwrapped.is_multicast
        or unwrapped.is_reserved
        or unwrapped.is_unspecified
    )


def resolve_and_validate_feed_url(
    url: str,
    *,
    dns_resolver: DnsResolver | None = None,
    allow_local_test: bool = False,
) -> tuple[urllib.parse.ParseResult, list[str]]:
    """Validate HTTPS-only URL, reject IPv6 scope IDs & SSRF hosts, and return resolved IPs."""
    if not isinstance(url, str) or not url:
        raise FeedSecurityError("Feed URL must be a non-empty string")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise FeedSecurityError("Feed URL contains whitespace or control characters")

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        raise FeedSecurityError(f"Only HTTPS feed URLs are allowed, got scheme {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise FeedSecurityError("Feed URL must not embed credentials")

    unquoted_netloc = urllib.parse.unquote(parsed.netloc)
    raw_host = parsed.hostname or ""
    unquoted_host = urllib.parse.unquote(raw_host)
    if "%" in unquoted_netloc or "%" in unquoted_host or "%" in raw_host:
        raise FeedSecurityError("IPv6 scope/zone ID is forbidden in feed URL")

    hostname = unquoted_host.strip().lower().rstrip(".")
    if not hostname:
        raise FeedSecurityError("Feed URL missing hostname")
    if not allow_local_test:
        if hostname in _FORBIDDEN_HOSTNAMES or any(hostname.endswith(sfx) for sfx in _FORBIDDEN_SUFFIXES):
            raise FeedSecurityError(f"Disallowed local/internal hostname: {hostname}")

    try:
        port = parsed.port
    except ValueError as exc:
        raise FeedSecurityError(f"Invalid port in URL: {url}") from exc
    if port is not None and port != 443 and not allow_local_test:
        raise FeedSecurityError(f"Only standard HTTPS port 443 is allowed, got {port}")

    # Direct IP literal check before DNS resolution
    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        if is_ssrf_blocked_ip(hostname, allow_local_test=allow_local_test):
            raise FeedSecurityError(f"Blocked SSRF/private IP literal host: {hostname}")
        return parsed, [hostname]

    if allow_local_test and dns_resolver is None:
        return parsed, [hostname]

    resolver = dns_resolver or default_dns_resolver
    try:
        resolved_ips = resolver(hostname)
    except OSError as exc:
        raise FeedDownloadError(f"DNS resolution failed for {hostname}: {exc}") from exc

    if not resolved_ips:
        raise FeedDownloadError(f"No IP addresses resolved for {hostname}")
    for ip_str in resolved_ips:
        if is_ssrf_blocked_ip(ip_str, allow_local_test=allow_local_test):
            raise FeedSecurityError(
                f"Hostname {hostname} resolved to blocked SSRF/private IP {ip_str}"
            )
    return parsed, list(resolved_ips)


def validate_feed_url(
    url: str,
    *,
    dns_resolver: DnsResolver | None = None,
    allow_local_test: bool = False,
) -> urllib.parse.ParseResult:
    """Enforce HTTPS-only URLs and reject SSRF/private/metadata destinations."""
    parsed, _ = resolve_and_validate_feed_url(
        url,
        dns_resolver=dns_resolver,
        allow_local_test=allow_local_test,
    )
    return parsed


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting TCP to a pre-validated IP while preserving TLS SNI."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ips: dict[str, list[str]],
        **kwargs: Any,
    ) -> None:
        super().__init__(host, port=port, **kwargs)
        self._pinned_ips = pinned_ips

    def connect(self) -> None:
        clean_host = urllib.parse.unquote(self.host).strip("[]").lower().rstrip(".")
        addresses = self._pinned_ips.get(clean_host)
        if not addresses:
            raise FeedSecurityError(f"No pinned IP recorded for host {self.host!r}")
        for tried, address in enumerate(addresses[:MAX_ADDRESSES_TRIED], 1):
            try:
                raw_sock = socket.create_connection((address, self.port), self.timeout, self.source_address)
                break
            except OSError:
                if tried == min(len(addresses), MAX_ADDRESSES_TRIED):
                    raise
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPSHandler building _PinnedHTTPSConnection instances to prevent DNS rebinding."""

    def __init__(self, *, context: ssl.SSLContext, pinned_ips: dict[str, list[str]]) -> None:
        super().__init__(context=context)
        self._pinned_ips = pinned_ips

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(
            lambda host, **kw: _PinnedHTTPSConnection(
                host,
                pinned_ips=self._pinned_ips,
                **kw,
            ),
            req,
            context=self._context,
        )


def _strip_sensitive_headers(req: urllib.request.Request) -> None:
    for hdr_map in (req.headers, req.unredirected_hdrs):
        for key in list(hdr_map.keys()):
            if key.lower() in _SENSITIVE_REDIRECT_HEADERS:
                del hdr_map[key]


class _SSRFGuardedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler enforcing HTTPS-only, SSRF checks, IP pinning, and auth stripping."""

    def __init__(
        self,
        *,
        dns_resolver: DnsResolver | None = None,
        allow_local_test: bool = False,
        max_redirects: int = MAX_REDIRECTS,
        pinned_ips: dict[str, list[str]] | None = None,
    ) -> None:
        super().__init__()
        self._dns_resolver = dns_resolver
        self._allow_local_test = allow_local_test
        self._max_redirects = max_redirects
        self._pinned_ips = pinned_ips if pinned_ips is not None else {}
        self._redirect_count = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        if fp is not None:
            fp.close()  # nobody needs its body, and the library would read all of it, however long it is
        self._redirect_count += 1
        if self._redirect_count > self._max_redirects:
            raise FeedSecurityError(f"Exceeded max redirect depth ({self._max_redirects})")

        parsed_new, resolved_ips = resolve_and_validate_feed_url(
            newurl,
            dns_resolver=self._dns_resolver,
            allow_local_test=self._allow_local_test,
        )
        new_host = (parsed_new.hostname or "").strip().lower().rstrip(".")
        if resolved_ips and new_host:
            self._pinned_ips[new_host] = resolved_ips

        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None

        old_parsed = urllib.parse.urlparse(req.full_url)
        old_host = (old_parsed.hostname or "").strip().lower().rstrip(".")
        old_port = old_parsed.port or 443
        new_port = parsed_new.port or 443
        if (new_host, new_port) != (old_host, old_port):
            _strip_sensitive_headers(new_req)

        return new_req


def _build_ssl_context(ca_bundle: Path | None) -> ssl.SSLContext:
    if ca_bundle is not None and ca_bundle.is_file():
        return ssl.create_default_context(cafile=str(ca_bundle))
    return ssl.create_default_context()


def default_https_fetcher(
    url: str,
    max_bytes: int,
    *,
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    ca_bundle: Path | None = DEFAULT_CA_BUNDLE,
    dns_resolver: DnsResolver | None = None,
    allow_local_test: bool = False,
    headers: dict[str, str] | None = None,
) -> bytes:
    """Download an HTTPS resource with DNS-pinned TLS, SSRF redirect checks, and byte cap."""
    parsed, resolved_ips = resolve_and_validate_feed_url(
        url,
        dns_resolver=dns_resolver,
        allow_local_test=allow_local_test,
    )
    pinned_ips: dict[str, list[str]] = {}
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if hostname and resolved_ips:
        pinned_ips[hostname] = resolved_ips

    ctx = _build_ssl_context(ca_bundle)
    if allow_local_test:
        https_handler: urllib.request.HTTPSHandler = urllib.request.HTTPSHandler(context=ctx)
    else:
        https_handler = _PinnedHTTPSHandler(context=ctx, pinned_ips=pinned_ips)

    redirect_handler = _SSRFGuardedRedirectHandler(
        dns_resolver=dns_resolver,
        allow_local_test=allow_local_test,
        max_redirects=MAX_REDIRECTS,
        pinned_ips=pinned_ips,
    )
    opener = urllib.request.build_opener(https_handler, redirect_handler)

    req_headers = {"User-Agent": "os-karamazov-feed-updater/1.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")

    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            content_len = resp.headers.get("Content-Length")
            if content_len is not None:
                try:
                    if int(content_len) > max_bytes:
                        raise FeedDownloadError(
                            f"Content-Length {content_len} exceeds max_bytes {max_bytes} for {url}"
                        )
                except ValueError:
                    pass

            buf = bytearray()
            # The socket timeout restarts with every byte, so a server that trickles needs this too.
            give_up_at = time.monotonic() + MAX_DOWNLOAD_SEC
            while True:
                if time.monotonic() > give_up_at:
                    raise FeedDownloadError(f"Download took longer than {MAX_DOWNLOAD_SEC:.0f} s for {url}")
                chunk = resp.read1(DOWNLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                if len(buf) + len(chunk) > max_bytes:
                    raise FeedDownloadError(
                        f"Downloaded payload exceeds max_bytes ({max_bytes}) for {url}"
                    )
                buf.extend(chunk)
            missing = getattr(resp, "length", None)
            if isinstance(missing, int) and missing > 0:
                raise FeedDownloadError(f"The download stopped {missing} bytes early for {url}")
            return bytes(buf)
    except FeedUpdateError:
        raise
    except urllib.error.URLError as exc:
        raise FeedDownloadError(f"HTTPS download failed for {url}: {exc}") from exc
    except (OSError, http.client.HTTPException) as exc:
        raise FeedDownloadError(f"Network error downloading {url}: {exc}") from exc


def load_protected_nets(
    path: str | os.PathLike[str] = DEFAULT_PROTECTED_NETS_PATH,
) -> frozenset[IPNetwork]:
    """Load site-specific protected CIDRs from configuration file."""
    conf_path = Path(path)
    if not conf_path.is_file():
        return frozenset()

    loaded: list[IPNetwork] = []
    with conf_path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped:
                continue
            if not _TARGET_TOKEN_RE.match(stripped):
                raise ValueError(
                    f"Invalid protected network token at {conf_path}:{line_no}: {stripped!r}"
                )
            loaded.append(ipaddress.ip_network(stripped, strict=False))
    return frozenset(loaded)


def _protected_test(protected_nets: Iterable[IPNetwork]) -> Callable[[IPNetwork], bool]:
    """A test whether a network overlaps a protected one. Joined ranges and a binary search: lists are long."""
    spans: dict[int, list[list[int]]] = {4: [], 6: []}
    everything = {*IMMUTABLE_PROTECTED_NETS, *PRIVATE_INTERNAL_NETS, *_SSRF_TRANSITION_NETS, _V4_MAPPED_V6_NET, *protected_nets}
    for net in sorted(everything, key=lambda n: (n.version, int(n.network_address))):
        first, last, have = int(net.network_address), int(net.broadcast_address), spans[net.version]
        if have and first <= have[-1][1]:
            have[-1][1] = max(last, have[-1][1])
        else:
            have.append([first, last])
    starts = {version: [first for first, _ in have] for version, have in spans.items()}

    def overlaps(net: IPNetwork) -> bool:
        at = bisect_right(starts[net.version], int(net.broadcast_address)) - 1
        return at >= 0 and spans[net.version][at][1] >= int(net.network_address)

    return overlaps


def _check_not_html_or_empty(text: str, label: str) -> None:
    if not text.strip():
        raise FeedValidationError(f"{label} payload is empty")
    if _HTML_SNIFF_RE.match(text):
        raise FeedValidationError(f"{label} payload appears to be an HTML error page")


def _extract_cidr_candidate(line: str, fmt: str) -> str:
    # Strip '#' comments and Spamhaus '; SBL<id>' tags while preserving injection semicolons.
    cleaned = line.split("#", 1)[0]
    cleaned = _SPAMHAUS_SBL_RE.sub("", cleaned).strip()
    if not cleaned:
        return ""
    if fmt == "dshield_tsv" and "\t" in cleaned:
        parts = [p.strip() for p in cleaned.split("\t")]
        if parts[0].lower() == "start":  # the heading of the table
            return ""
        if len(parts) >= 3 and parts[2].isdigit():
            return f"{parts[0]}/{parts[2]}"
    return cleaned


def parse_and_filter_ip_blocklist(
    raw_text: str,
    protected_nets: Iterable[IPNetwork] = (),
    *,
    fmt: str = "cidr_txt",
) -> tuple[list[str], int]:
    """Parse IPv4/IPv6 CIDRs, reject corrupt/HTML feeds, and strip protected overlaps."""
    _check_not_html_or_empty(raw_text, "IP blocklist")
    is_protected = _protected_test(protected_nets)
    accepted: list[str] = []
    seen: set[str] = set()
    stripped_count = 0

    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("<"):
            raise FeedValidationError(f"HTML/XML tag detected in IP feed at line {line_no}")

        candidate = _extract_cidr_candidate(raw_line, fmt)
        if not candidate:
            continue
        if not _CIDR_TOKEN_RE.match(candidate):
            raise FeedValidationError(
                f"Invalid characters in IP blocklist line {line_no}: {candidate!r}"
            )
        try:
            net = ipaddress.ip_network(candidate, strict=False)
        except ValueError as exc:
            raise FeedValidationError(
                f"Malformed IP/CIDR at line {line_no}: {candidate!r}"
            ) from exc

        if (net.version == 4 and net.prefixlen < 8) or (net.version == 6 and net.prefixlen < 32):
            stripped_count += 1
            continue

        if is_protected(net):
            stripped_count += 1
            continue

        cidr_str = str(net)
        if cidr_str not in seen:
            seen.add(cidr_str)
            accepted.append(cidr_str)

    return accepted, stripped_count


def _strip_quoted_segments(rule: str) -> str:
    """Return rule text with quoted string literals blanked for safe keyword checks."""
    out: list[str] = []
    in_quotes = False
    escaped = False
    for ch in rule:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            out.append(" ")
            continue
        if not in_quotes:
            out.append(ch)
    return "".join(out)


def validate_suricata_rule_syntax(raw_rules: str, *, skip_unknown: bool = False) -> list[str]:
    """Perform static structural and keyword-safety validation on Suricata rule lines.

    `skip_unknown` leaves out rules of an unknown action or protocol: one of them must not cost a feed all others.
    """
    _check_not_html_or_empty(raw_rules, "Suricata rules")
    valid_lines: list[str] = []
    unknown = 0

    for line_no, raw_line in enumerate(raw_rules.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("<"):
            raise FeedValidationError(f"HTML tag in Suricata rules at line {line_no}")
        if not _SURI_ACTION_RE.match(line):
            if skip_unknown and _SURI_HEADER_RE.match(line):
                unknown += 1
                continue
            raise FeedValidationError(f"Invalid Suricata rule header at line {line_no}")
        if "(" not in line or not line.endswith(")"):
            raise FeedValidationError(f"Malformed Suricata options block at line {line_no}")

        in_quotes = False
        escaped = False
        depth = 0
        for ch in line:
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_quotes:
                escaped = True
                continue
            if ch == '"':
                in_quotes = not in_quotes
                continue
            if not in_quotes:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth < 0:
                        raise FeedValidationError(f"Unbalanced ')' in Suricata rule line {line_no}")
        if in_quotes or depth != 0:
            raise FeedValidationError(f"Unclosed quote or paren in Suricata rule line {line_no}")

        unquoted = _strip_quoted_segments(line)
        forbidden = _SURI_FORBIDDEN_KW_RE.search(unquoted)
        if forbidden:
            raise FeedValidationError(
                f"Forbidden Suricata rule keyword {forbidden.group(0)!r} at line {line_no}"
            )
        if not _SURI_SID_RE.search(unquoted):
            raise FeedValidationError(f"Missing sid in Suricata rule line {line_no}")
        valid_lines.append(line)

    if unknown:
        LOGGER.warning("Left out %d Suricata rules with an unknown action or protocol", unknown)
    if not valid_lines:
        raise FeedValidationError("Suricata rule feed contained zero active rules")
    return valid_lines


def drop_pass_rules(rules: list[str], feed_id: str) -> list[str]:
    """What only the owner's own rules may do, not those of a feed: switch other rules off for some traffic
    (pass, bypass), or cut every connection (drop and reject from any to any without a condition)."""
    def harmful(rule: str) -> bool:
        if rule.startswith("pass"):
            return True
        head, _, options = _strip_quoted_segments(rule).partition("(")
        if _SURI_BYPASS_RE.search(options):
            return True
        words = head.split()
        return (words[0] in ("drop", "reject") and [w for w in words[2:] if w not in ("->", "<>")] == ["any"] * 4
                and not _SURI_NARROW_RE.search(options))

    kept = [rule for rule in rules if not harmful(rule)]
    if len(kept) < len(rules):
        LOGGER.warning("Feed %s: left out %d rules that would switch others off or cut everything", feed_id, len(rules) - len(kept))
    if not kept:
        raise FeedValidationError("Suricata rule feed contained only pass rules")
    return kept


def _lex_yara_source(raw_yara: str) -> tuple[str, int, int]:
    """Lex YARA source in O(N), stripping comments and counting braces outside literals."""
    out: list[str] = []
    opens = 0
    closes = 0
    n = len(raw_yara)
    i = 0
    in_line_comment = False
    in_block_comment = False
    in_string = False
    in_regex = False
    escaped = False
    last_non_ws = ""
    last_token = ""
    cur_word = ""

    while i < n:
        ch = raw_yara[i]
        nxt = raw_yara[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
                if cur_word:
                    last_token = cur_word.lower()
                    cur_word = ""
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            if ch == "\n":
                out.append("\n")
            i += 1
            continue
        if in_string:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
                last_non_ws = '"'
                last_token = '"'
                cur_word = ""
            i += 1
            continue
        if in_regex:
            if ch in ("\n", "\r"):
                raise FeedValidationError("Unterminated or multiline regex literal in YARA rules")
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "/":
                in_regex = False
                last_non_ws = "/"
                last_token = "/"
                cur_word = ""
            i += 1
            continue

        if ch == "/" and nxt == "/":
            if cur_word:
                last_token = cur_word.lower()
                cur_word = ""
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            if cur_word:
                last_token = cur_word.lower()
                cur_word = ""
            in_block_comment = True
            i += 2
            continue
        if ch == '"':
            if cur_word:
                last_token = cur_word.lower()
                cur_word = ""
            if last_token == "include":  # yarac would open any local file
                raise FeedValidationError("YARA include is not allowed")
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/":
            is_regex_start = (
                last_non_ws in ("", "=", "(", ",", ":")
                or (cur_word == "" and last_token == "matches")
                or cur_word.lower() == "matches"
            )
            if is_regex_start:
                in_regex = True
                out.append(ch)
                i += 1
                continue
            if cur_word:
                last_token = cur_word.lower()
                cur_word = ""
            last_non_ws = "/"
            last_token = "/"
            out.append(ch)
            i += 1
            continue

        if ch == "{":
            opens += 1
        elif ch == "}":
            closes += 1

        out.append(ch)
        if ch.isspace():
            if cur_word:
                last_token = cur_word.lower()
                cur_word = ""
        elif ch.isalnum() or ch in ("_", "$"):
            cur_word += ch
            last_non_ws = ch
        else:
            cur_word = ""
            last_token = ch
            last_non_ws = ch
        i += 1

    if in_block_comment:
        raise FeedValidationError("Unterminated block comment in YARA rules")
    if in_string:
        raise FeedValidationError("Unterminated string literal in YARA rules")
    if in_regex:
        raise FeedValidationError("Unterminated regex literal in YARA rules")

    return "".join(out), opens, closes


def strip_yara_comments(raw_yara: str) -> str:
    """Strip // and /* */ comments outside string/regex literals in O(N) time."""
    stripped, _, _ = _lex_yara_source(raw_yara)
    return stripped


def validate_yara_source_syntax(raw_yara: str) -> str:
    """Validate YARA rule text is non-empty, non-HTML, and brace-balanced outside literals."""
    _check_not_html_or_empty(raw_yara, "YARA rules")
    stripped, opens, closes = _lex_yara_source(raw_yara)
    if "rule " not in stripped or "condition:" not in stripped:
        raise FeedValidationError("YARA feed does not contain valid rule blocks")
    if opens == 0 or opens != closes:
        raise FeedValidationError("Unbalanced braces in YARA rule feed")
    return raw_yara


def hoist_yara_imports(yara_blocks: Iterable[str]) -> str:
    """Deduplicate and hoist YARA import directives above all rule definitions."""
    seen_imports: list[str] = []
    body_blocks: list[str] = []
    for block in yara_blocks:
        kept_lines: list[str] = []
        for line in block.split("\n"):  # splitlines() would end a comment where yarac does not
            m = _YARA_IMPORT_RE.match(line)
            if m:
                imp_stmt = f'import "{m.group(1)}"'
                if imp_stmt not in seen_imports:
                    seen_imports.append(imp_stmt)
            else:
                kept_lines.append(line)
        body_text = "\n".join(kept_lines).strip()
        if body_text:
            body_blocks.append(body_text)

    parts: list[str] = []
    if seen_imports:
        parts.append("\n".join(seen_imports))
    parts.extend(body_blocks)
    return "\n\n".join(parts) + "\n"


def parse_sha256_hashes(raw_text: str, fmt: str = "sha256_txt") -> list[str]:
    """Extract normalized lowercase SHA-256 digests from a hash feed."""
    _check_not_html_or_empty(raw_text, "SHA-256 hash feed")
    hashes: list[str] = []
    seen: set[str] = set()
    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        if fmt == "csv":
            # MalwareBazaar CSV: quoted columns, first_seen first; take the first SHA-256 cell.
            cells = [c.strip() for c in next(csv.reader([line], skipinitialspace=True), [])]
            token = next((c for c in cells if _SHA256_HEX_RE.match(c)), "")
        else:
            token = line.split()[0].split(",")[0].strip()
        if _SHA256_HEX_RE.match(token) and token not in seen:
            seen.add(token)
            hashes.append(token)
    return hashes


def has_content(text: str) -> bool:
    """Whether a list has more than comments and empty lines."""
    return any(line.strip() and not line.lstrip().startswith(("#", ";", "//")) for line in io.StringIO(text))


# The same line ends as str.splitlines(), found one at a time: a list of all lines costs more memory than the result.
_LINE_RE = re.compile("[^\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]+")


_HOSTS_FILE_ADDRESSES = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1"})


def _url_host(url: str) -> str:
    try:
        return (urllib.parse.urlparse(url).hostname or "").strip().lower().rstrip(".")
    except ValueError:  # such as http://[bad/
        return ""


def parse_domain_list(raw_text: str) -> list[str]:
    """Extract validated domain names from domain feeds."""
    _check_not_html_or_empty(raw_text, "Domain blocklist")
    domains: list[str] = []
    seen: set[str] = set()
    for found in _LINE_RE.finditer(raw_text):
        raw_line = found.group()
        line = raw_line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        words = line.replace(",", " ").split()
        if not words:
            continue
        # A line of a hosts file starts with the address that the name is sent to.
        candidate = words[1] if len(words) > 1 and words[0] in _HOSTS_FILE_ADDRESSES else words[0]
        if candidate.startswith(("http://", "https://")):
            candidate = _url_host(candidate)
        if _DOMAIN_RE.match(candidate) and candidate not in seen:
            seen.add(candidate)
            domains.append(candidate)
    return domains


def parse_phishtank_csv(raw_text: str) -> list[str]:
    """Extract validated hostnames from PhishTank CSV (header 'url' or column 1)."""
    _check_not_html_or_empty(raw_text, "PhishTank CSV")
    reader = csv.reader(io.StringIO(raw_text))
    url_idx = 1
    domains: list[str] = []
    seen: set[str] = set()

    for row_idx, row in enumerate(reader):
        if not row:
            continue
        if row_idx == 0 and any(col.strip().lower() == "url" for col in row):
            url_idx = next(i for i, col in enumerate(row) if col.strip().lower() == "url")
            continue
        if url_idx >= len(row):
            continue
        raw_url = row[url_idx].strip()
        host = _url_host(raw_url)
        if _DOMAIN_RE.match(host) and host not in seen:
            seen.add(host)
            domains.append(host)
    return domains


def _classify_ioc_value(
    ioc_type: str,
    val: str,
    ips: list[str],
    domains: list[str],
    hashes: list[str],
) -> None:
    t = ioc_type.strip().lower()
    v = val.strip()
    if not v:
        return
    if t in {"ipv4", "ipv6", "cidr", "ip"}:
        if not _CIDR_TOKEN_RE.match(v):  # such as fe80::1%eth0
            return
        try:
            ipaddress.ip_network(v, strict=False)
        except ValueError:  # one odd entry, such as an address with a port, does not spoil the rest
            return
        ips.append(v)
    elif t in {"domain", "hostname"}:
        host = v.lower().rstrip(".")
        if _DOMAIN_RE.match(host):
            domains.append(host)
    elif t in {"filehash-sha256", "sha256"}:
        digest = v.lower()
        if _SHA256_HEX_RE.match(digest):
            hashes.append(digest)


def parse_otx_json(raw_text: str) -> tuple[list[str], list[str], list[str]]:
    """Extract IP/domain/SHA-256 IOCs from AlienVault OTX subscribed pulses JSON."""
    _check_not_html_or_empty(raw_text, "AlienVault OTX JSON")
    try:
        data = json.loads(raw_text)
    except (ValueError, RecursionError) as exc:
        raise FeedValidationError(f"Invalid OTX JSON payload: {exc}") from exc
    if not isinstance(data, dict):
        raise FeedValidationError("OTX payload must be a JSON object")

    pulses = data.get("results") or data.get("pulses") or []
    if not isinstance(pulses, list):
        raise FeedValidationError("OTX payload 'results' must be a list")

    ips: list[str] = []
    domains: list[str] = []
    hashes: list[str] = []
    for pulse in pulses:
        if not isinstance(pulse, dict):
            continue
        indicators = pulse.get("indicators") or []
        if not isinstance(indicators, list):
            continue
        for ind in indicators:
            if isinstance(ind, dict):
                _classify_ioc_value(
                    str(ind.get("type", "")),
                    str(ind.get("indicator", "")),
                    ips,
                    domains,
                    hashes,
                )
    return ips, domains, hashes


def validate_clamav_payload(payload: bytes) -> list[tuple[str, bytes]]:
    """Validate a ClamAV CVD or signature lines; return (file name, bytes) per ClamAV database type.

    ClamAV chooses the parser from the extension: MD5 hashes belong in .hdb, SHA-1 and SHA-256 in
    .hsb, body signatures in .ndb. A file of SHA-256 lines named .hdb would not load.
    """
    if not payload:
        raise FeedValidationError("ClamAV signature payload is empty")
    if payload.startswith(b"ClamAV-VDB:"):
        if len(payload) < 512:
            raise FeedValidationError("ClamAV CVD payload truncated (< 512 byte header)")
        header_line = payload[:512].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if header_line.count(":") < 4:
            raise FeedValidationError("Malformed ClamAV-VDB header fields")
        return [("karamazov-daily.cvd", payload)]

    text = payload.decode("utf-8", errors="replace")
    _check_not_html_or_empty(text, "ClamAV signatures")
    groups: dict[str, list[str]] = {"karamazov-clamav.hdb": [], "karamazov-clamav.hsb": [], "karamazov-clamav.ndb": []}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _CLAMAV_HDB_RE.match(line):
            digest_len = len(line.split(":", 1)[0])
            if digest_len not in (32, 40, 64):
                raise FeedValidationError(f"ClamAV hash on line {line_no} is not MD5, SHA-1 or SHA-256")
            groups["karamazov-clamav.hdb" if digest_len == 32 else "karamazov-clamav.hsb"].append(line)
        elif _CLAMAV_NDB_RE.match(line):
            groups["karamazov-clamav.ndb"].append(line)
        else:
            raise FeedValidationError(f"Malformed ClamAV signature line {line_no}")
    out = [(name, ("\n".join(lines) + "\n").encode("utf-8")) for name, lines in groups.items() if lines]
    if not out:
        raise FeedValidationError("ClamAV signature feed contained zero active signatures")
    return out


def _validate_archive_member_name(name: str) -> None:
    if not name or "\x00" in name or "\\" in name or name.startswith("/"):
        raise FeedValidationError(f"Unsafe archive member path: {name!r}")
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        raise FeedValidationError(f"Drive-letter path forbidden in archive: {name!r}")
    parts = PurePosixPath(name).parts
    if any(part == ".." for part in parts):
        raise FeedValidationError(f"Path traversal forbidden in archive member: {name!r}")


def _read_bounded_stream(
    fh: Any,
    *,
    member_name: str,
    total_so_far: int,
    max_total_bytes: int,
    max_member_bytes: int,
    ratio_cap_bytes: int,
) -> bytes:
    buf = bytearray()
    while True:
        chunk = fh.read(DOWNLOAD_CHUNK_BYTES)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_member_bytes:
            raise FeedValidationError(
                f"Archive member {member_name!r} exceeds per-member byte cap ({max_member_bytes})"
            )
        new_total = total_so_far + len(buf) + len(chunk)
        if new_total > max_total_bytes:
            raise FeedValidationError(
                f"Archive uncompressed payload exceeds cap ({max_total_bytes})"
            )
        if new_total > ratio_cap_bytes:
            raise FeedValidationError(
                f"Archive decompression ratio exceeds {MAX_ARCHIVE_RATIO}:1 limit"
            )
        buf.extend(chunk)
    return bytes(buf)


def _extract_from_tar_gz(raw_bytes: bytes, extensions: tuple[str, ...]) -> str:
    extracted: list[str] = []
    total_uncompressed = 0
    ratio_cap = max(len(raw_bytes), 4096) * MAX_ARCHIVE_RATIO
    member_count = 0

    with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:gz") as tf:
        for member in tf:
            member_count += 1
            if member_count > MAX_ARCHIVE_MEMBERS:
                raise FeedValidationError("Tar archive exceeds max member limit")
            _validate_archive_member_name(member.name)
            if member.isdir():
                continue
            if member.issym() or member.islnk() or member.isdev() or not member.isfile():
                raise FeedValidationError(
                    f"Disallowed non-regular tar member: {member.name!r}"
                )
            if not member.name.lower().endswith(extensions):
                continue
            if member.size < 0 or member.size > MAX_ARCHIVE_MEMBER_BYTES:
                raise FeedValidationError(f"Tar member {member.name!r} exceeds size limit")
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            data = _read_bounded_stream(
                fobj,
                member_name=member.name,
                total_so_far=total_uncompressed,
                max_total_bytes=MAX_ARCHIVE_UNCOMPRESSED_BYTES,
                max_member_bytes=MAX_ARCHIVE_MEMBER_BYTES,
                ratio_cap_bytes=ratio_cap,
            )
            total_uncompressed += len(data)
            extracted.append(data.decode("utf-8", errors="replace"))
    return "\n".join(extracted)


def _extract_from_zip(raw_bytes: bytes, extensions: tuple[str, ...]) -> str:
    extracted: list[str] = []
    total_uncompressed = 0
    ratio_cap = max(len(raw_bytes), 4096) * MAX_ARCHIVE_RATIO

    with zipfile.ZipFile(io.BytesIO(raw_bytes), mode="r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_MEMBERS:
            raise FeedValidationError("ZIP archive exceeds max member limit")
        for info in infos:
            _validate_archive_member_name(info.filename)
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise FeedValidationError(f"Symlink forbidden in ZIP archive: {info.filename!r}")
            if info.is_dir():
                continue
            file_type = stat.S_IFMT(mode)
            if file_type != 0 and not stat.S_ISREG(mode):
                raise FeedValidationError(
                    f"Disallowed non-regular ZIP member: {info.filename!r}"
                )
            if not info.filename.lower().endswith(extensions):
                continue
            if info.file_size < 0 or info.file_size > MAX_ARCHIVE_MEMBER_BYTES:
                raise FeedValidationError(f"ZIP member {info.filename!r} exceeds size limit")
            with zf.open(info, mode="r") as fh:
                data = _read_bounded_stream(
                    fh,
                    member_name=info.filename,
                    total_so_far=total_uncompressed,
                    max_total_bytes=MAX_ARCHIVE_UNCOMPRESSED_BYTES,
                    max_member_bytes=MAX_ARCHIVE_MEMBER_BYTES,
                    ratio_cap_bytes=ratio_cap,
                )
            total_uncompressed += len(data)
            extracted.append(data.decode("utf-8", errors="replace"))
    return "\n".join(extracted)


def _atomic_write_bytes(target_path: Path, data: bytes, mode: int = 0o644) -> None:
    """Write data to a hidden temp file in target_path.parent and os.replace atomically."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target_path.name}.", dir=str(target_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, target_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


API_KEY_DIR = Path("/usr/local/etc/karamazov/keys")
AUTH_KEY_PLACEHOLDER = "{auth_key}"


def _load_api_key(feed: dict[str, Any]) -> str:
    """Key from the env var named by api_key_env, else from a root-only file of that name."""
    env_name = str(feed.get("api_key_env") or "").strip()
    if not env_name or not re.match(r"^[A-Z][A-Z0-9_]{1,63}\Z", env_name):
        raise FeedSecurityError(f"Feed {feed['id']} needs a valid api_key_env")
    key = os.environ.get(env_name, "").strip()
    key_file = API_KEY_DIR / env_name.lower()
    if not key and key_file.is_file() and not key_file.is_symlink():
        key = key_file.read_text(encoding="utf-8", errors="replace").strip()
    if not key:
        raise FeedSecurityError(f"Opt-in feed {feed['id']} needs {env_name} (env or {key_file})")
    if not re.match(r"^[A-Za-z0-9_\-]{8,256}\Z", key):
        raise FeedSecurityError(f"Key for {feed['id']} has unexpected characters")
    return key


def _resolve_feed_url(feed: dict[str, Any]) -> tuple[str, str]:
    """Return (url, secret). abuse.ch puts the Auth-Key in the path, so callers must redact it."""
    url = str(feed["url"])
    if AUTH_KEY_PLACEHOLDER not in url:
        return url, ""
    key = _load_api_key(feed)
    return url.replace(AUTH_KEY_PLACEHOLDER, key), key


def _build_api_auth_headers(feed: dict[str, Any]) -> dict[str, str] | None:
    if not feed.get("requires_api_key") or AUTH_KEY_PLACEHOLDER in str(feed.get("url", "")):
        return None
    return {str(feed["auth_header"]): _load_api_key(feed)}


ENFORCER_SOCKET_PATH = "/var/run/karamazov/enforcer.sock"


def notify_enforcer_feed_reload(sock_path: str = ENFORCER_SOCKET_PATH, timeout_sec: float = 150.0) -> dict[str, Any]:
    """Best-effort IPC to karamazov-enforcer (the only pfctl caller) to reload <karamazov_feed_ban>."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_sec)
            sock.connect(sock_path)
            sock.sendall(b'{"action": "reload_feed_table"}\n')
            reply = sock.recv(4096)
    except OSError as exc:
        return {"ok": False, "error": f"enforcer unreachable: {exc}"}
    try:
        parsed = json.loads(reply.decode("utf-8", errors="replace") or "{}")
    except ValueError:
        return {"ok": False, "error": "invalid enforcer reply"}
    return parsed if isinstance(parsed, dict) else {"ok": False, "error": "invalid enforcer reply"}


def _yara_rules(sources: Iterable[str]) -> int:
    return sum(len(re.findall(r"^\s*(?:(?:private|global)\s+)*rule\s", source, re.MULTILINE)) for source in sources)


class MergedList:
    """One list made of the entries of many feeds, kept in files: a router has little memory."""

    def __init__(self, directory: Path, name: str) -> None:
        self._dir = directory
        self._name = name
        self._parts: list[Path] = []

    def __bool__(self) -> bool:
        return bool(self._parts)

    def extend(self, entries: Iterable[str]) -> Path | None:
        """Take the entries of one feed over into a sorted file."""
        unique = sorted(set(entries))
        if not unique:
            return None
        part = self._dir / f"{self._name}.part{len(self._parts)}"
        with open(part, "w", encoding="utf-8") as fh:
            fh.writelines(f"{entry}\n" for entry in unique)
        self._parts.append(part)
        return part

    def write_in_turn(self, path: Path) -> int:
        """Write one entry of each feed after the other, so that a limit further on cuts all feeds alike.
        An entry of two feeds stands there twice. Returns how many different ones there are."""
        count = self.write(path)
        if len(self._parts) > 1:
            with contextlib.ExitStack() as stack, open(path, "w", encoding="utf-8") as out:
                parts = [stack.enter_context(open(part, encoding="utf-8")) for part in self._parts]
                for lines in itertools.zip_longest(*parts, fillvalue=""):
                    out.writelines(lines)
        return count

    def write(self, path: Path) -> int:
        """Write all entries once, in order; returns how many."""
        count, last = 0, ""
        with contextlib.ExitStack() as stack, open(path, "w", encoding="utf-8") as out:
            parts = [stack.enter_context(open(part, encoding="utf-8")) for part in self._parts]
            for line in heapq.merge(*parts):
                if line != last:
                    out.write(line)
                    count, last = count + 1, line
            if not count:
                out.write("\n")
        return count


# Targets whose parsed entries are merged into one list and kept per feed as a last good copy.
CACHED_TARGETS: dict[str, Callable[[MergedList, MergedList, MergedList], MergedList]] = {
    "pf_blocklist": lambda ips, _doms, _hashes: ips,
    "domain_list": lambda _ips, doms, _hashes: doms,
    "av_hashes": lambda _ips, _doms, hashes: hashes,
}
COUNTED_TARGETS = (*CACHED_TARGETS, "ioc_feed", "suricata_rules")
CLAMAV_FILES = ("karamazov-daily.cvd", "karamazov-clamav.hdb", "karamazov-clamav.hsb", "karamazov-clamav.ndb")


def _pack_iocs(found: tuple[list[str], list[str], list[str]]) -> bytes:
    return "\n".join(f"{kind} {v}" for kind, values in zip(("ip", "domain", "sha256"), found) for v in values).encode("utf-8")


def _unpack_iocs(data: bytes) -> tuple[list[str], list[str], list[str]]:
    found: tuple[list[str], list[str], list[str]] = ([], [], [])
    for line in data.decode("utf-8", errors="replace").splitlines():
        kind, _, value = line.partition(" ")
        _classify_ioc_value(kind, value, *found)
    return found


def _split_kept(target: str, entries: list[str]) -> tuple[
        list[str], list[str], list[str], list[str], list[str], list[tuple[str, bytes]]]:
    """The last good copy of one feed as addresses, domains, hashes, Suricata rules, YARA text and ClamAV files."""
    if target == "ioc_feed":
        pairs = [e.split(" ", 1) for e in entries if " " in e]
        ips, doms, hashes = ([v for k, v in pairs if k == kind] for kind in ("ip", "domain", "sha256"))
        return ips, doms, hashes, [], [], []
    if target == "clamav_db":
        parts = [e.split(" ", 1) for e in entries if " " in e]
        return [], [], [], [], [], [(n, base64.b64decode(b, validate=True)) for n, b in parts if n in CLAMAV_FILES]
    order = ("pf_blocklist", "domain_list", "av_hashes", "suricata_rules", "yara_compiled")
    ips, doms, hashes, rules, yara = (list(entries) if target == t else [] for t in order)
    return ips, doms, hashes, rules, yara, []


CUSTOM_YARA_MARK = "custom-yara.sha256"  # the user's rules that the compiled ones were made from
ROLLED_BACK = "rolled back "


class FeedUpdater:
    """Stage, verify, atomically swap, and rollback Karamazov NGFW threat feeds."""

    def __init__(
        self,
        *,
        manifest_path: str | os.PathLike[str] = DEFAULT_MANIFEST_PATH,
        feeds_dir: str | os.PathLike[str] = DEFAULT_FEEDS_DIR,
        clamav_dir: str | os.PathLike[str] = DEFAULT_CLAMAV_DIR,
        staging_root: str | os.PathLike[str] = DEFAULT_STAGING_ROOT,
        suricata_rules_dir: str | os.PathLike[str] = DEFAULT_SURICATA_RULES_DIR,
        suricata_conf_path: str | os.PathLike[str] = DEFAULT_SURICATA_CONF,
        protected_nets_path: str | os.PathLike[str] = DEFAULT_PROTECTED_NETS_PATH,
        custom_yara_path: str | os.PathLike[str] | None = DEFAULT_CUSTOM_YARA_PATH,
        base_yara_path: str | os.PathLike[str] | None = DEFAULT_BASE_YARA_PATH,
        ca_bundle: str | os.PathLike[str] = DEFAULT_CA_BUNDLE,
        fetcher: Fetcher | None = None,
        cmd_runner: CmdRunner | None = None,
        dns_resolver: DnsResolver | None = None,
        enforcer_notifier: Callable[[], dict[str, Any]] | None = None,
        opnsense_rules_dir: str | os.PathLike[str] = DEFAULT_OPNSENSE_RULES_DIR,
        allow_local_test: bool = False,
        suricata_bin: str = "suricata",
        yarac_bin: str = "yarac",
        pfctl_bin: str = "pfctl",
        reload_cmd: list[str] | None = None,
        firewall: str = "pf",
    ) -> None:
        self.manifest_path = Path(manifest_path)
        self.feeds_dir = Path(feeds_dir)
        self.clamav_dir = Path(clamav_dir)
        self.staging_root = Path(staging_root)
        self.suricata_rules_dir = Path(suricata_rules_dir)
        self.suricata_conf_path = Path(suricata_conf_path)
        self.protected_nets_path = Path(protected_nets_path)
        self.custom_yara_path = Path(custom_yara_path) if custom_yara_path else None
        self.base_yara_path = Path(base_yara_path) if base_yara_path else None
        self.ca_bundle = Path(ca_bundle) if ca_bundle else None
        self.fetcher = fetcher
        self.cmd_runner = cmd_runner or default_cmd_runner
        self.dns_resolver = dns_resolver
        self.enforcer_notifier = enforcer_notifier or notify_enforcer_feed_reload
        self.opnsense_rules_dir = Path(opnsense_rules_dir)
        self.allow_local_test = bool(allow_local_test)
        self.suricata_bin = suricata_bin
        self.yarac_bin = yarac_bin
        self.pfctl_bin = pfctl_bin
        self.reload_cmd = reload_cmd or ["configctl", "ids", "reload"]
        # "nft" on OpenWrt: the enforcer loads the list into nftables sets, so there is no
        # pfctl to preflight with; every entry has already been parsed as an IP network.
        if firewall not in ("pf", "nft"):
            raise ValueError(f"Unknown firewall: {firewall!r}")
        self.firewall = firewall

    def load_manifest(self) -> list[dict[str, Any]]:
        data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        feeds = data.get("feeds")
        if not isinstance(feeds, list):
            raise FeedValidationError("Manifest missing 'feeds' list")
        return feeds

    def _download(self, url: str, max_bytes: int, headers: dict[str, str] | None = None) -> bytes:
        validate_feed_url(
            url,
            dns_resolver=self.dns_resolver,
            allow_local_test=self.allow_local_test,
        )
        if self.fetcher is not None:
            data = self.fetcher(url, max_bytes, headers=headers)
            if len(data) > max_bytes:
                raise FeedDownloadError(f"Payload exceeds max_bytes ({max_bytes}) for {url}")
            return data
        return default_https_fetcher(
            url,
            max_bytes,
            ca_bundle=self.ca_bundle,
            dns_resolver=self.dns_resolver,
            allow_local_test=self.allow_local_test,
            headers=headers,
        )

    def _fetch_feed(self, feed: dict[str, Any], max_bytes: int) -> bytes:
        """Download one feed. Its key is read in the process that downloads and never leaves it."""
        def prepare() -> tuple[dict[str, str] | None, str, str]:
            return (_build_api_auth_headers(feed), *_resolve_feed_url(feed))

        def work(ready: tuple[dict[str, str] | None, str, str]) -> bytes:
            headers, url, secret = ready
            try:
                return self._download(url, max_bytes, headers=headers)
            except Exception as exc:  # noqa: BLE001
                raise FeedDownloadError(str(exc).replace(secret, "[REDACTED]") if secret else str(exc)) from None

        return isolate.run_isolated(work, prepare=prepare, max_bytes=max_bytes, timeout_sec=MAX_DOWNLOAD_SEC + 60)

    def _apart(self, work: Callable[[], bytes], max_bytes: int = MAX_ALLOWED_FEED_BYTES, timeout_sec: float = 120.0) -> bytes:
        """Unpack or read a download without root. What comes back is checked again like the download itself."""
        return isolate.run_isolated(lambda _ready: work(), max_bytes=max_bytes, timeout_sec=timeout_sec)

    def _compile_yara(self, source: bytes) -> bytes:
        """yarac without root and without files: it reads the rules from a pipe and writes to one."""
        def work() -> bytes:
            proc = subprocess.run([self.yarac_bin, "/dev/stdin", "/dev/stdout"], input=source, capture_output=True,
                                  timeout=60.0, check=False)
            if proc.returncode != 0 or not proc.stdout:
                raise FeedValidationError(proc.stderr.decode("utf-8", errors="replace"))
            return proc.stdout

        return self._apart(work)

    def _run_preflight_validators(
        self,
        stage_dir: Path,
        has_pf: bool,
        has_suri: bool,
        has_yara: bool,
    ) -> None:
        if has_pf and self.firewall == "pf":
            pf_preflight = stage_dir / "karamazov-pf-blocklist.preflight.conf"
            proc = self.cmd_runner([self.pfctl_bin, "-nf", str(pf_preflight)])
            if getattr(proc, "returncode", 1) != 0:
                stderr = getattr(proc, "stderr", "")
                raise FeedValidationError(f"pfctl -nf validation failed: {stderr}")

        if has_suri:
            suri_rules = stage_dir / "karamazov-feeds.rules"
            proc = self.cmd_runner(
                [
                    self.suricata_bin,
                    "-T",
                    "-c",
                    str(self.suricata_conf_path),
                    "-S",
                    str(suri_rules),
                ]
            )
            if getattr(proc, "returncode", 1) != 0:
                stderr = getattr(proc, "stderr", "")
                raise FeedValidationError(f"suricata -T validation failed: {stderr}")

        if has_yara:
            yar_path = stage_dir / "karamazov-feeds.yar"
            yarc_path = stage_dir / "karamazov-compiled.yarc"
            if self.cmd_runner is default_cmd_runner and isolate.isolation_user() is not None:
                try:
                    yarc_path.write_bytes(self._compile_yara(yar_path.read_bytes()))
                except isolate.IsolatedError as exc:
                    raise FeedValidationError(f"yarac compilation failed: {exc}") from exc
                return
            proc = self.cmd_runner([self.yarac_bin, str(yar_path), str(yarc_path)])
            if getattr(proc, "returncode", 1) != 0 or not yarc_path.is_file():
                stderr = getattr(proc, "stderr", "")
                raise FeedValidationError(f"yarac compilation failed: {stderr}")

    def _backup_active_to_previous(self, active_targets: list[Path], staged: dict[Path, Path]) -> list[tuple[Path, Path]]:
        prev_dir = self.feeds_dir / "previous"
        prev_dir.mkdir(parents=True, exist_ok=True)
        backed_up: list[tuple[Path, Path]] = []

        def same(one: Path, other: Path | None) -> bool:
            return other is not None and other.is_file() and filecmp.cmp(one, other, shallow=False)

        for dst in active_targets:
            if dst.is_file():
                backup_path = prev_dir / dst.name
                if backup_path.is_file() and same(dst, staged.get(dst)):
                    continue  # nothing changes, so what was there before stays the way back
                _atomic_write_bytes(backup_path, dst.read_bytes(), mode=0o644)
                backed_up.append((backup_path, dst))
        return backed_up

    def _restore_backups(self, backups: list[tuple[Path, Path]]) -> None:
        for backup_src, orig_dst in backups:
            if backup_src.is_file():
                _atomic_write_bytes(orig_dst, backup_src.read_bytes(), mode=0o644)

    def _last_update(self) -> str:
        try:
            old = json.loads((self.feeds_dir / "feeds_metadata.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return ""
        return str(old.get("updated_at_utc", "")) if isinstance(old, dict) else ""

    def _too_old(self, feeds: list[dict[str, Any]], failed: list[str]) -> bool:
        """Whether the last update is longer ago than any kept copy may be used."""
        try:
            age = time.time() - datetime.fromisoformat(self._last_update()).timestamp()
        except ValueError:
            return False
        limits = [feed_guard.stale_limit_sec(f) for f in feeds if str(f.get("id")) in failed]
        return bool(limits) and len(limits) == len(feeds) and age > max(limits)

    def _own_yara(self, errors: list[str]) -> list[tuple[str, list[str]]]:
        parts: list[tuple[str, list[str]]] = []
        for part, path in (("built-in YARA rules", self.base_yara_path), ("your YARA rules", self.custom_yara_path)):
            if path is None:
                continue
            if path.is_symlink():
                raise FeedValidationError(f"Refusing symlink YARA path: {path}")
            if not path.is_file():
                continue
            try:
                source = path.read_text(encoding="utf-8")
                if strip_yara_comments(source).strip():
                    parts.append((part, [validate_yara_source_syntax(source)]))
            except (FeedValidationError, ValueError) as exc:  # the feeds do not have to wait until it is mended
                errors.append(f"{part}: {exc}")
        return parts

    def _custom_yara_sha(self) -> str:
        """"" when the user has no rules."""
        try:
            source = self.custom_yara_path.read_text(encoding="utf-8") if self.custom_yara_path else ""
            return hashlib.sha256(source.encode("utf-8")).hexdigest() if strip_yara_comments(source).strip() else ""
        except (OSError, FeedValidationError, ValueError):
            return ""

    def _mark_custom_yara(self, sha: str) -> None:
        _atomic_write_bytes(self.feeds_dir / CUSTOM_YARA_MARK, sha.encode("ascii"), mode=0o644)

    def apply_custom_yara(self, config_path: Path) -> list[str]:
        """Compile the user's YARA rules when they have changed, with the feeds as last downloaded. Returns what went wrong."""
        try:
            return self._apply_custom_yara(config_path)
        except OSError as exc:  # a full disk, for example: the rest of Apply must still happen
            return [f"your YARA rules could not be applied: {exc}"[:300]]

    def _apply_custom_yara(self, config_path: Path) -> list[str]:
        try:
            made_from = (self.feeds_dir / CUSTOM_YARA_MARK).read_text(encoding="ascii").strip()
        except (OSError, ValueError):
            made_from = ""
        sha = self._custom_yara_sha()
        if sha == made_from.removeprefix(ROLLED_BACK):
            return []
        if made_from.startswith(ROLLED_BACK):
            return ["the feeds were rolled back, so your changed rules take effect with the next feed update"]
        opt_in, disabled = load_karamazov_feed_config(config_path)
        cache = feed_guard.FeedCache(self.feeds_dir / "cache")
        errors: list[str] = []
        with _only_one(self.staging_root) as alone:
            if not alone:
                return ["a feed update is running; apply again when it is done"]
            stage_dir = Path(tempfile.mkdtemp(prefix="karamazov-stage-", dir=str(self.staging_root)))
            try:
                parts = self._own_yara(errors)
                for feed in self.load_manifest() + load_custom_feeds(config_path):
                    fid = str(feed.get("id", ""))
                    if feed.get("target") != "yara_compiled" or fid in disabled or not (
                            feed.get("enabled") or opt_in and feed.get("opt_in")):
                        continue
                    kept = cache.load(fid)  # however old: these are the rules in use
                    if kept is not None and kept.get("kind") == "yara_compiled" and kept["entries"]:
                        parts.append((fid, kept["entries"]))
                if not parts:
                    return errors
                self._stage_rules(stage_dir, "yara", parts)
                try:
                    self._run_preflight_validators(stage_dir, has_pf=False, has_suri=False, has_yara=True)
                except FeedValidationError:
                    good, bad = self._without_bad_parts(stage_dir, "yara", parts, {})
                    errors += [f"{part}: {why}"[:300] for part, (_, why) in bad.items()]
                    if not good:
                        return errors
                for name in ("karamazov-feeds.yar", "karamazov-compiled.yarc"):
                    _atomic_write_bytes(self.feeds_dir / name, (stage_dir / name).read_bytes(), mode=0o644)
                if not errors:  # else the next Apply says so again
                    self._mark_custom_yara(sha)
            except (FeedUpdateError, OSError, ValueError, subprocess.SubprocessError) as exc:
                errors.append(str(exc)[:300])
            finally:
                shutil.rmtree(stage_dir, ignore_errors=True)
        return errors

    def rollback_feeds(self) -> list[str]:
        """Restore previously backed-up feeds from previous/ into active targets."""
        prev_dir = self.feeds_dir / "previous"
        if not prev_dir.is_dir():
            return []
        restored: list[str] = []
        target_map = {
            "karamazov-blocklist.txt": self.feeds_dir / "karamazov-blocklist.txt",
            "karamazov-pf-blocklist.conf": self.feeds_dir / "karamazov-pf-blocklist.conf",
            "karamazov-feeds.yar": self.feeds_dir / "karamazov-feeds.yar",
            "karamazov-compiled.yarc": self.feeds_dir / "karamazov-compiled.yarc",
            "karamazov-sha256.txt": self.feeds_dir / "karamazov-sha256.txt",
            "karamazov-domains.txt": self.feeds_dir / "karamazov-domains.txt",
            "feeds_metadata.json": self.feeds_dir / "feeds_metadata.json",
            "karamazov-feeds.rules": self.suricata_rules_dir / "karamazov-feeds.rules",
            "karamazov-daily.cvd": self.clamav_dir / "karamazov-daily.cvd",
            "karamazov-clamav.hdb": self.clamav_dir / "karamazov-clamav.hdb",
            "karamazov-clamav.hsb": self.clamav_dir / "karamazov-clamav.hsb",
            "karamazov-clamav.ndb": self.clamav_dir / "karamazov-clamav.ndb",
        }
        for fname, dst in target_map.items():
            src = prev_dir / fname
            if src.is_file():
                _atomic_write_bytes(dst, src.read_bytes(), mode=0o644)
                restored.append(fname)
        if "karamazov-compiled.yarc" in restored:
            # The kept copies of the feeds are of the update that is being undone, so nothing is compiled before the next one.
            self._mark_custom_yara(ROLLED_BACK + self._custom_yara_sha())
        return restored

    @staticmethod
    def _stage_rules(stage_dir: Path, name: str, parts: list[tuple[str, list[str]]]) -> None:
        lines = [entry for _, entries in parts for entry in entries]
        if name == "suri":
            (stage_dir / "karamazov-feeds.rules").write_text("\n".join(lines) + "\n", encoding="utf-8")
        else:
            (stage_dir / "karamazov-feeds.yar").write_text(hoist_yara_imports(lines), encoding="utf-8")

    def _without_bad_parts(
        self, stage_dir: Path, name: str, parts: list[tuple[str, list[str]]], cached: dict[str, dict[str, Any] | None],
    ) -> tuple[list[tuple[str, list[str]]], dict[str, tuple[dict[str, Any] | None, str]]]:
        """A rule list that failed its check, built again part by part; what breaks it is replaced by its last good copy or left out."""
        good: list[tuple[str, list[str]]] = []
        bad: dict[str, tuple[dict[str, Any] | None, str]] = {}

        def problem(entries: list[str], fid: str) -> str:
            self._stage_rules(stage_dir, name, [*good, (fid, entries)])
            try:
                self._run_preflight_validators(stage_dir, has_pf=False, has_suri=name == "suri", has_yara=name == "yara")
            except (FeedValidationError, OSError, subprocess.SubprocessError) as exc:
                return str(exc)
            return ""

        for fid, entries in parts:
            why = problem(entries, fid)
            if not why:
                good.append((fid, entries))
                continue
            kept = cached.get(fid)
            if kept and kept["entries"] and kept["entries"] != entries and not problem(kept["entries"], fid):
                good.append((fid, kept["entries"]))
            else:
                kept = None
            bad[fid] = (kept, why)
        if good:
            self._stage_rules(stage_dir, name, good)
            if name == "yara":  # the compiled file has to belong to the final list, not to the last attempt
                self._run_preflight_validators(stage_dir, has_pf=False, has_suri=False, has_yara=True)
        return good, bad

    def run(
        self,
        *,
        include_opt_in: bool = False,
        feed_ids: set[str] | None = None,
        disabled_feeds: set[str] | None = None,
        reload_suricata: bool = False,
        custom_feeds: list[dict[str, Any]] | None = None,
        targets: set[str] | None = None,
    ) -> FeedUpdateResult:
        """Download, verify, stage, validate, and atomically swap threat feeds."""
        result = FeedUpdateResult(ok=False)
        self.feeds_dir.mkdir(parents=True, exist_ok=True)
        self.staging_root.mkdir(parents=True, exist_ok=True)
        self.suricata_rules_dir.mkdir(parents=True, exist_ok=True)

        stage_dir = Path(tempfile.mkdtemp(prefix="karamazov-stage-", dir=str(self.staging_root)))
        os.chmod(stage_dir, 0o700)

        try:
            manifest_feeds = self.load_manifest() + list(custom_feeds or [])
            protected_nets = load_protected_nets(self.protected_nets_path) | frozenset(feed_guard.guard_networks())
            guard_domains = feed_guard.load_guard_domains() | {
                host for host in (_url_host(str(feed.get("url", ""))) for feed in manifest_feeds) if host}
            cache = feed_guard.FeedCache(self.feeds_dir / "cache")
            pending_cache: dict[str, tuple[Path | list[str] | None, str]] = {}
            disabled_set = {f.strip() for f in (disabled_feeds or set()) if f.strip()}

            selected = []
            for feed in manifest_feeds:
                fid = str(feed.get("id", ""))
                if fid in disabled_set:
                    continue
                # A system without Suricata, YARA or ClamAV skips the feeds only they can use.
                if targets is not None and str(feed.get("target", "")) not in targets:
                    continue
                if feed_ids is not None:
                    if fid not in feed_ids:
                        continue
                elif not feed.get("enabled", False) and not (include_opt_in and feed.get("opt_in", False)):
                    continue
                selected.append(feed)

            def check_size(feed: dict[str, Any], count: int) -> None:
                """The other lists count their entries in the kept copy; these keep whole files."""
                kept = cache.fresh(feed) or {}
                kind, entries = str(kept.get("kind", "")), kept.get("entries") or []
                before = (_yara_rules(entries) if kind == "yara_compiled" else len(entries) if kind == "suricata_rules"
                          else sum(b.count(b"\n") for _, b in _split_kept(kind, entries)[5]) if kind == "clamav_db" else 0)
                problem = feed_guard.shrink_problem(count, before)
                if problem:
                    raise FeedValidationError(problem)

            ip_entries = MergedList(stage_dir, "ip")
            rule_parts: list[tuple[str, list[str]]] = []
            yara_parts: list[tuple[str, list[str]]] = []
            sha256_hashes = MergedList(stage_dir, "sha256")
            domains = MergedList(stage_dir, "domain")
            clamav_artifacts: dict[str, bytes] = {}
            feed_records: dict[str, dict[str, Any]] = {}

            for feed in selected:
                fid = str(feed["id"])
                target = str(feed.get("target", ""))
                fmt = str(feed.get("format", ""))

                ids_glob = str(feed.get("opnsense_ruleset_glob") or "")
                if ids_glob and any(self.opnsense_rules_dir.glob(ids_glob)):
                    # Loading the same ruleset twice only yields duplicate-SID errors in Suricata.
                    LOGGER.info("Skipping %s: the OPNsense IDS already loads %s", fid, ids_glob)
                    feed_records[fid] = {"status": "provided_by_opnsense_ids", "target": target}
                    continue

                try:
                    max_bytes = min(
                        int(feed.get("max_bytes", DEFAULT_MAX_FEED_BYTES)),
                        MAX_ALLOWED_FEED_BYTES,
                    )
                    payload = self._fetch_feed(feed, max_bytes)
                    payload_sha = hashlib.sha256(payload).hexdigest()
                    payload_size = len(payload)

                    if target in CACHED_TARGETS:
                        text, payload = payload.decode("utf-8", errors="replace"), b""  # frees the memory early
                        dropped: list[str] = []
                        if feed.get("allow_empty") and not text.strip():
                            entries = []  # a list its publisher has emptied, not a broken download
                        elif target == "pf_blocklist":
                            entries, stripped = parse_and_filter_ip_blocklist(text, protected_nets, fmt=fmt)
                            result.stripped_protected_cidrs += stripped
                        elif target == "domain_list":
                            if fmt == "csv":
                                found = self._apart(lambda: "\n".join(parse_phishtank_csv(text)).encode("utf-8"))
                                raw_domains = [d for d in found.decode("utf-8", "replace").split() if _DOMAIN_RE.match(d)]
                            else:
                                raw_domains = parse_domain_list(text)
                            entries, dropped = feed_guard.filter_domains(raw_domains, guard_domains)
                            result.guarded_domains += len(dropped)
                            del raw_domains
                        else:
                            found = self._apart(lambda: "\n".join(parse_sha256_hashes(text, fmt=fmt)).encode("ascii"))
                            entries = [h for h in found.decode("ascii", "replace").split() if _SHA256_HEX_RE.match(h)]
                        if target != "pf_blocklist" and not entries and not feed.get("allow_empty") and not dropped and has_content(text):
                            raise FeedValidationError("nothing in it could be read; is it another kind of list?")
                        text = ""
                        problem = feed_guard.shrink_problem(
                            len(entries), cache.count(fid, feed_guard.stale_limit_sec(feed)),
                            allow_empty=bool(feed.get("allow_empty")),
                        )
                        if not problem and target == "pf_blocklist":
                            problem = feed_guard.coverage_problem(entries)
                        if problem:
                            raise FeedValidationError(problem)
                        part = CACHED_TARGETS[target](ip_entries, domains, sha256_hashes).extend(entries)
                        pending_cache[fid] = (part, target)
                        entry_count = len(entries)
                        entries = []
                    elif target == "suricata_rules":
                        if fmt in ("suricata_tar_gz", "suricata_rules_targz") or str(feed["url"]).endswith(".tar.gz"):
                            text = self._apart(lambda: _extract_from_tar_gz(payload, (".rules",)).encode("utf-8")).decode("utf-8", "replace")
                        else:
                            text = payload.decode("utf-8", errors="replace")
                        entries = drop_pass_rules(validate_suricata_rule_syntax(text, skip_unknown=True), fid)
                        check_size(feed, len(entries))
                        rule_parts.append((fid, entries))
                        pending_cache[fid] = (entries, target)
                    elif target == "yara_compiled":
                        if fmt == "yara_bundle" or str(feed["url"]).endswith(".zip"):
                            text = self._apart(lambda: _extract_from_zip(payload, (".yar", ".yara")).encode("utf-8")).decode("utf-8", "replace")
                        else:
                            text = payload.decode("utf-8", errors="replace")
                        entries = [validate_yara_source_syntax(text)]
                        check_size(feed, _yara_rules(entries))
                        yara_parts.append((fid, entries))
                        pending_cache[fid] = (entries, target)
                    elif target == "ioc_feed":
                        text = payload.decode("utf-8", errors="replace")
                        if fmt == "otx_json":
                            raw_ips, doms, hlist = _unpack_iocs(self._apart(lambda: _pack_iocs(parse_otx_json(text))))
                        else:
                            raise FeedValidationError(f"Unsupported ioc_feed format {fmt!r} for {fid}")
                        cidrs: list[str] = []
                        if raw_ips:
                            cidrs, stripped = parse_and_filter_ip_blocklist("\n".join(raw_ips), protected_nets)
                            result.stripped_protected_cidrs += stripped
                        doms, dropped = feed_guard.filter_domains(doms, guard_domains)
                        result.guarded_domains += len(dropped)
                        problem = feed_guard.shrink_problem(len(cidrs) + len(doms) + len(hlist),
                                                            cache.count(fid, feed_guard.stale_limit_sec(feed)))
                        problem = problem or feed_guard.coverage_problem(cidrs)
                        if problem:
                            raise FeedValidationError(problem)
                        ip_entries.extend(cidrs)
                        domains.extend(doms)
                        sha256_hashes.extend(hlist)
                        pending_cache[fid] = ([f"ip {e}" for e in cidrs] + [f"domain {e}" for e in doms]
                                              + [f"sha256 {e}" for e in hlist], target)
                    elif target == "clamav_db":
                        parts = validate_clamav_payload(payload)
                        check_size(feed, sum(b.count(b"\n") for _, b in parts))
                        for clam_name, clam_bytes in parts:
                            # Several feeds may produce the same database type: append, do not overwrite.
                            clamav_artifacts[clam_name] = clamav_artifacts.get(clam_name, b"") + clam_bytes
                        pending_cache[fid] = ([f"{n} {base64.b64encode(b).decode()}" for n, b in parts], target)

                    feed_records[fid] = {
                        "status": "updated",
                        "sha256": payload_sha,
                        "bytes": payload_size,
                        "target": target,
                        "fetched_at": int(time.time()),
                    }
                    if fid in pending_cache and target in COUNTED_TARGETS:
                        feed_records[fid]["entries"] = entry_count if target in CACHED_TARGETS else len(pending_cache[fid][0] or ())
                except Exception as exc:  # noqa: BLE001 - whatever one feed sends, the others go on
                    # One unreachable or invalid feed must not block the others (database.clamav.net,
                    # for example, answers 403 to anything that is not freshclam). Its artifacts stay out
                    # of this swap; previous/ still holds the last good copy for rollback.
                    msg = str(exc)
                    LOGGER.warning("Feed %s skipped: %s", fid, msg)
                    result.failed_feeds.append(fid)
                    result.errors.append(f"{fid}: {msg}")
                    kept = cache.fresh(feed)
                    if kept is not None and kept.get("kind") != target:
                        kept = None
                    if kept is not None:
                        # The merged lists are rebuilt every run; without this the feed's entries
                        # would vanish until it recovers.
                        # The user may have protected more networks since the copy was made.
                        ips, doms, hashes, rules, yara, clam = _split_kept(target, kept["entries"])
                        is_protected = _protected_test(protected_nets)
                        ip_entries.extend(ip for ip in ips if not is_protected(ipaddress.ip_network(ip)))
                        domains.extend(feed_guard.filter_domains(doms, guard_domains)[0])
                        sha256_hashes.extend(hashes)
                        rule_parts += [(fid, rules)] if rules else []
                        yara_parts += [(fid, yara)] if yara else []
                        for clam_name, clam_bytes in clam:
                            clamav_artifacts[clam_name] = clamav_artifacts.get(clam_name, b"") + clam_bytes
                        feed_records[fid] = {"status": "stale_cached", "target": target, "error": msg[:200],
                                             "age_sec": kept["age_sec"], "fetched_at": int(kept.get("fetched_at", 0) or 0)}
                        if target in COUNTED_TARGETS:
                            feed_records[fid]["entries"] = len(kept["entries"])
                    else:
                        feed_records[fid] = {"status": "failed", "target": target, "error": msg[:200]}
                    continue

            # The block lists are built again even then: a feed that was switched off, or a copy that is too old,
            # must not stay in use, or a list that itself blocks the downloads would stay for ever.
            none_fetched = bool(result.failed_feeds) and not any(r.get("status") == "updated" for r in feed_records.values())
            if none_fetched:
                result.errors.append("No feed could be fetched; using the last good copies")
                if not ip_entries and not domains and not self._too_old(selected, result.failed_feeds):
                    raise FeedUpdateError("There is none; the active lists stay as they are")

            # A list whose feeds are all switched off becomes empty. One whose feed failed stays as it is.
            wanted = {str(r.get("target", "")) for r in feed_records.values()
                      if r.get("status") != "provided_by_opnsense_ids"}

            def emptied(target: str, active: Path) -> bool:
                in_scope = targets is None or target in targets
                return (feed_ids is None and in_scope and active.is_file() and active.stat().st_size > 1
                        and (not wanted & {target, "ioc_feed"}
                             or target in ("pf_blocklist", "domain_list") and self._too_old(selected, result.failed_feeds)))

            # Materialize staged artifacts
            swap_pairs: list[tuple[Path, Path]] = []
            counts = {"ip": 0, "sha256": 0, "domain": 0}

            has_pf = bool(ip_entries) or emptied("pf_blocklist", self.feeds_dir / "karamazov-blocklist.txt")
            if has_pf:
                staged_bl = stage_dir / "karamazov-blocklist.txt"
                counts["ip"] = ip_entries.write(staged_bl)

                # Preflight pfctl -nf checks the STAGED blocklist path before swapping active files.
                staged_pf_preflight = stage_dir / "karamazov-pf-blocklist.preflight.conf"
                staged_pf_preflight.write_text(
                    f'table <karamazov_feed_ban> persist file "{staged_bl}"\n',
                    encoding="utf-8",
                )

                active_bl = self.feeds_dir / "karamazov-blocklist.txt"
                staged_pf_active = stage_dir / "karamazov-pf-blocklist.conf"
                staged_pf_active.write_text(
                    f'table <karamazov_feed_ban> persist file "{active_bl}"\n',
                    encoding="utf-8",
                )
                swap_pairs.append((staged_bl, active_bl))
                swap_pairs.append((staged_pf_active, self.feeds_dir / "karamazov-pf-blocklist.conf"))

            has_suri = bool(rule_parts) or emptied("suricata_rules", self.suricata_rules_dir / "karamazov-feeds.rules")
            if has_suri:
                self._stage_rules(stage_dir, "suri", rule_parts)
                swap_pairs.append((stage_dir / "karamazov-feeds.rules", self.suricata_rules_dir / "karamazov-feeds.rules"))

            # Include built-in base YARA rules and Web UI custom.yar when present and non-comment
            custom_mark = self._custom_yara_sha()
            yara_parts[:0] = self._own_yara(result.errors)  # first, so that a feed that clashes with them is the one left out
            has_yara = bool(yara_parts)
            if has_yara:
                self._stage_rules(stage_dir, "yara", yara_parts)
                swap_pairs.append((stage_dir / "karamazov-feeds.yar", self.feeds_dir / "karamazov-feeds.yar"))

            if sha256_hashes or emptied("av_hashes", self.feeds_dir / "karamazov-sha256.txt"):
                staged_hashes = stage_dir / "karamazov-sha256.txt"
                counts["sha256"] = sha256_hashes.write(staged_hashes)
                swap_pairs.append((staged_hashes, self.feeds_dir / "karamazov-sha256.txt"))

            if domains or emptied("domain_list", self.feeds_dir / "karamazov-domains.txt"):
                staged_domains = stage_dir / "karamazov-domains.txt"
                counts["domain"] = domains.write_in_turn(staged_domains)
                swap_pairs.append((staged_domains, self.feeds_dir / "karamazov-domains.txt"))

            for clam_name, clam_bytes in clamav_artifacts.items():
                staged_clam = stage_dir / clam_name
                staged_clam.write_bytes(clam_bytes)
                swap_pairs.append((staged_clam, self.clamav_dir / clam_name))
            # Signature files that no feed fills any more. After a failed feed nobody knows, so they stay.
            clam_states = {r.get("status") for r in feed_records.values() if r.get("target") == "clamav_db"}
            leftovers = [self.clamav_dir / n for n in CLAMAV_FILES if n not in clamav_artifacts] if (
                feed_ids is None and (targets is None or "clamav_db" in targets) and "failed" not in clam_states) else []
            leftovers = [path for path in leftovers if path.is_file()]

            # Preflight validation before any active file is touched
            # One list that fails its check stays as it is and does not hold back the others.
            passed = {}
            for name, wanted_check, target in (("pf", has_pf, "pf_blocklist"), ("suri", has_suri, "suricata_rules"),
                                               ("yara", has_yara, "yara_compiled")):
                try:
                    self._run_preflight_validators(stage_dir, **{f"has_{n}": n == name and wanted_check for n in ("pf", "suri", "yara")})
                    passed[name] = wanted_check
                except (FeedValidationError, OSError, subprocess.SubprocessError) as exc:
                    if name != "pf" and isinstance(exc, FeedValidationError):  # a missing or hanging program fails with every list
                        parts = rule_parts if name == "suri" else yara_parts
                        good, bad = self._without_bad_parts(stage_dir, name, parts, {str(f["id"]): cache.fresh(f) for f in selected
                                                                                     if f.get("target") == target})
                        if good:
                            passed[name] = True
                            parts[:] = good
                            for fid, (kept, why) in bad.items():
                                pending_cache.pop(fid, None)
                                result.failed_feeds.append(fid)
                                result.errors.append(f"{fid}: {why}")
                                LOGGER.warning("Left out of the %s list: %s (%s)", target, fid, why)
                                if fid in feed_records:
                                    feed_records[fid].update(status="stale_cached" if kept else "failed", error=why[:200])
                                    if kept:
                                        feed_records[fid].update(age_sec=kept["age_sec"], fetched_at=int(kept.get("fetched_at", 0) or 0))
                                        if target in COUNTED_TARGETS:
                                            feed_records[fid]["entries"] = len(kept["entries"])
                                    else:
                                        feed_records[fid].pop("entries", None)
                            continue
                    passed[name] = False
                    LOGGER.warning("The %s list was not replaced: %s", target, exc)
                    result.errors.append(f"{target}: {exc}")
                    swap_pairs = [(src, dst) for src, dst in swap_pairs if src.name not in STAGED_FILES[target]]
                    for record in feed_records.values():
                        if record.get("target") == target:
                            record.update(status="failed", error=str(exc)[:200])
            has_pf, has_suri, has_yara = passed["pf"], passed["suri"], passed["yara"]
            if result.errors and not swap_pairs:
                raise FeedUpdateError("No list passed its check; keeping the active feeds")

            if has_yara:
                swap_pairs.append((stage_dir / "karamazov-compiled.yarc", self.feeds_dir / "karamazov-compiled.yarc"))

            active_updated = sum(1 for r in feed_records.values() if r.get("status") == "updated")
            metadata = {
                "updated_at_utc": self._last_update() if none_fetched else datetime.now(timezone.utc).isoformat(),
                "active_feed_count": active_updated,
                "stripped_protected_cidrs": result.stripped_protected_cidrs,
                "guarded_domains": result.guarded_domains,
                "ip_cidr_count": counts["ip"],
                "suricata_rule_count": sum(len(rules) for _, rules in rule_parts),
                "sha256_hash_count": counts["sha256"],
                "domain_count": counts["domain"],
                "feeds": feed_records,
            }
            staged_meta = stage_dir / "feeds_metadata.json"
            staged_meta.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
            swap_pairs.append((staged_meta, self.feeds_dir / "feeds_metadata.json"))

            # Snapshot existing active files to previous/ before atomic swap
            backups = self._backup_active_to_previous([dst for _, dst in swap_pairs] + leftovers,
                                                      {dst: src for src, dst in swap_pairs})

            try:
                for src, dst in swap_pairs:
                    _atomic_write_bytes(dst, src.read_bytes(), mode=0o644)
                for path in leftovers:
                    path.unlink(missing_ok=True)
            except OSError as exc:
                result.errors.append(f"Atomic swap failed, rolling back: {exc}")
                self._restore_backups(backups)
                result.rolled_back = True
                return result

            if has_yara:
                self._mark_custom_yara(custom_mark)
            if reload_suricata and has_suri:
                proc = self.cmd_runner(self.reload_cmd)
                if getattr(proc, "returncode", 1) != 0:
                    stderr = getattr(proc, "stderr", "")
                    # Only Suricata's own list goes back; the others have nothing to do with it.
                    result.errors.append(f"Suricata reload failed, its rules were put back: {stderr}")
                    rules_path = self.suricata_rules_dir / "karamazov-feeds.rules"
                    old = [pair for pair in backups if pair[1] == rules_path]
                    self._restore_backups(old)
                    if not old:
                        rules_path.unlink(missing_ok=True)
                    has_suri = False
                    result.rolled_back = True
                    for record in feed_records.values():
                        if record.get("target") == "suricata_rules":
                            record.update(status="failed", error=f"Suricata reload failed: {stderr}"[:200])
                    _atomic_write_bytes(self.feeds_dir / "feeds_metadata.json",
                                        (json.dumps(metadata, indent=2) + "\n").encode("utf-8"), mode=0o644)
                else:
                    result.reloaded_suricata = True

            rejected = {t for t, wanted_check, good in (("suricata_rules", bool(rule_parts), has_suri),
                                                        ("yara_compiled", bool(yara_parts), has_yara)) if wanted_check and not good}
            for cached_id, (kept_list, kind) in pending_cache.items():
                if kind in rejected:
                    continue
                try:
                    if isinstance(kept_list, Path):
                        kept_list = kept_list.read_text(encoding="utf-8").split()
                    cache.store(cached_id, kept_list or [], kind)
                except OSError as exc:
                    LOGGER.warning("Could not keep a last good copy of %s: %s", cached_id, exc)
            if has_pf:
                # persist-file tables load only with the ruleset: ask the enforcer to refresh it.
                metadata["feed_table_reload"] = self.enforcer_notifier()
            result.rebuilt = True
            result.ok = not none_fetched and (not result.rolled_back
                                              or any(r.get("status") == "updated" for r in feed_records.values()))
            result.updated_feeds = sum(r.get("status") == "updated" for r in feed_records.values())
            result.metadata = metadata
            return result

        except FeedUpdateError as exc:
            result.errors.append(str(exc))
            return result
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"Unexpected feed update error: {exc}")
            return result
        finally:
            shutil.rmtree(stage_dir, ignore_errors=True)


STAGED_FILES = {
    "pf_blocklist": ("karamazov-blocklist.txt", "karamazov-pf-blocklist.conf"),
    "suricata_rules": ("karamazov-feeds.rules",),
    "yara_compiled": ("karamazov-feeds.yar",),
}
CUSTOM_FEED_MAX_BYTES = 16 * 1024 * 1024
CUSTOM_FEED_LIMIT = 32
_CUSTOM_FEED_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}\Z")
_CUSTOM_FEED_TARGETS: dict[str, tuple[str, str]] = {
    "ip": ("pf_blocklist", "cidr_txt"),
    "domain": ("domain_list", "domain_txt"),
    "sha256": ("av_hashes", "sha256_txt"),
    "suricata": ("suricata_rules", "rules_txt"),
    "yara": ("yara_compiled", "yara_txt"),
}


def custom_feeds_to_manifest(raw_feeds: Any) -> list[dict[str, Any]]:
    """Turn the Web UI's custom feeds into manifest entries; bad entries are dropped, never trusted.

    Each one goes through the same HTTPS-only, SSRF-guarded download and the same parser as the
    built-in feeds of its type, with a smaller size cap.
    """
    if not isinstance(raw_feeds, list):
        return []
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in raw_feeds[:CUSTOM_FEED_LIMIT]:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name", ""))
        url = str(raw.get("url", ""))
        kind = str(raw.get("type", ""))
        if not _CUSTOM_FEED_NAME_RE.match(name) or kind not in _CUSTOM_FEED_TARGETS:
            continue
        if not url.lower().startswith("https://") or len(url) > 2048 or any(c.isspace() for c in url):
            continue
        if "{" in url or "}" in url:  # never let a custom URL pick up a built-in feed's API key
            continue
        fid = f"custom_{name.lower()}"
        if fid in seen:
            continue
        seen.add(fid)
        target, fmt = _CUSTOM_FEED_TARGETS[kind]
        entries.append(
            {
                "id": fid,
                "name": name,
                "category": "custom",
                "target": target,
                "format": fmt,
                "url": url,
                "enabled": True,
                "opt_in": False,
                "requires_api_key": False,
                "max_bytes": CUSTOM_FEED_MAX_BYTES,
                "custom": True,
            }
        )
    return entries


def load_custom_feeds(config_path: Path | None) -> list[dict[str, Any]]:
    """Read feeds.custom from karamazov.json."""
    if config_path is None or not config_path.is_file():
        return []
    try:
        parsed = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return []
    feeds_cfg = parsed.get("feeds", {}) if isinstance(parsed, dict) else {}
    return custom_feeds_to_manifest(feeds_cfg.get("custom") if isinstance(feeds_cfg, dict) else None)


def load_karamazov_feed_config(config_path: Path | None) -> tuple[bool, set[str]]:
    """Read includeOptIn and disabledFeeds from karamazov.json when present."""
    if config_path is None or not config_path.is_file():
        return False, set()
    try:
        parsed = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return False, set()
    if not isinstance(parsed, dict):
        return False, set()
    feeds_cfg = parsed.get("feeds", {})
    if not isinstance(feeds_cfg, dict):
        return False, set()
    include_opt_in = bool(feeds_cfg.get("includeOptIn", False))
    raw_disabled = feeds_cfg.get("disabledFeeds", "")
    disabled: set[str] = set()
    if isinstance(raw_disabled, str):
        disabled = {tok.strip() for tok in re.split(r"[\s,]+", raw_disabled) if tok.strip()}
    elif isinstance(raw_disabled, list):
        disabled = {str(tok).strip() for tok in raw_disabled if str(tok).strip()}
    return include_opt_in, disabled


def _refresh_dns_blocking(config_path: Path, feeds_dir: Path) -> dict[str, Any]:
    """Rebuild the Unbound block list from the new domain feeds when DNS blocking uses them."""
    try:
        import dns_blocklist  # same directory; imported late so the updater runs without it
    except ImportError as exc:
        return {"ok": False, "error": f"dns_blocklist unavailable: {exc}"}
    cfg = dns_blocklist.load_config(config_path)
    if dns_blocklist.effective_mode(cfg) != "all":
        return {"ok": True, "skipped": "DNS blocking does not use the feeds"}
    return dns_blocklist.apply(cfg, feed_path=feeds_dir / "karamazov-domains.txt")


def _refresh_dnsmasq_blocking(config_path: Path, feeds_dir: Path, out: str = "") -> dict[str, Any]:
    """OpenWrt: rebuild the dnsmasq block list (dnsmasq_blocklist.py ships with the OpenWrt package)."""
    try:
        import dnsmasq_blocklist  # noqa: PLC0415
    except ImportError as exc:
        return {"ok": False, "error": f"dnsmasq_blocklist unavailable: {exc}"}
    cfg = dns_blocklist_config(config_path)
    kwargs: dict[str, Any] = {"feed_path": feeds_dir / "karamazov-domains.txt"}
    if out:
        kwargs["out_path"] = Path(out)
    return dnsmasq_blocklist.apply(cfg, **kwargs)


def dns_blocklist_config(config_path: Path) -> dict[str, Any]:
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


@contextlib.contextmanager
def _only_one(staging_root: Path) -> Iterator[bool]:
    """Whether no other update runs. The one after a start, cron and the button can meet."""
    staging_root.mkdir(parents=True, exist_ok=True)
    fd = os.open(staging_root / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        os.close(fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Karamazov NGFW threat feed updater")
    parser.add_argument("--manifest", default=str(DEFAULT_MANIFEST_PATH))
    parser.add_argument("--feeds-dir", default=str(DEFAULT_FEEDS_DIR))
    parser.add_argument("--clamav-dir", default=str(DEFAULT_CLAMAV_DIR))
    parser.add_argument("--staging-root", default=str(DEFAULT_STAGING_ROOT))
    parser.add_argument("--rules-dir", default=str(DEFAULT_SURICATA_RULES_DIR))
    parser.add_argument("--protected-nets", default=str(DEFAULT_PROTECTED_NETS_PATH))
    parser.add_argument("--custom-yara", default=str(DEFAULT_CUSTOM_YARA_PATH))
    parser.add_argument("--config", default=None)
    parser.add_argument("--include-opt-in", action="store_true")
    parser.add_argument("--reload", action="store_true")
    parser.add_argument("--rollback", action="store_true")
    parser.add_argument("--firewall", choices=("pf", "nft"), default="pf")
    parser.add_argument("--targets", default="", help="comma separated feed targets to keep (default: all)")
    parser.add_argument("--ca-bundle", default=str(DEFAULT_CA_BUNDLE))
    parser.add_argument("--dns-backend", choices=("unbound", "dnsmasq", "none"), default="unbound")
    parser.add_argument("--dns-out", default="", help="dnsmasq: file to write (default: its conf-dir)")
    parser.add_argument("--leave-table", action="store_true",
                        help="do not ask the enforcer to load the list: the caller does it")
    args = parser.parse_args(argv)
    with _only_one(Path(args.staging_root)) as alone:
        if not alone:
            print(json.dumps({"ok": False, "errors": ["Another feed update is running"]}))
            return 1
        # What an update left behind that was stopped halfway. On OpenWrt these files are in memory.
        for left in Path(args.staging_root).glob("karamazov-stage-*"):
            shutil.rmtree(left, ignore_errors=True)
        return _update(args)


def _update(args: argparse.Namespace) -> int:
    targets = {t.strip() for t in args.targets.split(",") if t.strip()} or None

    updater = FeedUpdater(
        manifest_path=args.manifest,
        feeds_dir=args.feeds_dir,
        clamav_dir=args.clamav_dir,
        staging_root=args.staging_root,
        suricata_rules_dir=args.rules_dir,
        protected_nets_path=args.protected_nets,
        custom_yara_path=args.custom_yara,
        ca_bundle=args.ca_bundle,
        firewall=args.firewall,
        enforcer_notifier=(lambda: {"ok": True, "status": "left_to_caller"}) if args.leave_table else None,
    )

    def _dns() -> dict[str, Any]:
        if args.dns_backend == "none":
            return {"ok": True, "status": "left_to_caller"}
        if args.dns_backend == "dnsmasq":
            return _refresh_dnsmasq_blocking(Path(args.config), Path(args.feeds_dir), args.dns_out)
        return _refresh_dns_blocking(Path(args.config), Path(args.feeds_dir))

    if args.rollback:
        restored = updater.rollback_feeds()
        out: dict[str, Any] = {"ok": bool(restored), "restored": restored}
        # The programs that hold the lists in memory still have the newer ones.
        if "karamazov-blocklist.txt" in restored:
            out["feed_table_reload"] = updater.enforcer_notifier()
        if "karamazov-feeds.rules" in restored:
            updater.cmd_runner(updater.reload_cmd)
        if restored and args.config:
            out["dns"] = _dns()
        print(json.dumps(out))
        return 0 if restored else 1

    cfg_opt_in, disabled_feeds = load_karamazov_feed_config(Path(args.config)) if args.config else (False, set())
    res = updater.run(
        include_opt_in=bool(args.include_opt_in or cfg_opt_in),
        disabled_feeds=disabled_feeds,
        reload_suricata=args.reload,
        custom_feeds=load_custom_feeds(Path(args.config)) if args.config else [],
        targets=targets,
    )
    dns_res = _dns() if args.config and (res.ok or res.rebuilt) else None
    print(
        json.dumps(
            {
                "dns": dns_res,
                "ok": res.ok,
                "rebuilt": res.rebuilt,
                "updated_feeds": res.updated_feeds,
                "failed_feeds": res.failed_feeds,
                "stripped_protected_cidrs": res.stripped_protected_cidrs,
                "rolled_back": res.rolled_back,
                "reloaded_suricata": res.reloaded_suricata,
                "errors": res.errors,
            }
        )
    )
    return 0 if res.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
