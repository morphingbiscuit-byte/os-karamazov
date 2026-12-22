#!/usr/bin/env python3
"""Strict RFC 3507 ICAP server (REQMOD/RESPMOD) for Squid pre-delivery scanning."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import html
import ipaddress
import logging
from pathlib import Path
import re
import signal
import socket
import threading
import time
from typing import Any, Callable
import urllib.parse
import zlib

try:
    from quarantine import QuarantineVault
    from scanner import (
        DEFAULT_AVD_CONFIG,
        PipelineScanner,
        ScanVerdict,
        build_scanner_from_config,
        default_enforcer_sender,
        enforcing,
        load_avd_config,
    )
except ImportError:  # pragma: no cover
    from .quarantine import QuarantineVault
    from .scanner import (
        DEFAULT_AVD_CONFIG,
        PipelineScanner,
        ScanVerdict,
        build_scanner_from_config,
        default_enforcer_sender,
        enforcing,
        load_avd_config,
    )

LOGGER = logging.getLogger("karamazov-avd.icap")

ISTAG_VALUE = '"KARAMAZOV-ICAP-1.0"'
MAX_ICAP_HEADER_BYTES = 65536
MAX_HTTP_HEADER_BYTES = 65536
MAX_CHUNK_LINE_BYTES = 256
MAX_TRAILER_LINES = 16
MAX_TRAILER_BYTES = 4096
MAX_REQMOD_INSPECT_BYTES = 256 * 1024
DEFAULT_PREVIEW_SIZE = 4096
DEFAULT_MAX_BODY_BYTES = 25 * 1024 * 1024
DEFAULT_MAX_WORKERS = 32
DEFAULT_CONN_TIMEOUT_SEC = 10.0
MAX_REQUEST_DEADLINE_SEC = 30.0
MAX_CONN_DEADLINE_SEC = 120.0
MAX_REQUESTS_PER_CONN = 100
MAX_CONTENT_CODINGS = 3
MAX_GZIP_PARTS = 10000

_READABLE_CODINGS = frozenset({"gzip", "x-gzip", "deflate"})
_UNREADABLE_CODINGS = frozenset({"br", "zstd", "compress", "x-compress", "dcb", "dcz", "sdch", "exi", "pack200-gzip",
                                 "bzip2", "x-bzip2", "lzma", "xz"})

_CHUNK_HEX_RE = re.compile(r"^[0-9a-fA-F]{1,16}\Z")

_CDR_LITE_REASONS = frozenset({
    "office_macro",
    "ole2_ooxml_macro",
    "pdf_active_content",
    "pdf_active_actions",
    "mime_mismatch",
    "mime_extension_masquerade",
    "pe_executable",
    "elf_executable",
    "script_obfuscation",
    "obfuscated_script",
    "pe_writable_executable_section",
    "elf_writable_executable_section",
    "archive_executable_member",
    "lnk_shortcut_payload",
    "lnk_command_execution",
    "iso_executable_smuggling",
    "hta_smuggling",
    "onenote_smuggling",
})

_CDR_LITE_ACTIVE_TYPES = frozenset({"pe", "elf", "lnk", "hta", "onenote", "iso"})

_LONG_CHAR_REF_RE = re.compile(r"&#([0-9]{8,})")
_JNDI_LOWER_UPPER_RE = re.compile(r"\$\{(?:lower|upper):([^{}]{1,16})\}", re.IGNORECASE)
_JNDI_DEFAULT_RE = re.compile(r"\$\{[^{}]{0,24}:-([^{}]{0,16})\}")

_REQMOD_EXPLOIT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "reqmod_jndi_injection",
        re.compile(r"\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop|nis|nds):", re.IGNORECASE),
    ),
    (
        "reqmod_ssti",
        re.compile(
            r"(?:\{\{\s*(?:7\s*\*\s*7\s*\}\}|(?:config|request|self|lipsum|cycler)\.)|"
            r"(?:\$\{|#\{)\s*7\s*\*\s*7\s*\}|<%=\s*7\s*\*\s*7\s*%>|"
            r"\$\{\s*T\s*\(\s*java\.lang\.Runtime\s*\))",
            re.IGNORECASE,
        ),
    ),
    (
        "reqmod_sqli",
        re.compile(
            r"(?:\bunion(?:\s|/\*[^*]*\*/)+(?:all(?:\s|/\*[^*]*\*/)+)?select\b|"
            r"(?:'\s*|\b)or\s+(?:'1'\s*=\s*'1'|1\s*=\s*1)\b|"
            r"\bwaitfor\s+delay\b|\bsleep\s*\(\s*\d+\s*\)|;--\s*$)",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "reqmod_xxe",
        re.compile(r"<!ENTITY\s+(?:%\s+)?[A-Za-z0-9_:-]+\s+(?:SYSTEM|PUBLIC)\b", re.IGNORECASE),
    ),
    (
        "reqmod_ssrf_metadata",
        re.compile(
            r"(?:169\.254\.169\.254(?:/latest/meta-data)?|\[::ffff:169\.254\.169\.254\]|"
            r"https?://2852039166\b|2852039166/latest/meta-data|"
            r"(?:https?://|[=:\s])(?:0177\.0*\.0*\.0*1|0x7f\.0*\.0*\.0*1)\b|"
            r"\bmetadata\.google\.internal\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "reqmod_cmd_injection",
        re.compile(
            r"(?:(?:;|\|\||&&)\s*(?:cat\s+/etc/(?:passwd|shadow)|wget\s+https?://|curl\s+https?://|/bin/sh\b|/bin/bash\b)|"
            r";\s*(?:curl|wget|whoami|cat|nc)\b(?!\s*=)|"
            r";\s*id(?:\s*(?:$|[&#|;\r\n])|\s+-[a-zA-Z])|"
            r"\|\s*(?:id|whoami|sh|bash|/bin/sh|/bin/bash)\b(?!\s*=)|"
            r"`[^`]{0,64}\b(?:whoami|id|cat\s+/etc)\b[^`]{0,64}`|"
            r"\$\(\s*(?:curl|wget|id|whoami|cat|sh|bash|nc)\b)",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "reqmod_path_traversal",
        re.compile(
            r"(?:\.\./|\.\.\\){2}(?:etc/passwd|etc/shadow|windows/win\.ini|win\.ini|\.env\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "reqmod_scanner_ua",
        re.compile(
            r"^User-Agent:[^\r\n]*(?:sqlmap/|Fuzz Faster U Fool|\bnuclei\b|\bnikto\b)",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
)

_FILENAME_STAR_RE = re.compile(r"filename\*\s*=([^;\r\n]+)", re.IGNORECASE)
_FILENAME_QUOTED_RE = re.compile(r'filename\s*=\s*"([^"\r\n]+)"', re.IGNORECASE)
_FILENAME_PLAIN_RE = re.compile(r"filename\s*=\s*([^;\r\n]+)", re.IGNORECASE)


class ICAPClientError(Exception):
    """Raised on malformed RFC 3507 framing, headers, or bounds violations."""


_ProtocolError = ICAPClientError


class _PayloadTooLargeError(Exception):
    """Raised when encapsulated body exceeds max_body_bytes."""


class _CleanEOFError(Exception):
    """Raised when peer closes cleanly on request boundary."""


@dataclass(frozen=True)
class _ICAPMessage:
    method: str
    uri: str
    version: str
    headers: dict[str, str]
    req_hdr: bytes
    res_hdr: bytes
    body: bytes
    body_kind: str
    saw_ieof: bool


class _ConnReader:
    """Bounded buffered socket reader enforcing per-read and overall deadlines."""

    def __init__(
        self,
        conn: socket.socket,
        idle_timeout: float,
        conn_deadline_at: float,
    ) -> None:
        self._conn = conn
        self._idle_timeout = float(idle_timeout)
        self._conn_deadline_at = float(conn_deadline_at)
        self._req_deadline_at: float | None = None
        self._buf = bytearray()

    def set_request_deadline(self, req_deadline_at: float | None) -> None:
        self._req_deadline_at = req_deadline_at

    def _apply_deadline_timeout(self) -> None:
        now = time.monotonic()
        remaining = self._conn_deadline_at - now
        if self._req_deadline_at is not None:
            remaining = min(remaining, self._req_deadline_at - now)
        if remaining <= 0.0:
            raise TimeoutError("ICAP deadline exceeded")
        self._conn.settimeout(max(0.001, min(self._idle_timeout, remaining)))

    def _fill(self) -> bool:
        self._apply_deadline_timeout()
        chunk = self._conn.recv(65536)
        if not chunk:
            return False
        self._buf.extend(chunk)
        return True

    def read_until(
        self,
        delim: bytes,
        max_bytes: int,
        allow_clean_eof_at_start: bool = False,
    ) -> bytes:
        while True:
            idx = self._buf.find(delim)
            if idx != -1:
                end = idx + len(delim)
                if end > max_bytes:
                    raise ICAPClientError("Header or line exceeds max_bytes")
                out = bytes(self._buf[:end])
                del self._buf[:end]
                return out
            if len(self._buf) > max_bytes:
                raise ICAPClientError("Header or line exceeds max_bytes")
            if not self._fill():
                if allow_clean_eof_at_start and not self._buf:
                    raise _CleanEOFError()
                raise ICAPClientError("Unexpected EOF while reading frame")

    def read_exact(self, n: int) -> bytes:
        if n < 0:
            raise ICAPClientError("Negative read length")
        if n == 0:
            return b""
        while len(self._buf) < n:
            if not self._fill():
                raise ICAPClientError("Unexpected EOF during fixed read")
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out


def _parse_encapsulated_header(raw_value: str) -> list[tuple[str, int]]:
    """Parse and strictly validate RFC 3507 Encapsulated byte offsets."""
    if not raw_value or not raw_value.strip():
        raise ICAPClientError("Missing Encapsulated header")

    sections: list[tuple[str, int]] = []
    valid_names = {"req-hdr", "res-hdr", "req-body", "res-body", "null-body"}
    terminal_names = {"req-body", "res-body", "null-body"}

    for part in raw_value.split(","):
        token = part.strip()
        if "=" not in token:
            raise ICAPClientError("Malformed Encapsulated entry")
        name_raw, off_raw = token.split("=", 1)
        name = name_raw.strip().lower()
        if name not in valid_names:
            raise ICAPClientError(f"Unsupported Encapsulated section: {name}")
        try:
            offset = int(off_raw.strip(), 10)
        except ValueError as exc:
            raise ICAPClientError("Non-integer Encapsulated offset") from exc
        if offset < 0 or offset > MAX_HTTP_HEADER_BYTES:
            raise ICAPClientError("Encapsulated offset out of bounds")
        sections.append((name, offset))

    if not sections:
        raise ICAPClientError("Empty Encapsulated header")
    if sections[0][1] != 0:
        raise ICAPClientError("First Encapsulated offset must be 0")

    prev = -1
    seen_names: set[str] = set()
    for idx, (name, offset) in enumerate(sections):
        if name in seen_names:
            raise ICAPClientError(f"Duplicate Encapsulated section: {name}")
        seen_names.add(name)
        if offset < prev:
            raise ICAPClientError("Encapsulated offsets must be non-decreasing")
        if name in terminal_names and idx != len(sections) - 1:
            raise ICAPClientError("Body section must be last in Encapsulated")
        prev = offset

    if sections[-1][0] not in terminal_names:
        raise ICAPClientError("Encapsulated header missing terminal body section")

    return sections


def _parse_http_headers(raw_hdr: bytes) -> dict[str, str]:
    """Parse HTTP header lines into a lowercase-key dict."""
    text = raw_hdr.decode("latin-1", errors="replace")
    headers: dict[str, str] = {}
    lines = text.split("\r\n")
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return headers


def _inflate(data: bytes, wbits: int, limit: int) -> tuple[bytes, bool, bool]:
    """Decompress at most limit bytes: the output, whether all input was good, and whether there was more.

    Damaged or cut data keeps the output before the fault, because a browser shows that part too.
    """
    out = bytearray()
    pos = 0
    for _ in range(MAX_GZIP_PARTS):
        stream = zlib.decompressobj(wbits)
        while pos < len(data) and not stream.eof:
            chunk = data[pos : pos + 65536]
            before = stream.copy()
            try:
                out += stream.decompress(chunk, limit + 1 - len(out))
            except zlib.error:
                for i in range(len(chunk)):  # up to the byte with the fault
                    try:
                        out += before.decompress(chunk[i : i + 1], limit + 1 - len(out))
                    except zlib.error:
                        break
                    if len(out) > limit:
                        break
                return bytes(out[:limit]), False, len(out) > limit
            if len(out) > limit:
                return bytes(out[:limit]), False, True
            pos += len(chunk) - len(stream.unused_data)
        if not stream.eof or pos >= len(data):
            return bytes(out), stream.eof, False
        if wbits != 31 or data[pos : pos + 2] != b"\x1f\x8b":
            return bytes(out), False, False
    return bytes(out), False, True


def _decode_content(res_hdr: bytes, body: bytes, limit: int) -> tuple[list[bytes], str]:
    """What the browser may show for this body, and why a part of it could not be read ("" if all was).

    Codings that no browser knows ("aws-chunked", "utf-8") are skipped, as browsers do, and the body is
    then scanned as sent too.
    """
    text = re.sub(r"\r\n[ \t]+", " ", res_hdr.decode("latin-1"))
    value = ",".join(line.split(":", 1)[1] for line in text.split("\r\n")[1:]
                     if ":" in line and line.split(":", 1)[0].strip().lower() == "content-encoding")
    codings = [c for c in (part.strip().lower() for part in value.split(",")) if c and c != "identity"]
    if not body or not codings:
        return [body], ""
    known = [c for c in codings if c in _READABLE_CODINGS or c in _UNREADABLE_CODINGS]
    whole = len(known) == len(codings)
    if len(known) > MAX_CONTENT_CODINGS:
        return [body], "too many content codings"
    plain = body
    for coding in reversed(known):
        if coding in _UNREADABLE_CODINGS:
            return [body], f"content coding {coding} cannot be scanned"
        packed = plain
        if coding == "deflate":  # zlib by the standard, raw from some servers; browsers accept both
            plain, good, more = _inflate(packed, 15, limit)
            if not good and not more:
                raw = _inflate(packed, -15, limit)
                if raw[1] or len(raw[0]) > len(plain):
                    plain, good, more = raw
        elif packed.startswith(b"\x1f\x8b"):
            plain, good, more = _inflate(packed, 31, limit)
        else:  # not gzip, whatever the header says: no browser can unpack it
            whole = False
            continue
        whole = whole and good
        if more:
            return [plain, body], "too large once unpacked"
        if not plain and not good and coding == "deflate":
            plain = packed
        elif not plain and not good:
            return [body], f"content coding {coding} could not be decoded"
    return ([plain] if whole else [plain, body]), ""


def _extract_filename_and_mime(req_hdr: bytes, res_hdr: bytes) -> tuple[str, str]:
    """Safely extract candidate filename and Content-Type from HTTP headers."""
    res_headers = _parse_http_headers(res_hdr) if res_hdr else {}
    declared_mime = res_headers.get("content-type", "").split(";", 1)[0].strip().lower()

    filename = ""
    disp = res_headers.get("content-disposition", "")
    if disp:
        for pat in (_FILENAME_STAR_RE, _FILENAME_QUOTED_RE, _FILENAME_PLAIN_RE):
            match = pat.search(disp)
            if match:
                value = match.group(1).strip()
                if pat is _FILENAME_STAR_RE:
                    parts = value.split("'", 2)
                    if len(parts) == 3:
                        value = parts[2]
                candidate = urllib.parse.unquote(value.strip('"').strip("'"))
                if candidate:
                    filename = candidate
                    break

    if not filename and req_hdr:
        first_line = req_hdr.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = first_line.split()
        if len(parts) >= 2:
            try:
                url_path = urllib.parse.urlsplit(parts[1]).path
            except ValueError:  # for example an unclosed "[" in the host
                url_path = parts[1].split("?", 1)[0]
            path_part = urllib.parse.unquote(url_path or "")
            leaf = path_part.rstrip("/").rsplit("/", 1)[-1]
            if leaf:
                filename = leaf

    return filename, declared_mime


def _collapse_jndi_obfuscation(text: str) -> str:
    """Iteratively collapse ${lower:...}, ${upper:...}, and ${...:-...} Log4Shell obfuscations."""
    cur = text
    for _ in range(6):
        nxt = _JNDI_LOWER_UPPER_RE.sub(r"\1", cur)
        nxt = _JNDI_DEFAULT_RE.sub(r"\1", nxt)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _collapse_path_obfuscation(text: str) -> str:
    """Iteratively normalize doubled path traversal tokens like ....// into ../."""
    cur = text
    for _ in range(6):
        nxt = cur.replace("....//", "../").replace("....\\\\", "..\\").replace(".././", "../")
        if nxt == cur:
            break
        cur = nxt
    return cur


def _shorten_char_ref(match: re.Match[str]) -> str:
    digits = match.group(1).lstrip("0") or "0"
    return f"&#{digits}" if len(digits) <= 7 else "\ufffd"


def detect_reqmod_exploit(http_req_hdr: bytes, http_req_body: bytes = b"") -> str | None:
    """Inspect bounded HTTP request headers and body for zero-day exploit signatures."""
    hdr_slice = (http_req_hdr or b"")[:MAX_HTTP_HEADER_BYTES]
    body_slice = (http_req_body or b"")[:MAX_REQMOD_INSPECT_BYTES]
    if not hdr_slice.strip() and not body_slice.strip():
        return None

    raw_blob = hdr_slice + b"\n" + body_slice
    decoded = raw_blob.decode("utf-8", errors="replace")
    unquoted_once = urllib.parse.unquote_plus(decoded)
    unquoted_twice = urllib.parse.unquote(unquoted_once)
    # html.unescape() raises ValueError on a reference with thousands of digits, and Squid lets a request
    # through when its scan fails. No character has a number above seven digits.
    html_decoded = html.unescape(_LONG_CHAR_REF_RE.sub(_shorten_char_ref, unquoted_twice))
    jndi_collapsed = _collapse_jndi_obfuscation(html_decoded)
    path_collapsed = _collapse_path_obfuscation(html_decoded)

    candidates = list(
        dict.fromkeys(
            (decoded, unquoted_once, unquoted_twice, html_decoded, jndi_collapsed, path_collapsed)
        )
    )

    for rule_name, pattern in _REQMOD_EXPLOIT_RULES:
        for text in candidates:
            if pattern.search(text):
                return rule_name
    return None


def _cdr_lite_reason(verdict: ScanVerdict) -> str | None:
    """Check whether ScanVerdict triggers strict CDR-Lite policy blocking."""
    details = verdict.details or {}
    reasons: list[str] = []
    for key in ("heuristic_reasons", "reasons"):
        val = details.get(key)
        if isinstance(val, (list, tuple)):
            reasons.extend(str(item) for item in val)

    for reason in reasons:
        base = reason.split(":", 1)[0].strip().lower()
        if base in _CDR_LITE_REASONS:
            return reason

    if details.get("mime_mismatch") is True:
        return "mime_mismatch"

    detected_type = str(details.get("detected_type", "")).lower()
    if detected_type in _CDR_LITE_ACTIVE_TYPES:
        return f"{detected_type}_executable"

    return None


def _build_block_html(filename: str, signature: str, reason: str) -> bytes:
    """Render an XSS-safe HTML 403 Forbidden block page."""
    safe_file = html.escape(filename or "unknown", quote=True)
    safe_sig = html.escape(signature or "Karamazov.Policy.Block", quote=True)
    safe_reason = html.escape(reason or "Blocked by Karamazov NGFW", quote=True)

    doc = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        "<title>403 Forbidden - Blocked by Karamazov NGFW</title>\n"
        "</head>\n"
        "<body>\n"
        "<h1>403 Forbidden - Blocked by Karamazov NGFW</h1>\n"
        f"<p><strong>File:</strong> {safe_file}</p>\n"
        f"<p><strong>Signature:</strong> {safe_sig}</p>\n"
        f"<p><strong>Reason:</strong> {safe_reason}</p>\n"
        "</body>\n"
        "</html>\n"
    )
    return doc.encode("utf-8")


def _build_403_icap_response(filename: str, signature: str, reason: str) -> bytes:
    """Wrap an HTTP 403 Forbidden page inside an ICAP/1.0 200 OK with exact offsets."""
    body_html = _build_block_html(filename=filename, signature=signature, reason=reason)
    http_403_hdr = (
        "HTTP/1.1 403 Forbidden\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body_html)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    res_body_offset = len(http_403_hdr)
    icap_hdr = (
        "ICAP/1.0 200 OK\r\n"
        f"ISTag: {ISTAG_VALUE}\r\n"
        f"Encapsulated: res-hdr=0, res-body={res_body_offset}\r\n"
        "\r\n"
    ).encode("ascii")
    chunked_body = (
        f"{len(body_html):x}\r\n".encode("ascii")
        + body_html
        + b"\r\n0\r\n\r\n"
    )
    return icap_hdr + http_403_hdr + chunked_body


def _build_204_response() -> bytes:
    return (
        "ICAP/1.0 204 No Content\r\n"
        f"ISTag: {ISTAG_VALUE}\r\n"
        "Encapsulated: null-body=0\r\n"
        "\r\n"
    ).encode("ascii")


def _build_echo_200_response(hdr_name: str, hdr_bytes: bytes, body_kind: str, body: bytes) -> bytes:
    """Re-emit original HTTP headers and body when client does not allow 204."""
    if not hdr_bytes:
        return (
            "ICAP/1.0 200 OK\r\n"
            f"ISTag: {ISTAG_VALUE}\r\n"
            "Encapsulated: null-body=0\r\n"
            "\r\n"
        ).encode("ascii")

    if body_kind in ("req-body", "res-body"):
        offset = len(hdr_bytes)
        icap_hdr = (
            "ICAP/1.0 200 OK\r\n"
            f"ISTag: {ISTAG_VALUE}\r\n"
            f"Encapsulated: {hdr_name}=0, {body_kind}={offset}\r\n"
            "\r\n"
        ).encode("ascii")
        if body:
            chunked = f"{len(body):x}\r\n".encode("ascii") + body + b"\r\n0\r\n\r\n"
        else:
            chunked = b"0\r\n\r\n"
        return icap_hdr + hdr_bytes + chunked

    icap_hdr = (
        "ICAP/1.0 200 OK\r\n"
        f"ISTag: {ISTAG_VALUE}\r\n"
        f"Encapsulated: {hdr_name}=0, null-body={len(hdr_bytes)}\r\n"
        "\r\n"
    ).encode("ascii")
    return icap_hdr + hdr_bytes


def _normalize_valid_ip(raw_ip: str) -> str | None:
    """Validate and normalize an IPv4/IPv6 address, rejecting zone IDs."""
    if not raw_ip or "%" in raw_ip:
        return None
    cleaned = raw_ip.strip()
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


class KaramazovICAPServer:
    """Multi-threaded RFC 3507 ICAP daemon for Squid REQMOD and RESPMOD inspection."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 1344,
        scanner: PipelineScanner | None = None,
        quarantine: QuarantineVault | None = None,
        enforcer_sender: Callable[[dict[str, Any]], Any] | None = None,
        cdr_lite_block: bool = False,
        block: bool = True,
        preview_size: int = DEFAULT_PREVIEW_SIZE,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        max_workers: int = DEFAULT_MAX_WORKERS,
        idle_timeout: float = DEFAULT_CONN_TIMEOUT_SEC,
        request_deadline: float = MAX_REQUEST_DEADLINE_SEC,
        conn_deadline: float = MAX_CONN_DEADLINE_SEC,
        max_requests_per_conn: int = MAX_REQUESTS_PER_CONN,
    ) -> None:
        if not isinstance(host, str):
            scanner = host  # type: ignore[assignment]
            host = "127.0.0.1"
        self.host = host
        self.port = int(port)
        self.scanner = scanner if scanner is not None else PipelineScanner()
        self.quarantine = quarantine
        self.enforcer_sender = enforcer_sender
        self.cdr_lite_block = bool(cdr_lite_block)
        # False in Monitor mode: scan, quarantine and log, but let everything through.
        self.block = bool(block)
        self.preview_size = int(preview_size)
        # AV invariant: never buffer more than 25 MiB per request, whatever avd.json says.
        self.max_body_bytes = max(1, min(DEFAULT_MAX_BODY_BYTES, int(max_body_bytes)))
        self.max_workers = max(1, int(max_workers))
        self.idle_timeout = float(idle_timeout)
        self.request_deadline = float(request_deadline)
        self.conn_deadline = float(conn_deadline)
        self.max_requests_per_conn = max(1, int(max_requests_per_conn))

        self._stop_event = threading.Event()
        self._conn_sem = threading.BoundedSemaphore(self.max_workers)
        self._conns_lock = threading.Lock()
        self._active_conns: set[socket.socket] = set()
        self._executor = ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="karamazov-icap",
        )

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(64)
        self._sock.settimeout(0.5)

    @property
    def server_port(self) -> int:
        return int(self._sock.getsockname()[1])

    def _read_chunk_sequence(self, reader: _ConnReader, body_buf: bytearray) -> bool:
        """Read one ICAP chunk sequence until 0-chunk; returns True if '; ieof' seen."""
        while True:
            line_raw = reader.read_until(b"\r\n", MAX_CHUNK_LINE_BYTES)
            line = line_raw[:-2].decode("ascii", errors="strict")
            parts = line.split(";")
            size_hex = parts[0].strip()
            if not _CHUNK_HEX_RE.match(size_hex):
                raise ICAPClientError("Invalid hex chunk size")
            chunk_size = int(size_hex, 16)

            exts = {ext.strip().lower() for ext in parts[1:] if ext.strip()}
            if chunk_size == 0:
                trailer_lines = 0
                trailer_bytes = 0
                while True:
                    trailer = reader.read_until(b"\r\n", MAX_CHUNK_LINE_BYTES)[:-2]
                    if trailer == b"":
                        break
                    trailer_lines += 1
                    trailer_bytes += len(trailer) + 2
                    if trailer_lines > MAX_TRAILER_LINES or trailer_bytes > MAX_TRAILER_BYTES:
                        raise ICAPClientError("ICAP chunk trailers exceed bounds")
                return "ieof" in exts

            if len(body_buf) + chunk_size > self.max_body_bytes:
                raise _PayloadTooLargeError("ICAP body exceeds max_body_bytes")

            chunk_data = reader.read_exact(chunk_size)
            crlf = reader.read_exact(2)
            if crlf != b"\r\n":
                raise ICAPClientError("Missing CRLF after chunk payload")
            body_buf.extend(chunk_data)

    def _read_encapsulated_message(
        self,
        reader: _ConnReader,
        conn: socket.socket,
    ) -> _ICAPMessage:
        """Parse an ICAP request, HTTP header slices, Preview negotiation, and body."""
        raw_icap_hdr = reader.read_until(
            b"\r\n\r\n",
            MAX_ICAP_HEADER_BYTES,
            allow_clean_eof_at_start=True,
        )
        lines = raw_icap_hdr[:-4].decode("latin-1").split("\r\n")
        if not lines or not lines[0].strip():
            raise ICAPClientError("Empty ICAP request line")

        req_parts = lines[0].strip().split()
        if len(req_parts) != 3:
            raise ICAPClientError("Malformed ICAP request line")
        method = req_parts[0].upper()
        uri = req_parts[1]
        version = req_parts[2].upper()
        if not version.startswith("ICAP/1."):
            raise ICAPClientError("Unsupported ICAP version")

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if method == "OPTIONS" and "encapsulated" not in headers:
            return _ICAPMessage(
                method=method,
                uri=uri,
                version=version,
                headers=headers,
                req_hdr=b"",
                res_hdr=b"",
                body=b"",
                body_kind="null-body",
                saw_ieof=False,
            )

        sections = _parse_encapsulated_header(headers.get("encapsulated", ""))
        total_hdr_bytes = sections[-1][1]
        last_name = sections[-1][0]
        header_blob = reader.read_exact(total_hdr_bytes)

        req_hdr = b""
        res_hdr = b""
        for idx, (sec_name, sec_off) in enumerate(sections):
            if sec_name in ("req-body", "res-body", "null-body"):
                continue
            next_off = sections[idx + 1][1] if idx + 1 < len(sections) else total_hdr_bytes
            slice_bytes = header_blob[sec_off:next_off]
            if sec_name == "req-hdr":
                req_hdr = slice_bytes
            elif sec_name == "res-hdr":
                res_hdr = slice_bytes

        body_kind = last_name if last_name in ("req-body", "res-body", "null-body") else "null-body"
        if body_kind == "null-body":
            return _ICAPMessage(
                method=method,
                uri=uri,
                version=version,
                headers=headers,
                req_hdr=req_hdr,
                res_hdr=res_hdr,
                body=b"",
                body_kind="null-body",
                saw_ieof=False,
            )

        body_buf = bytearray()
        has_preview = "preview" in headers
        saw_ieof = self._read_chunk_sequence(reader, body_buf)

        # RFC 3507 Section 4.5: NEVER send 100 Continue if preview ended with '; ieof'.
        if has_preview and not saw_ieof:
            conn.sendall(b"ICAP/1.0 100 Continue\r\n\r\n")
            self._read_chunk_sequence(reader, body_buf)

        return _ICAPMessage(
            method=method,
            uri=uri,
            version=version,
            headers=headers,
            req_hdr=req_hdr,
            res_hdr=res_hdr,
            body=bytes(body_buf),
            body_kind=body_kind,
            saw_ieof=saw_ieof,
        )

    def _handle_options(self) -> bytes:
        return (
            "ICAP/1.0 200 OK\r\n"
            "Methods: REQMOD, RESPMOD\r\n"
            "Service: Karamazov-ICAP/1.0\r\n"
            f"ISTag: {ISTAG_VALUE}\r\n"
            f"Preview: {self.preview_size}\r\n"
            "Allow: 204\r\n"
            "Transfer-Preview: *\r\n"
            f"Max-Connections: {self.max_workers}\r\n"
            "Encapsulated: null-body=0\r\n"
            "\r\n"
        ).encode("ascii")

    def _notify_kill_state(self, client_ip: str) -> None:
        if self.enforcer_sender is None:
            return
        normalized = _normalize_valid_ip(client_ip)
        if normalized is None:
            return
        try:
            self.enforcer_sender({"action": "kill_state", "ip": normalized})
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("Enforcer kill_state failed: %s", exc)

    def _allow_204(self, msg: _ICAPMessage) -> bool:
        raw_allow = msg.headers.get("allow")
        if raw_allow is None:
            return False
        tokens = {tok.strip() for tok in raw_allow.split(",") if tok.strip()}
        return "204" in tokens

    def _pass(self, msg: _ICAPMessage, kind: str, header: bytes) -> bytes:
        """Let the message through unchanged."""
        if self._allow_204(msg):
            return _build_204_response()
        return _build_echo_200_response(kind, header, msg.body_kind, msg.body)

    def _refuse(self, msg: _ICAPMessage, kind: str, header: bytes, filename: str, signature: str, reason: str,
                cut: bool = True) -> bytes:
        """Answer with the block page and cut the client's connections; in Monitor mode only log it."""
        client_ip = _normalize_valid_ip(msg.headers.get("x-client-ip", "")) or ""
        if not self.block:
            LOGGER.warning("Monitor mode, would have blocked for %s: %r (%s)", client_ip or "unknown", filename[:200], signature)
            return self._pass(msg, kind, header)
        if client_ip and cut:
            self._notify_kill_state(client_ip)
        return _build_403_icap_response(filename=filename, signature=signature, reason=reason)

    def _handle_reqmod(self, msg: _ICAPMessage) -> bytes:
        rule_hit = detect_reqmod_exploit(msg.req_hdr, msg.body)
        if rule_hit is None:
            return self._pass(msg, "req-hdr", msg.req_hdr)
        filename, _ = _extract_filename_and_mime(msg.req_hdr, b"")
        return self._refuse(msg, "req-hdr", msg.req_hdr, filename or msg.uri, rule_hit,
                            f"Blocked by Karamazov REQMOD ({rule_hit})")

    def _handle_respmod(self, msg: _ICAPMessage) -> bytes:
        filename, declared_mime = _extract_filename_and_mime(msg.req_hdr, msg.res_hdr)
        bodies, unread = _decode_content(msg.res_hdr, msg.body, self.max_body_bytes)
        for body in bodies:
            refusal = self._scan_body(msg, body, filename, declared_mime)
            if refusal is not None:
                return refusal
        if unread:  # not known to be harmful, so the client keeps its other connections
            LOGGER.warning("A download could not be scanned: %r (%s)", filename[:200], unread)
            return self._refuse(msg, "res-hdr", msg.res_hdr, filename, "Karamazov.Unscannable",
                                f"The download could not be scanned: {unread}", cut=False)
        return self._pass(msg, "res-hdr", msg.res_hdr)

    def _scan_body(self, msg: _ICAPMessage, body: bytes, filename: str, declared_mime: str) -> bytes | None:
        """The answer that refuses this body, or None if nothing was found."""
        verdict = self.scanner.scan_bytes(
            body,
            filename=filename,
            declared_mime=declared_mime,
        )
        if verdict.malicious:
            if self.quarantine is not None:
                try:
                    self.quarantine.quarantine_bytes(
                        body,
                        filename=filename,
                        reason=verdict.signature,
                        stage=verdict.stage,
                        score=verdict.score,
                        src_ip=_normalize_valid_ip(msg.headers.get("x-client-ip", "")) or "",
                    )
                except (OSError, ValueError) as exc:
                    LOGGER.error("Quarantine write failed (verdict still applies): %s", exc)
            return self._refuse(msg, "res-hdr", msg.res_hdr, filename, verdict.signature,
                                f"Malware detected at stage {verdict.stage}")

        cdr_reason = _cdr_lite_reason(verdict) if self.cdr_lite_block else None
        if cdr_reason is not None:
            return self._refuse(msg, "res-hdr", msg.res_hdr, filename, f"CDRLite.{cdr_reason}",
                                f"Blocked by CDR-Lite policy ({cdr_reason})")
        return None

    def _handle_client(self, conn: socket.socket) -> None:
        try:
            conn_deadline_at = time.monotonic() + self.conn_deadline
            reader = _ConnReader(
                conn,
                idle_timeout=self.idle_timeout,
                conn_deadline_at=conn_deadline_at,
            )
            for _ in range(self.max_requests_per_conn):
                if self._stop_event.is_set() or time.monotonic() >= conn_deadline_at:
                    break
                req_deadline_at = min(conn_deadline_at, time.monotonic() + self.request_deadline)
                reader.set_request_deadline(req_deadline_at)
                try:
                    msg = self._read_encapsulated_message(reader, conn)
                except _CleanEOFError:
                    break
                except _PayloadTooLargeError:
                    conn.settimeout(self.idle_timeout)
                    conn.sendall(
                        (
                            "ICAP/1.0 413 Payload Too Large\r\n"
                            f"ISTag: {ISTAG_VALUE}\r\n"
                            "Encapsulated: null-body=0\r\n"
                            "\r\n"
                        ).encode("ascii")
                    )
                    break
                except (ICAPClientError, UnicodeDecodeError):
                    conn.settimeout(self.idle_timeout)
                    conn.sendall(
                        (
                            "ICAP/1.0 400 Bad Request\r\n"
                            f"ISTag: {ISTAG_VALUE}\r\n"
                            "Encapsulated: null-body=0\r\n"
                            "\r\n"
                        ).encode("ascii")
                    )
                    break

                conn.settimeout(self.idle_timeout)
                if msg.method == "OPTIONS":
                    conn.sendall(self._handle_options())
                elif msg.method == "REQMOD":
                    conn.sendall(self._handle_reqmod(msg))
                elif msg.method == "RESPMOD":
                    conn.sendall(self._handle_respmod(msg))
                else:
                    conn.sendall(
                        (
                            "ICAP/1.0 405 Method Not Allowed\r\n"
                            f"ISTag: {ISTAG_VALUE}\r\n"
                            "Encapsulated: null-body=0\r\n"
                            "\r\n"
                        ).encode("ascii")
                    )
        except OSError:
            pass
        except Exception:  # noqa: BLE001 - tell the proxy instead of hanging up, and keep the reason
            LOGGER.exception("A web proxy request could not be scanned")
            try:
                conn.settimeout(self.idle_timeout)
                conn.sendall(
                    (
                        "ICAP/1.0 500 Server Error\r\n"
                        f"ISTag: {ISTAG_VALUE}\r\n"
                        "Encapsulated: null-body=0\r\n"
                        "\r\n"
                    ).encode("ascii")
                )
            except OSError:
                pass
        finally:
            with self._conns_lock:
                self._active_conns.discard(conn)
            try:
                conn.close()
            except OSError:
                pass
            self._conn_sem.release()

    def serve_forever(self) -> None:
        """Accept ICAP connections and dispatch on bounded worker pool until shutdown."""
        while not self._stop_event.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break

            if not self._conn_sem.acquire(timeout=0.5):
                try:
                    conn.settimeout(1.0)
                    conn.sendall(
                        (
                            "ICAP/1.0 503 Service Unavailable\r\n"
                            f"ISTag: {ISTAG_VALUE}\r\n"
                            "Encapsulated: null-body=0\r\n"
                            "\r\n"
                        ).encode("ascii")
                    )
                except OSError:
                    pass
                try:
                    conn.close()
                except OSError:
                    pass
                continue

            with self._conns_lock:
                self._active_conns.add(conn)
            try:
                self._executor.submit(self._handle_client, conn)
            except RuntimeError:
                with self._conns_lock:
                    self._active_conns.discard(conn)
                self._conn_sem.release()
                try:
                    conn.close()
                except OSError:
                    pass
                break

    def shutdown(self) -> None:
        """Stop accept loop, tear down active client sockets, and join worker threads."""
        self._stop_event.set()
        try:
            self._sock.close()
        except OSError:
            pass
        with self._conns_lock:
            active = list(self._active_conns)
        for conn in active:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                conn.close()
            except OSError:
                pass
        self._executor.shutdown(wait=True, cancel_futures=False)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for karamazov-icapd inline RFC 3507 ICAP server."""
    parser = argparse.ArgumentParser(description="Karamazov NGFW RFC 3507 ICAP server")
    parser.add_argument("--config", default=str(DEFAULT_AVD_CONFIG))
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    cfg = load_avd_config(Path(args.config))
    host = args.host or str(cfg.get("icap_listen_host", "127.0.0.1"))
    port = args.port if args.port is not None else int(cfg.get("icap_listen_port", 1344))
    scanner = build_scanner_from_config(cfg)
    quarantine = QuarantineVault(
        vault_dir=str(cfg.get("quarantine_dir", "/var/db/karamazov/quarantine")),
        max_vault_bytes=int(cfg.get("quarantine_max_bytes", 500 * 1024 * 1024)),
    )
    server = KaramazovICAPServer(
        host=host,
        port=port,
        scanner=scanner,
        quarantine=quarantine,
        enforcer_sender=default_enforcer_sender if enforcing(cfg) else None,
        block=enforcing(cfg),
        cdr_lite_block=bool(cfg.get("cdr_lite_enabled", True)),
        preview_size=int(cfg.get("icap_preview_size", DEFAULT_PREVIEW_SIZE)),
        max_body_bytes=int(cfg.get("max_scan_bytes", DEFAULT_MAX_BODY_BYTES)),
    )

    def _handle_sig(_signum: int, _frame: Any) -> None:
        server.shutdown()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)
    try:
        server.serve_forever()
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
