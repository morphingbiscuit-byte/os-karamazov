#!/usr/bin/env python3
"""Strict RFC 3507 ICAP server (REQMOD/RESPMOD) for Squid pre-delivery scanning."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import html
import ipaddress
import logging
import os
from pathlib import Path
import re
import signal
import socket
import threading
import time
from typing import Any, Callable
import urllib.parse
import zlib

from file_heuristics import only_text
from quarantine import QuarantineVault
from scan_load import ScanProcesses, Shares, client_key, physical_memory
from scanner import (
    ClamdWatch,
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
DEFAULT_MAX_WORKERS = 256
DEFAULT_CONN_TIMEOUT_SEC = 30.0
MAX_REQUEST_DEADLINE_SEC = 30.0
MAX_CONN_DEADLINE_SEC = 120.0
# A request gets more time while its body arrives at this speed at least, up to the longest time.
MIN_BYTES_PER_SEC = 8192
MIN_STREAM_BYTES_PER_SEC = 2048  # of a body that is only passed on; slow music needs four times as much
LONGEST_REQUEST_SEC = 600.0
# Text up to this size, also once unpacked, is scanned in the server itself; everything else in processes.
LIGHT_BODY_BYTES = 64 * 1024
LIGHT_UNPACKED_BYTES = 256 * 1024
MEMORY_WAIT_SEC = 5.0
SCAN_WAIT_SEC = 12.0
SCAN_TIMEOUT_SEC = 28.0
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
    "pdf_runs_something",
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

_PART_RE = re.compile(rb"HTTP/\d(?:\.\d)?\s+206\b", re.IGNORECASE)
_LONG_CHAR_REF_RE = re.compile(r"&#([0-9]{8,})")
_JNDI_LOWER_UPPER_RE = re.compile(r"\$\{(?:lower|upper):([^{}]{1,16})\}", re.IGNORECASE)
_JNDI_DEFAULT_RE = re.compile(r"\$\{[^{}]{0,24}:-([^{}]{0,16})\}")

# "Western Union select branch", "a dog; cat comes" and "fields=name|id" are ordinary text. So a word that is also English
# or the name of a field needs what follows it in an attack, or a value and not a word in front.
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
            r"(?:\bunion(?:\s|/\*[^*]*\*/)+(?:all(?:\s|/\*[^*]*\*/)+|distinct\s+)?select(?:\s|/\*[^*]*\*/)*"
            r"(?:[\d'\"(*@~+-]|null\b|(?:[\w.`]{1,64}\s{0,8},\s{0,8}){1,64}[\w.`]{1,64}\s{1,8}from\b|[\w.`]{1,64}(?:\(|\s{1,8}from\b))|"
            r"\bunion(?:/\*[^*]*\*/|(?:\s+all)?\s+select/\*)|"
            r"(?:'\s*|\b)or\s+(?:'1'\s*=\s*'1'|1\s*=\s*1)\b|"
            r"\bwaitfor\s+delay\b|(?:\b(?:and|or|xor|if|then|else|select|by|where)\b[\s(]{0,8}|[-*/^&|,;=]|[\d'\")]\s{0,8}\+)\s{0,8}sleep\s*\(\s*\d+\s*\)|;--\s*$)",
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
            r";\s*(?:whoami\b(?!\s*=)|(?:curl|wget|cat|nc)(?:\$\{?ifs|\s*<|\s+(?:[-/~.$*\"'`\d]|https?:|ftp:|[\w-]{1,64}[./]\w)))|"
            r";\s*id(?:\s*(?:$|[&#|\r\n]|http/\d)|;(?! (?!http/))|\s+-[a-zA-Z])|"  # "; id; " is a cookie
            r"\|\s*(?:whoami|/bin/(?:ba)?sh)\b(?!\s*=)|"
            r"(?<![a-z_])\|\s*(?:id|(?:ba)?sh)(?:\s*(?:$|[&#|;\r\n]|http/\d)|\s+-[a-z])|"
            r"\b(?:curl|wget|echo|printf|base64)\b[^\r\n|]{1,512}\|\s*(?:ba)?sh\b(?!\s*=)|"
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

_SHORT_RULES = frozenset({"reqmod_cmd_injection", "reqmod_sqli"})
_CONTROL_BYTES = bytes(b for b in range(32) if b not in b"\t\n\r")
_READABLE_RUN_RE = re.compile(rb"[\t\n\r\x20-\x7e]{12,}")

_FILENAME_STAR_RE = re.compile(r"filename\*\s*=([^;\r\n]+)", re.IGNORECASE)
_FILENAME_QUOTED_RE = re.compile(r'filename\s*=\s*"([^"\r\n]+)"', re.IGNORECASE)
_FILENAME_PLAIN_RE = re.compile(r"filename\s*=\s*([^;\r\n]+)", re.IGNORECASE)


class ICAPClientError(Exception):
    """Raised on malformed RFC 3507 framing, headers, or bounds violations."""


class _Unscannable(Exception):
    """The body cannot be read or scanned as a whole; the text says why, for the person who wanted it."""

    def __init__(self, why: str, status: str) -> None:
        super().__init__(why)
        self.status = status


_TOO_LARGE = "it is larger than the limit for scanning"
_STOPPED = "it arrived too slowly or stopped halfway"
_BUSY = "the scanner is busy with other downloads, please try again"
_FAILED = "the scan failed"
_PART = "it is only a part of a file"
_TOO_LARGE_UNPACKED = "too large once unpacked"


@dataclass(frozen=True)
class _ICAPMessage:
    method: str
    uri: str
    version: str
    headers: dict[str, str]
    req_hdr: bytes
    res_hdr: bytes
    body: bytes | bytearray
    body_kind: str
    rest: _ChunkedBody | None = None  # what has not been read yet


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
        self._longest_at = 0.0
        self._buf = bytearray()

    def wait_for_request(self) -> bool:
        """Whether another request has begun before the peer hung up or the time for the connection was over."""
        self._req_deadline_at = None
        return bool(self._buf) or self._fill()

    def set_request_deadline(self, req_deadline_at: float) -> None:
        self._req_deadline_at = req_deadline_at
        self._longest_at = max(req_deadline_at, time.monotonic() + LONGEST_REQUEST_SEC)

    def _apply_deadline_timeout(self) -> None:
        ends = self._conn_deadline_at if self._req_deadline_at is None else min(self._req_deadline_at, self._longest_at)
        remaining = ends - time.monotonic()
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
                raise ICAPClientError("Unexpected EOF while reading frame")

    def read_some(self, n: int) -> bytes:
        """Between 1 and n bytes of a body, which earns the request more time."""
        if not self._buf and not self._fill():
            raise ICAPClientError("Unexpected EOF during fixed read")
        out = bytes(self._buf[:n])
        del self._buf[:n]
        if self._req_deadline_at is not None:
            self._req_deadline_at += len(out) / MIN_BYTES_PER_SEC
        return out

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


class _ChunkedBody:
    """An ICAP body, read piece by piece."""

    def __init__(self, reader: _ConnReader, preview: bool) -> None:
        self._reader = reader
        self.preview = preview  # the rest comes only when asked for
        self.left = 0  # of the present chunk
        self.done = False
        self.ieof = False

    def read(self, room: int | None = None) -> bytes:
        """The next piece, or nothing at the end of the preview or of the body. A chunk larger than room is not read."""
        if self.done:
            return b""
        if self.left == 0:
            line = self._reader.read_until(b"\r\n", MAX_CHUNK_LINE_BYTES)[:-2].decode("ascii", errors="strict")
            parts = line.split(";")
            size_hex = parts[0].strip()
            if not _CHUNK_HEX_RE.match(size_hex):
                raise ICAPClientError("Invalid hex chunk size")
            self.left = int(size_hex, 16)
            if self.left == 0:
                self._skip_trailers()
                self.ieof = "ieof" in {ext.strip().lower() for ext in parts[1:]}
                self.done = True
                return b""
        if room is not None and self.left > room:
            raise _Unscannable(_TOO_LARGE, "403 Forbidden")
        piece = self._reader.read_some(min(self.left, 65536))
        self.left -= len(piece)
        if self.left == 0 and self._reader.read_exact(2) != b"\r\n":
            raise ICAPClientError("Missing CRLF after chunk payload")
        return piece

    def allow(self, seconds: float) -> float:
        """Give the rest of the body this much time, from now on."""
        ends = time.monotonic() + seconds
        self._reader.set_request_deadline(ends)
        return ends

    def _skip_trailers(self) -> None:
        trailer_lines = 0
        trailer_bytes = 0
        while True:
            trailer = self._reader.read_until(b"\r\n", MAX_CHUNK_LINE_BYTES)[:-2]
            if trailer == b"":
                return
            trailer_lines += 1
            trailer_bytes += len(trailer) + 2
            if trailer_lines > MAX_TRAILER_LINES or trailer_bytes > MAX_TRAILER_BYTES:
                raise ICAPClientError("ICAP chunk trailers exceed bounds")


class _Memory:
    """What one request holds of the memory for bodies."""

    def __init__(self, shares: Shares, who: str) -> None:
        self._shares, self._who = shares, who
        self._held = 0

    def need(self, size: int) -> None:
        while self._held < size:
            step = 65536 if self._held < 1 << 20 else 1 << 20
            if not self._shares.take(self._who, step, MEMORY_WAIT_SEC):
                raise _Unscannable(_BUSY, "503 Service Unavailable")
            self._held += step

    def release(self) -> None:
        self._shares.give(self._who, self._held)
        self._held = 0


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


def _inflate(data: bytes | bytearray, wbits: int, limit: int) -> tuple[bytes, bool, bool]:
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


def _decode_content(res_hdr: bytes, body: bytes | bytearray, limit: int) -> tuple[list[bytes | bytearray], str]:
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
    plain: bytes | bytearray = body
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
            return [plain, body], _TOO_LARGE_UNPACKED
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

    everything = _spellings(hdr_slice + b"\n" + body_slice)
    readable = everything
    controls = len(body_slice) - len(body_slice.translate(None, _CONTROL_BYTES))
    if controls > len(body_slice) // 50 and b"form-urlencoded" not in hdr_slice.lower():
        # A photo or an archive. In 256 KB of it a pair such as "|sh" or ";--" turns up by chance, in half of all uploads.
        readable = _spellings(hdr_slice + b"\n" + b"\n".join(_READABLE_RUN_RE.findall(body_slice)))

    for rule_name, pattern in _REQMOD_EXPLOIT_RULES:
        for text in readable if rule_name in _SHORT_RULES else everything:
            if pattern.search(text):
                return rule_name
    return None


def _spellings(raw_blob: bytes) -> list[str]:
    """The text as sent, and without the usual disguises."""
    decoded = raw_blob.decode("utf-8", errors="replace")
    unquoted_once = urllib.parse.unquote_plus(decoded)
    unquoted_twice = urllib.parse.unquote(unquoted_once)
    # html.unescape() raises ValueError on a reference with thousands of digits, and Squid lets a request
    # through when its scan fails. No character has a number above seven digits.
    html_decoded = html.unescape(_LONG_CHAR_REF_RE.sub(_shorten_char_ref, unquoted_twice))
    jndi_collapsed = _collapse_jndi_obfuscation(html_decoded)
    path_collapsed = _collapse_path_obfuscation(html_decoded)
    return list(dict.fromkeys((decoded, unquoted_once, unquoted_twice, html_decoded, jndi_collapsed, path_collapsed)))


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
        # One such word is in many older pages and libraries, which ask for ActiveXObject where the browser is that old.
        if base in _CDR_LITE_REASONS and reason != "obfuscated_script:1":
            return reason

    if details.get("mime_mismatch") is True:
        return "mime_mismatch"

    detected_type = str(details.get("detected_type", "")).lower()
    if detected_type in _CDR_LITE_ACTIVE_TYPES:
        return f"{detected_type}_executable"

    return None


def _build_block_html(filename: str, signature: str, reason: str, status: str = "403 Forbidden") -> bytes:
    """Render an XSS-safe HTML block page."""
    safe_file = html.escape(filename or "unknown", quote=True)
    safe_sig = html.escape(signature or "Karamazov.Policy.Block", quote=True)
    safe_reason = html.escape(reason or "Blocked by Karamazov NGFW", quote=True)

    doc = (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        f"<title>{status} - Blocked by Karamazov NGFW</title>\n"
        "</head>\n"
        "<body>\n"
        f"<h1>{status} - Blocked by Karamazov NGFW</h1>\n"
        f"<p><strong>File:</strong> {safe_file}</p>\n"
        f"<p><strong>Signature:</strong> {safe_sig}</p>\n"
        f"<p><strong>Reason:</strong> {safe_reason}</p>\n"
        "</body>\n"
        "</html>\n"
    )
    return doc.encode("utf-8")


def _build_403_icap_response(filename: str, signature: str, reason: str, status: str = "403 Forbidden") -> bytes:
    """Wrap a block page inside an ICAP/1.0 200 OK with exact offsets."""
    body_html = _build_block_html(filename=filename, signature=signature, reason=reason, status=status)
    http_403_hdr = (
        f"HTTP/1.1 {status}\r\n"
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


def _build_echo_200_response(hdr_name: str, hdr_bytes: bytes, body_kind: str, body: bytes | bytearray) -> bytes:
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


def _bare_response(status: str) -> bytes:
    return f"ICAP/1.0 {status}\r\nISTag: {ISTAG_VALUE}\r\nEncapsulated: null-body=0\r\n\r\n".encode("ascii")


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
        body_memory: int | None = None,
        scans_at_once: int | None = None,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.scanner = scanner if scanner is not None else PipelineScanner()
        self.quarantine = quarantine
        self.enforcer_sender = enforcer_sender
        self.clamd_watch = ClamdWatch()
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

        # No client gets more than a part: a quarter of the connections, half of the memory, all scans but one.
        ram = physical_memory()
        memory = min(512 << 20, ram // 8) if body_memory is None else body_memory
        memory = max(2 * self.max_body_bytes + (4 << 20), memory)
        scans = max(1, min(8, os.cpu_count() or 1, ram >> 30) if scans_at_once is None else scans_at_once)
        self._busy = Shares(self.max_workers, max(1, self.max_workers // 4))
        self._memory = Shares(memory, memory // 2)
        self._scans = Shares(scans, max(1, scans - 1))
        # Small files take milliseconds. They do not wait for large ones.
        self._small_scans = Shares(2 * scans + 2, 2 * scans)
        # First of all, while this process holds no socket and no other thread of its own.
        self._processes = ScanProcesses(self._heavy_scan, self._before_scan)

        self._stop_event = threading.Event()
        self._conn_sem = threading.BoundedSemaphore(self.max_workers)
        self._conns_lock = threading.Lock()
        self._active_conns: set[socket.socket] = set()
        self._idle: dict[socket.socket, None] = {}  # waiting for a request, the longest first
        self._executor = ThreadPoolExecutor(
            max_workers=self.max_workers,
            thread_name_prefix="karamazov-icap",
        )

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(256)
        self._sock.settimeout(0.5)

    @property
    def server_port(self) -> int:
        return int(self._sock.getsockname()[1])

    def _read_head(self, reader: _ConnReader) -> _ICAPMessage:
        """Parse an ICAP request and the HTTP header slices in it."""
        raw_icap_hdr = reader.read_until(
            b"\r\n\r\n",
            MAX_ICAP_HEADER_BYTES,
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
            )

        return _ICAPMessage(
            method=method,
            uri=uri,
            version=version,
            headers=headers,
            req_hdr=req_hdr,
            res_hdr=res_hdr,
            body=bytearray(),
            body_kind=body_kind,
            rest=_ChunkedBody(reader, "preview" in headers),
        )

    def _read_body(self, conn: socket.socket, msg: _ICAPMessage, memory: _Memory) -> None:
        """Read the body, of an upload only the part that is looked at."""
        body, rest = msg.body, msg.rest
        assert isinstance(body, bytearray) and rest is not None
        upload = msg.method == "REQMOD"
        while True:
            try:
                piece = rest.read(None if upload else self.max_body_bytes - len(body))
            except TimeoutError:
                raise _Unscannable(_STOPPED, "504 Gateway Timeout") from None
            if not piece:
                # RFC 3507 Section 4.5: NEVER send 100 Continue if preview ended with '; ieof'.
                if not rest.preview or rest.ieof:
                    return
                if not upload and self._stated_length(msg) > self.max_body_bytes:
                    raise _Unscannable(_TOO_LARGE, "403 Forbidden")
                conn.sendall(b"ICAP/1.0 100 Continue\r\n\r\n")
                rest.preview = rest.done = False
                continue
            body += piece  # first, because a message that is let through all the same needs all of it
            memory.need(len(body))
            if upload and len(body) >= MAX_REQMOD_INSPECT_BYTES:
                return

    @staticmethod
    def _stated_length(msg: _ICAPMessage) -> int:
        value = _parse_http_headers(msg.res_hdr).get("content-length", "")
        return int(value) if value.isascii() and value.isdigit() and len(value) < 20 else 0

    def _relay(self, conn: socket.socket, msg: _ICAPMessage) -> None:
        """Let a message through, with the part of its body that has not arrived yet."""
        rest = msg.rest
        name, header = ("res-hdr", msg.res_hdr) if msg.method == "RESPMOD" else ("req-hdr", msg.req_hdr)
        if rest is None or rest.done:
            if self._allow_204(msg) or (rest is not None and rest.preview):
                conn.sendall(_build_204_response())
                return
        if rest is None or not header:
            conn.sendall(_build_echo_200_response(name, header, msg.body_kind, msg.body))
            return
        conn.sendall(f"ICAP/1.0 200 OK\r\nISTag: {ISTAG_VALUE}\r\nEncapsulated: {name}=0, {msg.body_kind}={len(header)}\r\n\r\n"
                     .encode("ascii") + header)
        # As fast as the person's own connection takes it, which may be much slower than the scan. A large
        # download may last for hours; one that hardly moves ends, because it holds a place others need.
        ends = rest.allow(LONGEST_REQUEST_SEC)
        moved = 0
        with memoryview(msg.body) as body:
            for at in range(0, len(body), 65536):
                self._send_piece(conn, body[at : at + 65536], ends)
        while piece := rest.read():
            self._send_piece(conn, piece, ends)
            moved += len(piece)
            if moved >= LONGEST_REQUEST_SEC * MIN_STREAM_BYTES_PER_SEC:
                ends, moved = rest.allow(LONGEST_REQUEST_SEC), 0
        conn.sendall(b"0\r\n\r\n")

    def _send_piece(self, conn: socket.socket, piece: bytes | memoryview, ends: float) -> None:
        if time.monotonic() >= ends:
            raise TimeoutError
        conn.settimeout(self.idle_timeout)
        conn.sendall(b"%x\r\n%b\r\n" % (len(piece), piece))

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
                cut: bool = True, status: str = "403 Forbidden") -> bytes:
        """Answer with the block page and cut the client's connections; in Monitor mode only log it.

        A request does not cut anything: any web page can make its visitor's browser send one."""
        client_ip = _normalize_valid_ip(msg.headers.get("x-client-ip", "")) or ""
        if not self.block:
            LOGGER.warning("Monitor mode, would have blocked for %s: %r (%s)", client_ip or "unknown", filename[:200], signature)
            return self._pass(msg, kind, header)
        if client_ip and cut:
            self._notify_kill_state(client_ip)
        return _build_403_icap_response(filename=filename, signature=signature, reason=reason, status=status)

    def _refuse_unscanned(self, msg: _ICAPMessage, why: str, status: str = "403 Forbidden") -> bytes:
        """Nobody knows that it is harmful, so the client keeps its other connections."""
        kind, header = ("req-hdr", msg.req_hdr) if msg.method == "REQMOD" else ("res-hdr", msg.res_hdr)
        filename, _ = _extract_filename_and_mime(msg.req_hdr, msg.res_hdr)
        what = "upload" if msg.method == "REQMOD" else "download"
        LOGGER.warning("The %s could not be scanned: %r (%s)", what, filename[:200], why)
        return self._refuse(msg, kind, header, filename, "Karamazov.Unscannable",
                            f"The {what} could not be scanned: {why}", cut=False, status=status)

    def _judge_reqmod(self, msg: _ICAPMessage) -> bytes | None:
        if len(msg.body) <= LIGHT_BODY_BYTES:
            rule_hit = detect_reqmod_exploit(msg.req_hdr, msg.body)
        else:
            rule_hit, _ = self._in_process(msg, {"req_hdr": msg.req_hdr.decode("latin-1")})
        if rule_hit is None:
            return None
        filename, _ = _extract_filename_and_mime(msg.req_hdr, b"")
        return self._refuse(msg, "req-hdr", msg.req_hdr, filename or msg.uri, rule_hit,
                            f"Blocked by Karamazov REQMOD ({rule_hit})", cut=False)

    def _judge_respmod(self, msg: _ICAPMessage) -> bytes | None:
        """The answer that refuses this download, or None."""
        if _PART_RE.match(msg.res_hdr):  # nobody can judge a piece, and the client puts the pieces together
            return self._refuse_unscanned(msg, _PART)
        filename, declared_mime = _extract_filename_and_mime(msg.req_hdr, msg.res_hdr)
        if len(msg.body) <= LIGHT_BODY_BYTES:
            bodies, unread = _decode_content(msg.res_hdr, msg.body, LIGHT_UNPACKED_BYTES)
            if unread != _TOO_LARGE_UNPACKED and all(only_text(b) for b in bodies):
                return self._respmod_answer(msg, filename, *self._scan_bodies(bodies, unread, filename, declared_mime))
        info = {"res_hdr": msg.res_hdr.decode("latin-1"), "filename": filename, "mime": declared_mime}
        clamd = 2 if b"content-encoding" in msg.res_hdr.lower() else 1
        found, body = self._in_process(msg, info, clamd)
        if found is not None and found.get("clamd_lost"):  # it may have waited too long for the other checks
            again, body = self._in_process(msg, {**info, "clamd_only": "1"}, clamd)
            found = again if again and "signature" in again else {"unread": found["unread"], **(again or {})} if "unread" in found else again
        return self._respmod_answer(msg, filename, found, body)

    def _in_process(self, msg: _ICAPMessage, info: dict[str, str], clamd: int = 0) -> tuple[Any, bytes]:
        """What _heavy_scan() returns, when it is this client's turn. clamd: how many times it may have to ask ClamAV."""
        who = client_key(msg.headers.get("x-client-ip", ""))
        shares = self._small_scans if len(msg.body) <= LIGHT_BODY_BYTES else self._scans
        if not shares.take(who, 1, SCAN_WAIT_SEC):
            raise _Unscannable(_BUSY, "503 Service Unavailable")
        connect = getattr(self.scanner, "clamd_connections", None)
        connections = connect(clamd) if connect is not None and clamd else []
        try:
            return self._processes.run(info, msg.body, SCAN_TIMEOUT_SEC, connections, self.max_body_bytes)
        except (OSError, EOFError, ValueError) as exc:
            LOGGER.exception("A scan did not finish")
            if not self._processes.alive():  # the watchdog starts this service again
                LOGGER.error("No more scans can be started, so the server ends")
                self._stop_event.set()
            raise _Unscannable(_FAILED, "500 Internal Server Error") from exc
        finally:
            for conn in connections:
                conn.close()
            shares.give(who, 1)

    def _respmod_answer(self, msg: _ICAPMessage, filename: str, found: dict[str, Any] | None, body: bytes) -> bytes | None:
        """body: the harmful file."""
        if found is None:
            return None
        if "clamd_error" in found:
            self.clamd_watch.failed(str(found["clamd_error"]))
        if "unread" in found:
            return self._refuse_unscanned(msg, found["unread"])
        if "signature" not in found:
            return None
        if body and self.quarantine is not None:
            try:
                self.quarantine.quarantine_bytes(
                    body,
                    filename=filename,
                    reason=found["signature"],
                    stage=found["stage"],
                    score=found["score"],
                    src_ip=_normalize_valid_ip(msg.headers.get("x-client-ip", "")) or "",
                )
            except (OSError, ValueError) as exc:
                LOGGER.error("Quarantine write failed (verdict still applies): %s", exc)
        return self._refuse(msg, "res-hdr", msg.res_hdr, filename, found["signature"], found["reason"])

    def _before_scan(self) -> None:
        """In the process that makes the others: read changed lists and rules once, not in every scan."""
        prepare = getattr(self.scanner, "prepare", None)
        if prepare is not None:
            prepare()

    def _heavy_scan(self, info: dict[str, str], body: bytearray, clamd: list[socket.socket]) -> tuple[Any, bytes]:
        """In a process of its own."""
        if "req_hdr" in info:
            return detect_reqmod_exploit(info["req_hdr"].encode("latin-1"), bytes(body)), b""
        client = getattr(self.scanner, "clamd_client", None)
        if client is not None:
            client.ready = clamd
        bodies, unread = _decode_content(info["res_hdr"].encode("latin-1"), body, self.max_body_bytes)
        return self._scan_bodies(bodies, unread, info["filename"], info["mime"], "clamd_only" in info)

    def _scan_bodies(self, bodies: list[bytes | bytearray], unread: str, filename: str, declared_mime: str,
                     clamd_only: bool = False) -> tuple[dict[str, Any] | None, bytes]:
        """Why the first bad one of these bodies is refused, and that body if it is to be kept."""
        missed: dict[str, Any] = {}
        for body in map(bytes, bodies):
            if clamd_only:
                details: dict[str, Any] = {}
                verdict = self.scanner.ask_clamd(body, "", details)
            else:
                verdict = self.scanner.scan_bytes(body, filename=filename, declared_mime=declared_mime)
                details = verdict.details
            if verdict is not None and verdict.malicious:
                return {"signature": verdict.signature, "reason": f"Malware detected at stage {verdict.stage}",
                        "stage": verdict.stage, "score": verdict.score}, body
            cdr_reason = _cdr_lite_reason(verdict) if self.cdr_lite_block and verdict is not None else None
            if cdr_reason is not None:
                return {"signature": f"CDRLite.{cdr_reason}", "reason": f"Blocked by CDR-Lite policy ({cdr_reason})"}, b""
            unread = unread or details.get("unread", "")
            if details.get("clamd_error"):
                missed = {k: details.get(k) for k in ("clamd_error", "clamd_lost")}
        return ({**missed, **({"unread": unread} if unread else {})} or None), b""

    def _answer(self, conn: socket.socket, msg: _ICAPMessage) -> bool:
        """Read and judge one message, and answer it. Returns whether the connection can be used again.

        Once the head of a message is read, every answer is one that Squid takes for a success, a block page
        included. It counts errors, and after ten of them stops asking the scanner for minutes: then nobody
        gets a page, or everything goes through unscanned.
        """
        who = client_key(msg.headers.get("x-client-ip", ""))
        if not self._busy.take(who, 1):
            return self._finish(conn, msg, self._refuse_unscanned(msg, _BUSY, "503 Service Unavailable"))
        memory = _Memory(self._memory, who)
        try:
            try:
                if msg.rest is not None:
                    self._read_body(conn, msg, memory)
                conn.settimeout(self.idle_timeout)
                refusal = self._judge_reqmod(msg) if msg.method == "REQMOD" else self._judge_respmod(msg)
            except _Unscannable as exc:
                refusal = self._refuse_unscanned(msg, str(exc), exc.status)
            except (ICAPClientError, UnicodeDecodeError, OSError):
                raise
            except Exception:  # noqa: BLE001 - keep the reason
                LOGGER.exception("A web proxy request could not be scanned")
                refusal = self._refuse_unscanned(msg, _FAILED, "500 Internal Server Error")
            return self._finish(conn, msg, refusal)
        finally:
            memory.release()
            self._busy.give(who, 1)

    def _finish(self, conn: socket.socket, msg: _ICAPMessage, refusal: bytes | None) -> bool:
        conn.settimeout(self.idle_timeout)
        if refusal is None or not self.block:
            self._relay(conn, msg)
            return msg.rest is None or msg.rest.done
        conn.sendall(refusal)
        if msg.rest is None or msg.rest.done:
            return True
        # Closing with unread data would cut the answer off, so take what is still on its way.
        conn.shutdown(socket.SHUT_WR)
        ends = time.monotonic() + 5.0
        while time.monotonic() < ends:
            conn.settimeout(2.0)
            if not conn.recv(65536):
                break
        return False

    def _wait_for_request(self, conn: socket.socket, reader: _ConnReader) -> bool:
        with self._conns_lock:
            self._idle[conn] = None
        try:
            return reader.wait_for_request()
        finally:
            with self._conns_lock:
                self._idle.pop(conn, None)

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
                if not self._wait_for_request(conn, reader):
                    break
                reader.set_request_deadline(time.monotonic() + self.request_deadline)
                try:
                    msg = self._read_head(reader)
                    conn.settimeout(self.idle_timeout)
                    if msg.method == "OPTIONS":
                        conn.sendall(self._handle_options())
                    elif msg.method not in ("REQMOD", "RESPMOD"):
                        conn.sendall(_bare_response("405 Method Not Allowed"))
                        if msg.rest is not None:
                            break
                    elif not self._answer(conn, msg):
                        break
                except (ICAPClientError, UnicodeDecodeError):
                    conn.settimeout(self.idle_timeout)
                    conn.sendall(_bare_response("400 Bad Request"))
                    break
        except OSError:
            pass
        except Exception:  # noqa: BLE001 - tell the proxy instead of hanging up, and keep the reason
            LOGGER.exception("A web proxy request could not be scanned")
            try:
                conn.settimeout(self.idle_timeout)
                conn.sendall(_bare_response("500 Server Error"))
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

    def _wait_for_place(self) -> bool:
        """Before another connection is accepted. When all are taken, the one that has been idle longest ends."""
        while not self._conn_sem.acquire(timeout=0.05):
            if self._stop_event.is_set():
                return False
            with self._conns_lock:
                oldest = next(iter(self._idle), None)
                if oldest is not None:
                    del self._idle[oldest]
                    try:
                        oldest.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        return True

    def serve_forever(self) -> None:
        """Accept ICAP connections and dispatch on bounded worker pool until shutdown."""
        while not self._stop_event.is_set():
            try:
                conn, _addr = self._sock.accept()
            except TimeoutError:
                continue
            except OSError as exc:
                if self._stop_event.is_set():
                    break
                # A client that is gone already, or too many open files. Without a server Squid lets everything pass.
                LOGGER.warning("A connection was not accepted: %s", exc)
                self._stop_event.wait(0.1)
                continue

            if not self._wait_for_place():
                conn.close()
                break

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
        self._processes.close()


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
