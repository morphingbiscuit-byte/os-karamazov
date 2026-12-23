#!/usr/bin/env python3
"""Pure-Python static file heuristics and archive bomb guard. Archives are read in memory, within fixed limits, never to disk."""

from __future__ import annotations

import bz2
from collections import Counter
from dataclasses import dataclass, field
import io
import lzma
import math
import re
import struct
import tarfile
from typing import Iterator, NamedTuple
import zipfile
import zlib

MAX_HEURISTIC_BYTES = 25 * 1024 * 1024
MAX_PE_SECTIONS = 96
MAX_ELF_SECTIONS = 128
MAX_ARCHIVE_DEPTH = 3
MAX_ARCHIVE_RATIO = 100.0
MIN_BOMB_BYTES = 1024 * 1024  # what unpacks to less is no danger, however well it packs: an empty database file, say
MAX_SINGLE_ARCHIVE_ENTRY_BYTES = 512 * 1024 * 1024
MAX_GZIP_PROBE_CHUNK = 64 * 1024
MAX_GZIP_PROBE_TOTAL = 64 * 1024 * 1024
MAX_GZIP_PROBE_CLAIMED = 1024 * 1024 * 1024  # when the file itself says that it is a bomb
GZIP_PIECE, MAX_GZIP_STREAMS = 16 * 1024, 1024
MAX_NESTED_ZIP_PROBE_BYTES = 2 * 1024 * 1024
MAX_NESTED_ZIP_PROBES = 64
MAX_NESTED_ZIP_CUMULATIVE_BYTES = 16 * 1024 * 1024
# How much of an archive is unpacked in memory to look at the files in it.
MAX_MEMBERS, MAX_MEMBER_BYTES, MAX_MEMBERS_BYTES = 32, 2 * 1024 * 1024, 4 * 1024 * 1024
MAX_STREAM_PARTS = 64
MAX_TAR_HEADERS = 4096
XZ_MEMORY = 32 * 1024 * 1024

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00"
_ONENOTE_MAGIC = b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"

_SUSPICIOUS_PE_IMPORTS = (
    b"VirtualAllocEx",
    b"WriteProcessMemory",
    b"CreateRemoteThread",
    b"NtUnmapViewOfSection",
    b"IsDebuggerPresent",
    b"CryptEncrypt",
    b"WinHttpOpen",
    b"URLDownloadToFile",
)

_ORDINARY_PE_IMPORTS = (b"IsDebuggerPresent", b"CryptEncrypt", b"WinHttpOpen")

_SYSCALL_PE_IMPORTS = (
    b"NtAllocateVirtualMemory",
    b"NtWriteVirtualMemory",
    b"NtCreateThreadEx",
    b"NtProtectVirtualMemory",
)

_PACKED_SECTION_NAMES = frozenset({
    "UPX0",
    "UPX1",
    "UPX2",
    ".aspack",
    ".adata",
    ".nsp0",
    ".nsp1",
    ".vmp0",
    ".vmp1",
    ".themida",
    ".packed",
    "petite",
    ".enigma",
})

_MACRO_MARKERS = (
    b"vbaProject.bin",
    b"Macros/",
    b"_VBA_PROJECT",
    b"AutoOpen",
    b"Document_Open",
    b"Workbook_Open",
    b"Auto_Open",
)

_AUTO_START = (b"AutoOpen", b"Document_Open", b"Workbook_Open", b"Auto_Open", b"AutoExec")
_ARCHIVE_TYPES = frozenset({"zip", "gzip", "bzip2", "xz", "tar"})

# The two short names also turn up by chance in packed data, so what has to follow them counts as well.
_PDF_ACTION_RE = re.compile(
    rb"/(?:JavaScript|Launch|OpenAction|EmbeddedFile|RichMedia)(?![A-Za-z0-9_])|/(?:JS|AA)(?=\s{0,8}(?:\(|<|\d{1,8}\s))"
)
_PDF_LAUNCH_RE = re.compile(rb"/(?:Launch|RichMedia)(?![A-Za-z0-9_])")
_PDF_SCRIPT_RE = re.compile(rb"/JavaScript(?![A-Za-z0-9_])|/JS(?=\s{0,8}(?:\(|<|\d{1,8}\s))")
_PDF_ACTION_NAMES = frozenset({b"/JavaScript", b"/JS", b"/Launch", b"/OpenAction", b"/AA", b"/EmbeddedFile", b"/RichMedia"})

_PS_INVOKE_RE = re.compile(rb"(?i)\bInvoke-Expression\b")
_SCRIPT_OBFUSCATION_PATTERNS = (
    re.compile(rb"(?i)-e(?:ncodedcommand|nc)?\s+[A-Za-z0-9+/=]{16,}"),
    _PS_INVOKE_RE,
    re.compile(rb"(?i)\bDownloadString[\"']?\s*\("),
    re.compile(rb"(?i)\bFromBase64String\s*\("),
    re.compile(rb"(?i)-w(?:in(?:dowstyle)?)?\s+Hidden\b"),
    re.compile(rb"(?i)\beval\s*\(\s*base64_decode\s*\("),
    re.compile(rb"(?i)/dev/tcp/[0-9a-zA-Z.-]+/\d+"),
    re.compile(rb"(?i)\b(?:WScript\.Shell|ActiveXObject)\b"),
    re.compile(rb"(?i)\beval\s*\(\s*atob\s*\("),
)

# Three letters turn up by chance in packed data (about once in 4 MB), so there they must stand next to readable text.
_IEX_RE = re.compile(rb"(?i)\bIEX\b")
_IEX_IN_TEXT_RE = re.compile(rb"(?i)(?<=[\t\r\n\x20-\x7e]{8})\bIEX\b|\bIEX\b(?=[\t\r\n\x20-\x7e]{8})")
_TEXT_TYPES = frozenset({"php", "script", "text", "hta"})

_PS_ENCODED_CMD_RE = re.compile(rb"(?i)-e(?:ncodedcommand|nc)\s+[A-Za-z0-9+/=]{16,}")
# PowerShell accepts every shortened form of -EncodedCommand, down to -e.
_ENC_FORMS = "|".join(["encodedcommand"[:n] for n in range(14, 0, -1)] + ["ec"]).encode()
_PS_SHORT_ENC_RE = re.compile(
    rb"(?i)\bpowershell(?:\.exe)?\b[^\r\n]{0,120}?\s[-/](?:" + _ENC_FORMS + rb")\s+[\"']?[A-Za-z0-9+/=]{16,}")
_PS_DOWNLOAD_STR_RE = re.compile(rb"(?i)\bDownloadString[\"']?\s*\(")
_PS_IEX_RE = re.compile(rb"(?i)\b(?:IEX|Invoke-Expression)\b")
_VBS_WSH_RE = re.compile(rb"(?i)\bWScript\.Shell\b")
_VBS_EXEC_CTX_RE = re.compile(rb"(?i)(?:\.(?:Run|Exec)\b|powershell|cmd\.exe|mshta|XMLHTTP|ADODB\.Stream|-enc\b)")

_WEBSHELL_PATTERNS = (
    re.compile(rb"(?i)<\?(?:php|=)?(?:[^<\x00]|<(?![?%])){0,512}\b(?:system|shell_exec|passthru|proc_open|exec|eval|assert)\s*\(\s*\$(?:_GET|_POST|_REQUEST|_COOKIE|GLOBALS)"),
    re.compile(rb"(?i)<\?(?:php|=)?(?:[^<\x00]|<(?![?%])){0,512}(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13)\s*\("),
    re.compile(rb"(?i)<%(?:[^<\x00]|<(?![?%])){0,512}\b(?:eval|execute)(?:\s*\(|\s+)request\s*\("),
    re.compile(rb"(?i)(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\([^\x00;]{0,256}request\.getParameter\s*\("),
)

# A function whose name is in a variable, called with what the visitor sent, in a file that also names a command function.
_PHP_VARIABLE_CALL_RE = re.compile(rb"(?i)(?<![>:\w$])\$\w{1,64}\s*\(\s*@?\$_(?:GET|POST|REQUEST|COOKIE)\b")
_PHP_COMMAND_NAME_RE = re.compile(rb"(?i)[\"'](?:system|shell_exec|passthru|proc_open|popen|exec|assert)[\"']")
_PHP_JOINED_RE = re.compile(rb"[\"']\s{0,8}\.\s{0,8}[\"']")
_COMMENT_RE = re.compile(rb"/\*[^*]{0,256}\*/")
_PDF_HEX_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_PDF_HEX_NAME_RE = re.compile(rb"/[A-Za-z]{0,12}#[0-9A-Fa-f]{2}[A-Za-z0-9#]{0,40}")

_HTA_SMUGGLE_RE = re.compile(rb"(?i)<hta:application\b")
_ISO_SMUGGLE_RE = re.compile(rb"(?i)\.(?:exe|dll|lnk|hta|ps1|vbs|bat|scr)\b")

_CLAIMED_BENIGN_EXTENSIONS = frozenset({
    ".pdf",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".bmp",
    ".webp",
    ".docx",
    ".xlsx",
    ".pptx",
    ".txt",
    ".csv",
})

_EXECUTABLE_MASQUERADE_EXTENSIONS = frozenset({
    ".pdf",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".bmp",
    ".webp",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".rtf",
    ".txt",
    ".csv",
})

_LOOK_FIRST = (".exe", ".dll", ".scr", ".com", ".lnk", ".hta", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".msi",
               ".php", ".bin", ".zip", ".iso")
# invoice.pdf.exe: the first ending is there to be read, the second one to be run.
_TWO_ENDINGS_RE = re.compile(r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif)[\s_]{0,64}\.(?:exe|scr|com|pif|bat|cmd|lnk|js|vbs|hta)$")
_MACRO_LAUNCH_RE = re.compile(rb"(?i)WScript\.Shell|powershell|cmd\.exe|mshta|URLDownloadToFile|ADODB\.Stream|XMLHTTP")

_ACTIVE_TYPES = frozenset({"pe", "elf", "lnk", "script", "php", "hta", "iso"})
_DANGEROUS_ARCHIVE_EXTS = (".exe", ".dll", ".scr", ".lnk", ".hta", ".ps1", ".vbs", ".bat")


@dataclass
class FileHeuristicReport:
    score: int
    reasons: list[str] = field(default_factory=list)
    detected_type: str = "unknown"
    mime_mismatch: bool = False
    zip_bomb: bool = False
    archive_depth: int = 0
    max_section_entropy: float = 0.0
    features_16: list[float] = field(default_factory=lambda: [0.0] * 16)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte over [0.0, 8.0]."""
    total = len(data)
    if total == 0:
        return 0.0
    entropy = 0.0
    inv_total = 1.0 / float(total)
    counts = Counter(data).values() if total > 8192 else (data.count(b) for b in range(256))
    for cnt in counts:
        if cnt:
            p = cnt * inv_total
            entropy -= p * math.log2(p)
    return entropy


def _chunk_max_entropy(data: bytes, chunk_size: int = 4096) -> float:
    if not data:
        return 0.0
    if len(data) <= chunk_size:
        return shannon_entropy(data)
    max_ent = 0.0
    for off in range(0, len(data), chunk_size):
        ent = shannon_entropy(data[off : off + chunk_size])
        if ent > max_ent:
            max_ent = ent
    return max_ent


def _detect_magic_type(data: bytes, filename: str = "") -> str:
    if not data:
        return "empty"
    if data.startswith(b"MZ"):
        if len(data) >= 64:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            has_pe_hdr = e_lfanew + 4 <= len(data) and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
            if has_pe_hdr or not _looks_textual(data[:64]):
                return "pe"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(_LNK_MAGIC):
        return "lnk"
    if data.startswith(_OLE2_MAGIC):
        return "ole2"
    if data.startswith(_ONENOTE_MAGIC):
        return "onenote"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"BZh") and data[4:10] in (b"1AY&SY", b"\x17rE8P\x90"):
        return "bzip2"
    if data.startswith(b"\xfd7zXZ\0"):
        return "xz"
    if data[257:262] == b"ustar":
        return "tar"
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return "iso"
    head = data[:1024]
    head_lstrip = head.lstrip()
    if head_lstrip.startswith(b"%PDF-") or b"%PDF-" in head:
        return "pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    head_lower = head_lstrip.lower()
    if _HTA_SMUGGLE_RE.search(head):
        return "hta"
    if head_lower.startswith(b"<?php") or b"<?php" in head_lower:
        return "php"
    if b"<%" in head and (
        b"request(" in head_lower
        or b"getruntime()" in head_lower
        or b"wscript.shell" in head_lower
        or b"processbuilder" in head_lower
    ):
        return "script"
    if head_lstrip.startswith(b"#!") or b"<script" in head_lower:
        return "script"
    ext = _extract_extension(filename)
    if ext in (".php", ".phtml") and _looks_textual(head):
        return "php"
    if ext in (".ps1", ".vbs", ".bat", ".cmd", ".sh", ".asp", ".aspx", ".jsp") and _looks_textual(head):
        return "script"
    if _looks_textual(head):
        return "text"
    return "binary"


# A word that every match of a slow pattern holds. Looking for the word first takes a hundredth of the time.
_NEEDS = {
    pattern: words for pattern, words in (
        (_PS_INVOKE_RE, (b"invoke-expression",)), (_SCRIPT_OBFUSCATION_PATTERNS[2], (b"downloadstring",)),
        (_SCRIPT_OBFUSCATION_PATTERNS[3], (b"frombase64string",)), (_SCRIPT_OBFUSCATION_PATTERNS[5], (b"base64_decode",)),
        (_SCRIPT_OBFUSCATION_PATTERNS[7], (b"wscript.shell", b"activexobject")), (_SCRIPT_OBFUSCATION_PATTERNS[8], (b"atob",)),
        (_IEX_RE, (b"iex",)), (_IEX_IN_TEXT_RE, (b"iex",)), (_PS_DOWNLOAD_STR_RE, (b"downloadstring",)),
        (_PS_IEX_RE, (b"iex", b"invoke-expression")), (_VBS_WSH_RE, (b"wscript.shell",)),
        (_WEBSHELL_PATTERNS[3], (b"request.getparameter",)),
    )
}


class _Text:
    """A file as the script patterns read it."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self._lower = data.lower()

    def has(self, pattern: re.Pattern[bytes]) -> bool:
        words = _NEEDS.get(pattern)
        return (words is None or any(w in self._lower for w in words)) and pattern.search(self.data) is not None


def _plain_text(data: bytes, detected_type: str) -> bytes:
    """What the script patterns should read: the same content without the usual disguises. Only the start of a very
    large file is changed; the rest is read as it is, so that a hostile file cannot take memory many times its size."""
    head = data[:MAX_MEMBER_BYTES]
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):  # two-byte text, the Windows default for scripts
        head = head.decode("utf-16", "ignore").encode("utf-8", "ignore")
    if detected_type in ("php", "script", "text", "binary"):
        head = head.replace(b"`", b"")  # PowerShell ignores a back tick before most letters
        if b"<?" in head[:4096] and b"/*" in head:
            head = _COMMENT_RE.sub(b"", head)
    return data if head == data[:MAX_MEMBER_BYTES] else head + data[MAX_MEMBER_BYTES:]


def _pdf_actions(data: bytes) -> int:
    """Names of active parts, also when letters are written as #61 (/J#61vaScript is /JavaScript)."""
    found = len(_PDF_ACTION_RE.findall(data))
    for m in _PDF_HEX_NAME_RE.finditer(data):
        found += _PDF_HEX_RE.sub(lambda h: bytes((int(h.group(1), 16),)), m.group(0)) in _PDF_ACTION_NAMES
        if found >= 16:
            break
    return found


def _pdf_runs(data: bytes) -> bool:
    """Whether a document starts a program or runs a script. Forms check their fields with scripts, and nearly every
    document says at which page it opens: neither counts."""
    names = _PDF_HEX_RE.sub(lambda h: bytes((int(h.group(1), 16),)), data)
    return _PDF_LAUNCH_RE.search(names) is not None or b"/AcroForm" not in names and _PDF_SCRIPT_RE.search(names) is not None


class Member(NamedTuple):
    name: str
    data: bytes


@dataclass
class Unpacked:
    """The first files of an archive, archives inside it included."""

    members: list[Member] = field(default_factory=list)
    left: int = MAX_MEMBERS_BYTES
    bomb: bool = False
    looked_at_all: bool = True
    odd: bool = False


def is_archive(data: bytes | bytearray) -> bool:
    """Whether unpack() would look for files in it."""
    return data.startswith((b"PK\x03\x04", b"\x1f\x8b", b"BZh", b"\xfd7zXZ\0")) or data[257:262] == b"ustar"


def _open_stream(data: bytes, limit: int, box: Unpacked) -> tuple[bytes, bool]:
    """At most limit bytes of a gzip, bzip2 or xz file, and whether there was more. Such a file may be several
    packed parts in a row; every program that opens it reads them all, so this does too."""
    out, parts = b"", 0
    while data and len(out) <= limit:
        parts += 1
        if parts > MAX_STREAM_PARTS:  # nearly empty parts, there to tire out whoever looks
            box.odd = True
            break
        if data.startswith(b"BZh"):
            part = bz2.BZ2Decompressor()
        elif data.startswith(b"\xfd7zXZ\0"):
            part = lzma.LZMADecompressor(memlimit=XZ_MEMORY)
        elif data.startswith(b"\x1f\x8b"):
            part = zlib.decompressobj(16 + zlib.MAX_WBITS)
        else:
            break
        try:
            out += part.decompress(data, limit + 1 - len(out))
        except (OSError, zlib.error, lzma.LZMAError, EOFError):
            if not out:
                raise
            break
        if not part.eof:
            break
        data = part.unused_data
    return out[:limit], len(out) > limit


def _members_of(data: bytes, box: Unpacked) -> Iterator[Member]:
    if data.startswith(b"PK\x03\x04"):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = [i for i in z.infolist() if not i.is_dir() and not i.flag_bits & 1]
            # Programs and scripts first, so that a pile of other files does not use up the limit.
            infos.sort(key=lambda i: not i.filename.lower().endswith(_LOOK_FIRST))
            box.looked_at_all &= len(infos) <= MAX_MEMBERS
            for info in infos[:MAX_MEMBERS]:
                limit = min(MAX_MEMBER_BYTES, box.left)
                # Not z.read(): it trusts the size that the file states, which may be false.
                start = info.header_offset + 30 + sum(struct.unpack_from("<HH", data, info.header_offset + 26))
                raw = data[start:start + info.compress_size]
                if info.compress_type == zipfile.ZIP_DEFLATED:
                    out = zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw, limit + 1)
                    if len(out) > max(info.file_size, 1024) and len(out) > MAX_ARCHIVE_RATIO * max(1, len(raw)):
                        box.bomb = True
                elif info.compress_type == zipfile.ZIP_STORED:
                    out = raw
                else:
                    box.looked_at_all = False
                    continue
                yield Member(info.filename, out[:limit])
    elif data.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\0")):
        limit = min(MAX_MEMBER_BYTES, box.left)
        out, more = _open_stream(data, limit, box)
        if more:  # a small file that packs well is no danger to anyone
            box.looked_at_all = False
            box.bomb |= len(out) > max(MIN_BOMB_BYTES, MAX_ARCHIVE_RATIO * len(data))
        yield Member("", out)
    elif data[257:262] == b"ustar":
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
            # A Python without the fix for CVE-2025-8194 accepts a member of negative size and then reads it for ever.
            for _, info in zip(range(MAX_TAR_HEADERS), t):
                if info.isreg():
                    yield Member(info.name, data[info.offset_data:info.offset_data + min(info.size, MAX_MEMBER_BYTES)])


def unpack(data: bytes) -> Unpacked:
    """The files in an archive, read in memory within the limits above. Damaged parts are left out."""
    box = Unpacked()
    todo = [(data, 1)]
    while todo:
        outer, depth = todo.pop(0)
        try:
            for member in _members_of(outer, box):
                if len(box.members) >= MAX_MEMBERS or box.left <= 0:
                    box.looked_at_all = False
                    return box
                box.left -= len(member.data)
                box.members.append(member)
                if depth < MAX_ARCHIVE_DEPTH:
                    todo.append((member.data, depth + 1))
        except (zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, OSError, EOFError, ValueError, struct.error,
                NotImplementedError, RuntimeError, MemoryError):
            box.looked_at_all = False
    return box


def _extract_extension(filename: str) -> str:
    if not filename:
        return ""
    base = filename.replace("\\", "/").rsplit("/", 1)[-1].lower()
    dot = base.rfind(".")
    if dot <= 0:
        return ""
    return base[dot:]


def _looks_textual(sample: bytes) -> bool:
    if not sample:
        return True
    bad = sum(1 for b in sample if b < 9 or (13 < b < 32) or b == 127)
    return (bad / len(sample)) < 0.05


def _check_mime_mismatch(detected_type: str, filename: str, declared_mime: str) -> bool:
    if detected_type not in _ACTIVE_TYPES:
        return False
    mime_base = declared_mime.split(";", 1)[0].strip().lower()
    if mime_base.startswith("image/") or mime_base.startswith("text/") or mime_base == "application/pdf":
        return True
    ext = _extract_extension(filename)
    if ext in _CLAIMED_BENIGN_EXTENSIONS:
        return True
    return False


def _is_page_with_script(detected_type: str, declared_mime: str) -> bool:
    """A web page or text that holds a script and is sent as text hides nothing, also under an address like /File:cat.jpg."""
    return detected_type in ("script", "php") and declared_mime.strip().lower().startswith("text/")


def _is_executable_masquerade(detected_type: str, filename: str, declared_mime: str) -> bool:
    """Return True when a PE/ELF binary masquerades as a document, image, or text payload."""
    if detected_type not in ("pe", "elf"):
        return False
    ext = _extract_extension(filename)
    if ext in _EXECUTABLE_MASQUERADE_EXTENSIONS:
        return True
    mime_base = declared_mime.split(";", 1)[0].strip().lower()
    if (
        mime_base == "application/pdf"
        or mime_base in ("application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint", "application/rtf")
        or mime_base.startswith("application/vnd.openxmlformats-officedocument.")
        or mime_base.startswith("image/")
        or mime_base.startswith("text/")
    ):
        return True
    return False


def _parse_pe_metrics(data: bytes) -> dict[str, float | int | bool]:
    res: dict[str, float | int | bool] = {
        "max_section_entropy": 0.0,
        "overlay_ratio": 0.0,
        "resource_entropy": 0.0,
        "writable_exec_sections": 0,
        "packed_name": False,
        "timestamp_anomaly": False,
        "parsed_sections": 0,
    }
    if len(data) < 64 or not data.startswith(b"MZ"):
        return res

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew > len(data) - 24 or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        res["max_section_entropy"] = _chunk_max_entropy(data)
        return res

    (
        _machine,
        num_sections,
        timestamp,
        _sym_ptr,
        _num_syms,
        opt_size,
        _chars,
    ) = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)

    if timestamp == 0 or timestamp < 0x28000000 or timestamp > 0x7A000000:
        res["timestamp_anomaly"] = True

    sec_table_off = e_lfanew + 24 + opt_size
    if num_sections == 0 or sec_table_off + 40 > len(data):
        res["max_section_entropy"] = _chunk_max_entropy(data)
        return res

    bounded_sections = min(num_sections, MAX_PE_SECTIONS)
    max_raw_end = 0
    max_ent = 0.0
    rsrc_ent = 0.0
    w_exec = 0
    packed = False
    parsed = 0
    seen_ranges: set[tuple[int, int]] = set()
    hashed_bytes = 0

    for i in range(bounded_sections):
        off = sec_table_off + i * 40
        if off + 40 > len(data):
            break
        raw_name, _vsize, _vaddr, raw_size, raw_ptr, _rp, _rl, _nr, _nl, chars = (
            struct.unpack_from("<8sIIIIIIHHI", data, off)
        )
        parsed += 1
        sec_name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        if sec_name in _PACKED_SECTION_NAMES or sec_name.upper().startswith("UPX"):
            packed = True
        if (chars & 0x80000000) and (chars & 0x20000000):
            w_exec += 1
        if raw_size > 0 and raw_ptr < len(data):
            end = min(len(data), raw_ptr + raw_size)
            if end > max_raw_end:
                max_raw_end = end
            if (raw_ptr, end) in seen_ranges:
                continue
            budget_rem = MAX_HEURISTIC_BYTES - hashed_bytes
            if budget_rem <= 0:
                break
            slice_end = min(end, raw_ptr + budget_rem)
            seen_ranges.add((raw_ptr, slice_end))
            hashed_bytes += slice_end - raw_ptr
            ent = shannon_entropy(data[raw_ptr:slice_end])
            if ent > max_ent:
                max_ent = ent
            if sec_name == ".rsrc" and ent > rsrc_ent:
                rsrc_ent = ent

    if parsed == 0:
        max_ent = _chunk_max_entropy(data)
    if max_raw_end > 0 and max_raw_end < len(data):
        res["overlay_ratio"] = (len(data) - max_raw_end) / float(len(data))

    res["max_section_entropy"] = max_ent
    res["resource_entropy"] = rsrc_ent
    res["writable_exec_sections"] = w_exec
    res["packed_name"] = packed
    res["parsed_sections"] = parsed
    return res


def _parse_elf_metrics(data: bytes) -> dict[str, float | int | bool]:
    res: dict[str, float | int | bool] = {
        "max_section_entropy": 0.0,
        "overlay_ratio": 0.0,
        "writable_exec_sections": 0,
        "parsed_sections": 0,
    }
    if len(data) < 52 or not data.startswith(b"\x7fELF"):
        return res

    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">" if ei_data == 2 else ""
    if not endian or ei_class not in (1, 2):
        res["max_section_entropy"] = _chunk_max_entropy(data)
        return res

    if ei_class == 1:
        if len(data) < 52:
            res["max_section_entropy"] = _chunk_max_entropy(data)
            return res
        shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
        shentsize, shnum = struct.unpack_from(f"{endian}HH", data, 46)
        hdr_fmt = f"{endian}IIIIIIIIII"
        min_ent = 40
    else:
        if len(data) < 64:
            res["max_section_entropy"] = _chunk_max_entropy(data)
            return res
        shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
        shentsize, shnum = struct.unpack_from(f"{endian}HH", data, 58)
        hdr_fmt = f"{endian}IIQQQQIIQQ"
        min_ent = 64

    if shoff == 0 or shnum == 0 or shentsize < min_ent or shoff + shentsize > len(data):
        res["max_section_entropy"] = _chunk_max_entropy(data)
        return res

    max_ent = 0.0
    max_end = 0
    w_exec = 0
    parsed = 0
    seen_ranges: set[tuple[int, int]] = set()
    hashed_bytes = 0
    for i in range(min(shnum, MAX_ELF_SECTIONS)):
        off = shoff + i * shentsize
        if off + min_ent > len(data):
            break
        fields = struct.unpack_from(hdr_fmt, data, off)
        sh_type = fields[1]
        sh_flags = fields[2]
        sh_offset = fields[4]
        sh_size = fields[5]
        parsed += 1
        if (sh_flags & 0x1) and (sh_flags & 0x4):
            w_exec += 1
        if sh_type != 8 and sh_size > 0 and sh_offset < len(data):
            end = min(len(data), sh_offset + sh_size)
            if end > max_end:
                max_end = end
            if (sh_offset, end) in seen_ranges:
                continue
            budget_rem = MAX_HEURISTIC_BYTES - hashed_bytes
            if budget_rem <= 0:
                break
            slice_end = min(end, sh_offset + budget_rem)
            seen_ranges.add((sh_offset, slice_end))
            hashed_bytes += slice_end - sh_offset
            ent = shannon_entropy(data[sh_offset:slice_end])
            if ent > max_ent:
                max_ent = ent

    if parsed == 0:
        max_ent = _chunk_max_entropy(data)
    if max_end > 0 and max_end < len(data):
        res["overlay_ratio"] = (len(data) - max_end) / float(len(data))
    res["max_section_entropy"] = max_ent
    res["writable_exec_sections"] = w_exec
    res["parsed_sections"] = parsed
    return res


def _probe_zip_stream_for_nested(
    raw_zip: bytes,
    info: zipfile.ZipInfo,
    depth: int,
    state: dict[str, object],
) -> None:
    """Bounded in-memory probe of a ZIP entry for nested ZIPs without disk I/O or full unpack."""
    visited = state["visited_offsets"]
    assert isinstance(visited, set)
    visit_key = (depth, int(info.header_offset))
    if visit_key in visited:
        return
    visited.add(visit_key)

    probe_count = int(state["probe_count"])
    probe_bytes = int(state["probe_bytes"])
    if probe_count >= MAX_NESTED_ZIP_PROBES or probe_bytes >= MAX_NESTED_ZIP_CUMULATIVE_BYTES:
        return

    if info.compress_size <= 0 or info.compress_size > MAX_NESTED_ZIP_PROBE_BYTES:
        return
    if info.header_offset < 0 or info.header_offset + 30 > len(raw_zip):
        return
    if raw_zip[info.header_offset : info.header_offset + 4] != b"PK\x03\x04":
        return

    fname_len, extra_len = struct.unpack_from("<HH", raw_zip, info.header_offset + 26)
    data_start = info.header_offset + 30 + fname_len + extra_len
    data_end = min(len(raw_zip), data_start + info.compress_size)
    if data_start >= data_end:
        return
    comp_slice = raw_zip[data_start:data_end]

    remaining_budget = min(
        MAX_NESTED_ZIP_PROBE_BYTES,
        MAX_NESTED_ZIP_CUMULATIVE_BYTES - probe_bytes,
    )
    if remaining_budget <= 0:
        return

    state["probe_count"] = probe_count + 1
    nested_bytes = b""
    if info.compress_type == zipfile.ZIP_STORED:
        nested_bytes = comp_slice[:remaining_budget]
    elif info.compress_type == zipfile.ZIP_DEFLATED:
        try:
            decomp = zlib.decompressobj(-zlib.MAX_WBITS)
            nested_bytes = decomp.decompress(comp_slice, max_length=remaining_budget)
            if decomp.unconsumed_tail and info.file_size > max(MIN_BOMB_BYTES, len(comp_slice) * MAX_ARCHIVE_RATIO):
                state["zip_bomb"] = True
        except zlib.error:
            return
    else:
        return

    state["probe_bytes"] = probe_bytes + len(nested_bytes)
    if nested_bytes.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        _inspect_zip_bytes(nested_bytes, depth + 1, state)


def _inspect_zip_bytes(data: bytes, depth: int, state: dict[str, object]) -> None:
    if depth > int(state["max_depth"]):
        state["max_depth"] = depth
    if depth > MAX_ARCHIVE_DEPTH:
        state["nested_bomb"] = True
        return
    if depth >= 6:
        return

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except NotImplementedError:
        # The directory asks for a ZIP version no program has. Real archives do not do that, but one
        # built to stop a scanner does, so this is a reason for suspicion and not a clean result.
        state["unreadable"] = True
        return
    except (zipfile.BadZipFile, OSError, struct.error, ValueError, EOFError, RuntimeError):
        return

    with zf:
        infos = zf.infolist()
        total_uncomp = 0
        total_comp = 0
        for info in infos:
            fname = info.filename
            fname_lower = fname.lower()
            if "vbaproject.bin" in fname_lower or "macros/" in fname_lower or "_vba_project" in fname_lower:
                state["has_macro"] = True
            if fname_lower.endswith(_DANGEROUS_ARCHIVE_EXTS):
                state["dangerous_member"] = True

            if info.file_size < 0 or info.compress_size < 0:
                state["zip_bomb"] = True
                continue
            if info.file_size > MAX_SINGLE_ARCHIVE_ENTRY_BYTES:
                state["zip_bomb"] = True
            total_uncomp += info.file_size
            total_comp += max(info.compress_size, 1)

            if fname_lower.endswith((".zip", ".jar", ".docx", ".xlsx", ".xlsm")) or info.compress_type == zipfile.ZIP_STORED:
                _probe_zip_stream_for_nested(data, info, depth, state)

        container_len = max(len(data), 1)
        ratio_container = total_uncomp / float(container_len)
        ratio_entries = total_uncomp / float(max(total_comp, 1))
        ratio = max(ratio_container, ratio_entries)
        if ratio > float(state["max_ratio"]):
            state["max_ratio"] = ratio
        if ratio > MAX_ARCHIVE_RATIO and total_uncomp > MIN_BOMB_BYTES:
            state["zip_bomb"] = True


def _inspect_gzip_bytes(data: bytes) -> tuple[bool, float]:
    """Whether the data unpacks to more than 100 times its size and 1 MB, and the ratio seen. Memory stays small.

    The size in the last four bytes proves nothing: other bytes stand there when a download stopped early or something
    was appended, as OpenWrt does with its images. It only decides how far to unpack to find out.
    """
    size, claimed = max(len(data), 1), 0
    if len(data) >= 18:
        claimed = struct.unpack_from("<I", data, len(data) - 4)[0]
    limit = max(MIN_BOMB_BYTES, MAX_ARCHIVE_RATIO * size)
    cap = min(int(limit) + size + 1024, MAX_GZIP_PROBE_CLAIMED if claimed > MAX_ARCHIVE_RATIO * size else MAX_GZIP_PROBE_TOTAL)
    total_out = pos = 0
    try:
        for _ in range(MAX_GZIP_STREAMS):  # one file may hold several streams, one after the other
            if not data.startswith(b"\x1f\x8b", pos) or total_out >= cap:
                break
            stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
            while not stream.eof and pos < len(data) and total_out < cap:
                pending, chunk = data[pos:pos + GZIP_PIECE], b""
                pos += len(pending)
                while not stream.eof and (pending or len(chunk) == MAX_GZIP_PROBE_CHUNK) and total_out < cap:
                    chunk = stream.decompress(pending, MAX_GZIP_PROBE_CHUNK)
                    pending = stream.unconsumed_tail
                    total_out += len(chunk)
                    if total_out > limit:
                        return True, total_out / size
            pos -= len(stream.unused_data)
    except zlib.error:
        pass
    return False, total_out / size


def _judge_members(unpacked: Unpacked) -> tuple[int, list[str]]:
    """The worst score of the files in an archive, and why."""
    worst: tuple[int, list[str]] = (0, [])
    macros = auto = launch = False
    for member in unpacked.members:
        # An archive's own members are in the list already, so nothing is unpacked a second time.
        report = analyze_bytes(member.data, filename=member.name, unpacked=Unpacked())
        if report.detected_type in ("zip", "ole2") and not report.zip_bomb:
            continue  # what is in it is judged on its own
        if b"_VBA_PROJECT" in member.data or member.name.lower().endswith("vbaproject.bin"):
            macros = True
            auto |= any(m in member.data for m in _AUTO_START)
            launch |= _MACRO_LAUNCH_RE.search(member.data) is not None
            continue
        if report.score > worst[0]:
            worst = (report.score, report.reasons)
    # Many offices use macros. One that starts by itself and starts other programs is a different matter.
    if macros and auto and launch and worst[0] < 85:
        worst = (85, ["macro_starts_programs"])
    return worst


def analyze_bytes(
    data: bytes,
    filename: str = "",
    declared_mime: str = "",
    unpacked: Unpacked | None = None,
) -> FileHeuristicReport:
    """Static checks of a file and of the files in it, and a 16-float feature vector for the model.

    unpacked: what unpack() returned for this file, when the caller has it already.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    buf = bytes(data)
    if len(buf) > MAX_HEURISTIC_BYTES:
        return FileHeuristicReport(
            score=0,
            reasons=["exceeds_max_heuristic_bytes"],
            detected_type="oversized",
            features_16=[0.0] * 16,
        )
    if not buf:
        return FileHeuristicReport(
            score=0,
            reasons=[],
            detected_type="empty",
            features_16=[0.0] * 16,
        )

    reasons: list[str] = []
    score = 0

    detected_type = _detect_magic_type(buf, filename=filename)
    overall_ent = shannon_entropy(buf)
    exec_masquerade = _is_executable_masquerade(detected_type, filename, declared_mime)
    mime_mismatch = exec_masquerade or _check_mime_mismatch(detected_type, filename, declared_mime)
    if exec_masquerade:
        reasons.append("mime_extension_masquerade")
        reasons.append("executable_masquerade")
        score = max(score, 85)
    elif mime_mismatch:
        page = _is_page_with_script(detected_type, declared_mime)
        reasons.append("script_in_text" if page else "mime_extension_masquerade")
        score += 38

    if detected_type in _ACTIVE_TYPES and _TWO_ENDINGS_RE.search(filename):
        reasons.append("two_file_endings")
        score = max(score, 85)

    max_sec_ent = overall_ent
    overlay_ratio = 0.0
    resource_ent = 0.0
    w_exec_sections = 0
    packed_name = False
    ts_anomaly = False
    susp_import_hits = 0

    if detected_type == "pe":
        pe = _parse_pe_metrics(buf)
        max_sec_ent = float(pe["max_section_entropy"])
        overlay_ratio = float(pe["overlay_ratio"])
        resource_ent = float(pe["resource_entropy"])
        w_exec_sections = int(pe["writable_exec_sections"])
        packed_name = bool(pe["packed_name"])
        ts_anomaly = bool(pe["timestamp_anomaly"])
        for sym in _SUSPICIOUS_PE_IMPORTS:
            if sym in buf:
                susp_import_hits += 1
        syscall_hits = sum(1 for sym in _SYSCALL_PE_IMPORTS if sym in buf)
        susp_import_hits += syscall_hits
        if susp_import_hits:
            reasons.append(f"suspicious_pe_imports:{susp_import_hits}")
        # Downloads and encryption are ordinary alone, and every program with the usual C runtime asks for a debugger.
        # They must not tip the scale for a tool that is merely packed.
        strong_hits = susp_import_hits - sum(1 for sym in _ORDINARY_PE_IMPORTS if sym in buf)
        if strong_hits:
            counted = strong_hits + any(sym in buf for sym in _ORDINARY_PE_IMPORTS[1:])
            score += min(45, 15 + counted * 10) if counted >= 2 else 12
        if syscall_hits >= 3:
            reasons.append(f"pe_syscall_loader:{syscall_hits}")
            score += 35
        elif syscall_hits == 2:
            reasons.append("pe_syscall_loader:2")
            score += 20
        if w_exec_sections > 0:
            reasons.append("pe_writable_executable_section")
            score += 20
        if packed_name:
            reasons.append("packed_section_name")
            score += 20
    elif detected_type == "elf":
        elf = _parse_elf_metrics(buf)
        max_sec_ent = float(elf["max_section_entropy"])
        overlay_ratio = float(elf["overlay_ratio"])
        w_exec_sections = int(elf["writable_exec_sections"])
        if w_exec_sections > 0:
            reasons.append("elf_writable_executable_section")
            score += 20

    if detected_type in ("pe", "elf") and max_sec_ent > 7.2:
        reasons.append("high_section_entropy")
        score += 30

    # Office programs and build tools hold these words as well. A document is no program, unless a zip archive hangs at its end.
    macro_hits = 0 if detected_type in ("pe", "elf") and b"PK\x05\x06" not in buf[-65557:] else sum(1 for m in _MACRO_MARKERS if m in buf)
    text = _plain_text(buf, detected_type)
    pdf_action_hits = _pdf_actions(buf) if detected_type == "pdf" or b"%PDF-" in buf[:1024] else 0
    seen = _Text(text)
    script_hits = sum(1 for pat in _SCRIPT_OBFUSCATION_PATTERNS if seen.has(pat))
    if not seen.has(_PS_INVOKE_RE) and seen.has(_IEX_RE if detected_type in _TEXT_TYPES else _IEX_IN_TEXT_RE):
        script_hits += 1  # the short and the long name count once, as one command
    webshell_hits = sum(1 for pat in _WEBSHELL_PATTERNS if seen.has(pat)) if b"(" in text else 0
    if b"<?" in text[:4096] and _PHP_VARIABLE_CALL_RE.search(text) and _PHP_COMMAND_NAME_RE.search(_PHP_JOINED_RE.sub(b"", text[:MAX_MEMBER_BYTES])):
        webshell_hits += 1

    if macro_hits > 0:
        reasons.append("ole2_ooxml_macro")
        score += min(85, 55 + (macro_hits - 1) * 10)
    if pdf_action_hits > 0:
        reasons.append(f"pdf_active_actions:{pdf_action_hits}")
        if _pdf_runs(buf):
            reasons.append("pdf_runs_something")
        score += 30 + min(25, (pdf_action_hits - 1) * 15)
    if script_hits > 0:
        reasons.append(f"obfuscated_script:{script_hits}")
        score += min(65, 30 + (script_hits - 1) * 15)
    if (
        _PS_ENCODED_CMD_RE.search(text)
        or _PS_SHORT_ENC_RE.search(text[:MAX_MEMBER_BYTES])
        or (seen.has(_PS_DOWNLOAD_STR_RE) and seen.has(_PS_IEX_RE))
        or (seen.has(_VBS_WSH_RE) and _VBS_EXEC_CTX_RE.search(text))
        or script_hits >= 3
    ):
        reasons.append("script_cradle_payload")
        score = max(score, 78)
    if webshell_hits > 0:
        reasons.append(f"webshell_payload:{webshell_hits}")
        score = max(score, 80)

    if detected_type == "lnk":
        reasons.append("lnk_shortcut_payload")
        score += 25
        if any(tok in buf.lower() for tok in (b"powershell", b"cmd.exe", b"mshta", b"wscript")):
            reasons.append("lnk_command_execution")
            score += 35
    elif detected_type == "iso" and _ISO_SMUGGLE_RE.search(buf[:131072]):
        reasons.append("iso_executable_smuggling")
        score += 40
    elif detected_type in ("hta", "onenote"):
        reasons.append(f"{detected_type}_smuggling")
        score += 40

    zip_bomb = False
    archive_depth = 0
    archive_ratio = 1.0

    if detected_type == "zip":
        zip_state: dict[str, object] = {
            "max_depth": 1,
            "max_ratio": 1.0,
            "zip_bomb": False,
            "nested_bomb": False,
            "has_macro": False,
            "dangerous_member": False,
            "unreadable": False,
            "visited_offsets": set(),
            "probe_count": 0,
            "probe_bytes": 0,
        }
        _inspect_zip_bytes(buf, 1, zip_state)
        archive_depth = int(zip_state["max_depth"])
        archive_ratio = float(zip_state["max_ratio"])
        if bool(zip_state["zip_bomb"]) or bool(zip_state["nested_bomb"]):
            zip_bomb = True
            reasons.append("zip_bomb_detected")
            score = max(score, 95)
        if bool(zip_state["has_macro"]) and "ole2_ooxml_macro" not in reasons:
            macro_hits += 1
            reasons.append("ole2_ooxml_macro")
            score += 55
        if bool(zip_state["unreadable"]):
            reasons.append("archive_built_to_be_unreadable")
            score += 40
        if bool(zip_state["dangerous_member"]):
            reasons.append("archive_executable_member")
            score += 25
    elif detected_type == "gzip":
        gz_bomb, gz_ratio = _inspect_gzip_bytes(buf)
        archive_depth = 1
        archive_ratio = gz_ratio
        if gz_bomb:
            zip_bomb = True
            reasons.append("gzip_bomb_detected")
            score = max(score, 95)

    if unpacked is None and detected_type in _ARCHIVE_TYPES:
        unpacked = unpack(buf)
    if unpacked is not None:
        if unpacked.bomb and not zip_bomb:
            zip_bomb = True
            reasons.append("archive_bomb_detected")
            score = max(score, 95)
        if unpacked.odd:
            reasons.append("archive_built_to_be_unreadable")
            score += 40
        inner_score, inner_reasons = (0, []) if zip_bomb else _judge_members(unpacked)
        if inner_score > score or (inner_score >= 40 and inner_reasons):
            reasons += [f"inside:{r}" for r in inner_reasons]
            score = max(score, inner_score)

    final_score = max(0, min(100, int(score)))
    packed_indicator = 1.0 if packed_name else (0.75 if (detected_type in ("pe", "elf") and max_sec_ent > 7.2) else 0.0)
    import_sparsity = 0.8 if (detected_type == "pe" and max_sec_ent > 7.0 and susp_import_hits >= 1) else 0.1
    if zip_bomb:
        ratio_norm = 0.96
    else:
        ratio_norm = min(1.0, math.log10(max(1.0, archive_ratio)) / 3.0)

    features_16 = [
        min(1.0, max_sec_ent / 8.0),
        min(1.0, overall_ent / 8.0),
        min(1.0, susp_import_hits / 4.0),
        min(1.0, w_exec_sections / 2.0),
        packed_indicator,
        min(1.0, max(0.0, overlay_ratio)),
        min(1.0, (resource_ent if resource_ent > 0.0 else max_sec_ent * 0.9) / 8.0),
        1.0 if macro_hits > 0 else 0.0,
        min(1.0, pdf_action_hits / 2.0),
        1.0 if mime_mismatch else 0.0,
        min(1.0, script_hits / 2.0),
        min(1.0, archive_depth / 4.0),
        ratio_norm,
        1.0 if ts_anomaly else 0.0,
        import_sparsity,
        0.0,
    ]

    return FileHeuristicReport(
        score=final_score,
        reasons=reasons,
        detected_type=detected_type,
        mime_mismatch=mime_mismatch and "script_in_text" not in reasons,
        zip_bomb=zip_bomb,
        archive_depth=archive_depth,
        max_section_entropy=round(max_sec_ent, 4),
        features_16=features_16,
    )
