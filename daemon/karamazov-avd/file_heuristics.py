#!/usr/bin/env python3
"""Pure-Python static file heuristics and archive bomb guard. Archives are read in memory, within fixed limits, never to disk."""

from __future__ import annotations

import bz2
from collections import Counter
from dataclasses import dataclass, field
import hashlib
import io
import itertools
import lzma
import math
import re
import struct
import tarfile
from typing import Iterator, NamedTuple
import zipfile
import zlib

try:
    import file_contents as contents
except ImportError:  # pragma: no cover
    from . import file_contents as contents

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
MAX_MEMBERS, MAX_MEMBER_BYTES, MAX_MEMBERS_BYTES = 512, 2 * 1024 * 1024, 16 * 1024 * 1024
# An archive inside is only passed through: of its own bytes no more than MAX_MEMBER_BYTES are looked at.
MAX_INNER_BYTES, MAX_INNER_TOTAL = 24 * 1024 * 1024, 64 * 1024 * 1024
# Packed bytes that are read in all: many entries can share the same long data that unpacks to nothing.
MAX_PACKED_BYTES, PACKED_PIECE = 128 * 1024 * 1024, 64 * 1024
MAX_READ_DEPTH = 6  # deeper than any archive that people make; more than MAX_ARCHIVE_DEPTH is already suspicious
MAX_ZIP_GUESSES = 4096
MAX_STREAM_PARTS = 64
MAX_TAR_HEADERS = 4096
XZ_MEMORY = 80 * 1024 * 1024  # "xz -9" needs 65 MB
MAX_HASHED_BYTES = 100 * 1024 * 1024
ENTROPY_SAMPLES, ENTROPY_SAMPLE_BYTES, MAX_ENTROPY_CHUNKS = 64, 512, 256

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"PK00PK\x03\x04")  # the last two begin a split archive
_BYTE_ORDER_MARKS = (b"\xff\xfe", b"\xfe\xff")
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

# The two short names also turn up by chance in packed data, so what has to follow them counts as well.
_PDF_ACTION_RE = re.compile(
    rb"/(?:JavaScript|Launch|OpenAction|EmbeddedFile|RichMedia)(?![A-Za-z0-9_])|/(?:JS|AA)(?=\s{0,8}(?:\(|<|\d{1,8}\s))"
)
_PDF_LAUNCH_RE = re.compile(rb"/(?:Launch|RichMedia)(?![A-Za-z0-9_])")
_PDF_SCRIPT_RE = re.compile(rb"/JavaScript(?![A-Za-z0-9_])|/JS(?=\s{0,8}(?:\(|<|\d{1,8}\s))")
_PDF_ACTION_NAMES = frozenset({b"/JavaScript", b"/JS", b"/Launch", b"/OpenAction", b"/AA", b"/EmbeddedFile", b"/RichMedia"})

# The patterns of scripts read a lower-case copy of the file. With (?i) Python cannot look for the fixed first letters of
# a pattern, and takes five to thirty times as long.
_PS_INVOKE_RE = re.compile(rb"\binvoke-expression\b")
_SCRIPT_OBFUSCATION_PATTERNS = (
    re.compile(rb"-e(?:ncodedcommand|nc)?\s+[a-z0-9+/=]{16,}"),
    _PS_INVOKE_RE,
    re.compile(rb"\bdownloadstring[\"']?\s*\("),
    re.compile(rb"\bfrombase64string\s*\("),
    re.compile(rb"-w(?:in(?:dowstyle)?)?\s+hidden\b"),
    re.compile(rb"\beval\s*\(\s*base64_decode\s*\("),
    re.compile(rb"/dev/tcp/[0-9a-z.-]+/\d+"),
    re.compile(rb"\b(?:wscript\.shell|activexobject)\b"),
    re.compile(rb"\beval\s*\(\s*atob\s*\("),
)

# Three letters turn up by chance in packed data (about once in 4 MB), so there they must stand next to readable text.
# "icm iex ihy" is from the list of commands that every page with coloured source code carries.
_IEX_RE = re.compile(rb"(?<!\bicm )\biex\b")
_IEX_IN_TEXT_RE = re.compile(rb"(?<=[\t\r\n\x20-\x7e]{8})\biex\b|\biex\b(?=[\t\r\n\x20-\x7e]{8})")
_IEX_LETTERS_RE = re.compile(rb"iex")
_TEXT_TYPES = frozenset({"php", "script", "text", "hta"})

_PS_ENCODED_CMD_RE = re.compile(rb"-e(?:ncodedcommand|nc)\s+[a-z0-9+/=]{16,}")
# PowerShell accepts every shortened form of -EncodedCommand, down to -e.
_ENC_FORMS = "|".join(["encodedcommand"[:n] for n in range(14, 0, -1)] + ["ec"]).encode()
_PS_SHORT_ENC_RE = re.compile(
    rb"\bpowershell(?:\.exe)?\b[^\r\n]{0,120}?\s[-/](?:" + _ENC_FORMS + rb")\s+[\"']?[a-z0-9+/=]{16,}")
_PS_DOWNLOAD_STR_RE = re.compile(rb"\bdownloadstring[\"']?\s*\(")
_PS_IEX_RE = re.compile(rb"\b(?:iex|invoke-expression)\b")
_VBS_WSH_RE = re.compile(rb"\bwscript\.shell\b")
_VBS_EXEC_CTX_RE = re.compile(rb"(?:\.(?:run|exec)\b|powershell|cmd\.exe|mshta|xmlhttp|adodb\.stream|-enc\b)")

_WEBSHELL_PATTERNS = (
    re.compile(rb"<\?(?:php|=)?(?:[^<\x00]|<(?![?%])){0,512}\b(?:system|shell_exec|passthru|proc_open|exec|eval|assert)\s*\(\s*\$(?:_get|_post|_request|_cookie|globals)"),
    re.compile(rb"<\?(?:php|=)?(?:[^<\x00]|<(?![?%])){0,512}(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|str_rot13)\s*\("),
    re.compile(rb"<%(?:[^<\x00]|<(?![?%])){0,512}\b(?:eval|execute)(?:\s*\(|\s+)request\s*\("),
    re.compile(rb"(?:runtime\.getruntime\(\)\.exec|new\s+processbuilder)\s*\([^\x00;]{0,256}request\.getparameter\s*\("),
)

# A function whose name is in a variable, called with what the visitor sent, in a file that also names a command function.
_PHP_VARIABLE_CALL_RE = re.compile(rb"(?<![>:\w$])\$\w{1,64}\s*\(\s*@?\$_(?:get|post|request|cookie)\b")
_PHP_COMMAND_NAME_RE = re.compile(rb"[\"'](?:system|shell_exec|passthru|proc_open|popen|exec|assert)[\"']")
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

# What a double click starts, then what else can do harm, then the parts of a document that say what it does.
_LOOK_FIRST = (
    (".lnk", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".bat", ".cmd", ".exe", ".scr", ".com", ".pif", ".cpl", ".msi",
     ".iso", ".img", ".one", ".ps1", "vbaproject.bin"),
    (".dll", ".zip", ".php", ".bin", ".rels", ".docm", ".xlsm", ".doc", ".xls", ".rtf", ".html", ".htm", ".pdf", ".sh"),
)
# invoice.pdf.exe: the first ending is there to be read, the second one to be run.
_TWO_ENDINGS_RE = re.compile(r"(?i)\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif)[\s_]{0,64}\.(?:exe|scr|com|pif|bat|cmd|lnk|js|vbs|hta)$")
_MACRO_LAUNCH_RE = re.compile(rb"(?i)WScript\.Shell|powershell|cmd\.exe|mshta|URLDownloadToFile|ADODB\.Stream|XMLHTTP")

# Macros. A name that starts them, a command that runs a program, and one that fetches or writes it.
_MACRO_AUTO_RE = re.compile(rb"\b(?:auto_?(?:open|exec|close|new|exit)|document_?(?:open|close|new)|workbook_?(?:open|activate|beforeclose))\b")
_MACRO_AUTO_SOURCE_RE = re.compile(rb"\b(?:sub|function)\s{1,8}" + _MACRO_AUTO_RE.pattern[2:])
_MACRO_RUN_RE = re.compile(rb"wscript\.shell|shell\.application|win32_process|\bshell\s{0,4}[(\"]|\bshell\s{1,4}\w|shellexecute|powershell"
                           rb"|\bcmd(?:\.exe)?\"?\s{1,4}/[ck]|mshta|rundll32|regsvr32|certutil|bitsadmin")
_MACRO_FETCH_RE = re.compile(rb"\bcurl(?:\.exe)?\s|\bwget\s|xmlhttp|winhttprequest|urldownloadtofile|adodb\.stream|powershell|certutil|bitsadmin|mshta|start-bitstransfer")
_MACRO_INJECT_RE = re.compile(rb"virtualalloc(?:ex)?\b|ntallocatevirtualmemory|heapcreate\b")
_MACRO_INJECT_RUN_RE = re.compile(rb"createthread|createremotethread|queueuserapc|enumsystemlocales|enumwindows|callwindowproc|settimer|createtimerqueue")
_MACRO_UNNAMED_RE = re.compile(rb"\b(?:create|get)object\s{0,4}\(\s{0,4}[a-z_]")  # the name of the object is in a variable
_MACRO_HIDE_RE = re.compile(rb"(?:\bchrw?\$?\s{0,2}\([^()\r\n]{1,24}\)\s{0,4}[&+]\s{0,4}){4}|\bstrreverse\s{0,2}\(|(?:\"[^\"\r\n]{1,8}\"\s{0,4}[&+]\s{0,4}){8}")
_OLD_MACRO_RUN_RE = re.compile(rb"<(?:\w+:)?f\b[^>]{0,200}>[^<]{0,2000}\b(?:exec|call|register)\s{0,4}\(")
_RELATION_RE = re.compile(rb"<relationship\b[^>]{0,2000}>")
_BAD_TARGET_RE = re.compile(rb"\btarget\s{0,4}=\s{0,4}[\"'](?:mhtml:|ms-msdt:|search-ms:|ms-appinstaller:|script:|x-usc:)")
_BARE_ADDRESS_RE = re.compile(rb"\btarget\s{0,4}=\s{0,4}[\"'](?:https?://|file:/{2,5}|\\\\)\d{1,3}(?:\.\d{1,3}){3}\b")
_FIELD_TEXT_RE = re.compile(rb"<w:instrtext\b[^>]{0,200}>([^<]{0,2000})")
_DDE_RE = re.compile(rb"dde(?:auto)?\s.{0,200}?(?:cmd|powershell|mshta|rundll32|regsvr32|certutil)", re.DOTALL)

# A shortcut that passes a program something to do, not one that only opens it.
_SHORTCUT_TOOL_RE = re.compile(rb"powershell|pwsh|cmd\.exe|mshta|[wc]script|rundll32|regsvr32|certutil|bitsadmin|forfiles|conhost|msiexec|\bcurl")
_SHORTCUT_TASK_RE = re.compile(rb"https?://|\\\\\d{1,3}\.|\\\\[\w.-]{1,64}@|frombase64|\biex\b|downloadstring|invoke-|[-/](?:enc|e|ec|w|windowstyle)\s{1,4}\w|\.(?:dll|js|vbs|hta|ps1|bat|cmd)\b|%temp%|%appdata%")

# A web page that writes a file by itself, and a script that unpacks and loads one.
_PAGE_SAVES_RE = re.compile(rb"createobjecturl|mssaveoropenblob|mssaveblob|\.download\b|\bdownload\s{0,4}=")
_SCRIPT_LOADS_RE = re.compile(rb"frombase64string|certutil|writeallbytes|adodb\.stream|b64decode|base64\s{1,4}(?:-d|--decode)|\batob\s{0,4}\(")

# The script that a bot leaves on a router or camera: fetch from a bare address, make it runnable, run it.
_FETCH_BARE_RE = re.compile(rb"\b(?:wget|curl|tftp|ftpget)\b[^\r\n;|&]{0,200}?(?:https?://|ftp://|\s)(\d{1,3}(?:\.\d{1,3}){3})\b[^\r\n;|&]{0,200}")
_MAKE_RUNNABLE_RE = re.compile(rb"\bchmod\s{1,4}(?:-r\s{1,4})?(?:[0-7]?[1357][0-7]{2}|[ugoa]{0,4}\+[rwx]{0,2}x)\b")
_RUN_LOCAL_RE = re.compile(rb"(?:^|[;&|\s])(?:\./[\w.${-]|(?:ba|da|a)?sh\s{1,4}[\w./$-])|(?:^|[;&|\n])\s{0,8}/(?:tmp|var/run|var/tmp|dev/shm|mnt)/[\w.$-]")
_PROCESSOR_RE = re.compile(rb"[./_-](mips(?:el|le|64)?|mpsl|arm(?:v?[4-7]l?|64)?|aarch64|x86(?:_64)?|i[56]86|sh4|m68k|ppc|powerpc|spc|sparc|arc)\b")
_HIDDEN_PLACE_RE = re.compile(rb"\bcd\s{1,4}/(?:tmp|var/run|var/tmp|dev/shm|mnt|root)\b")

_CARRIED_PROGRAMS = frozenset({"pe", "elf", "lnk", "hta", "iso"})
_LOCKED_RE = re.compile(r"(?i)\.(?:exe|scr|com|pif|lnk|js|jse|vbs|vbe|wsf|hta|bat|cmd|msi|iso|img|cpl)$")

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


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte over [0.0, 8.0]."""
    if len(data) > ENTROPY_SAMPLES * ENTROPY_SAMPLE_BYTES:
        # Of a large file, pieces from all over it. The result differs in the third digit; counting everything took a third
        # of the whole scan.
        step = (len(data) - ENTROPY_SAMPLE_BYTES) // (ENTROPY_SAMPLES - 1)
        data = b"".join(data[at : at + ENTROPY_SAMPLE_BYTES] for at in range(0, step * ENTROPY_SAMPLES, step))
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
    step = max(1, len(data) // chunk_size // MAX_ENTROPY_CHUNKS) * chunk_size
    for off in range(0, len(data), step):
        ent = shannon_entropy(data[off : off + chunk_size])
        if ent > max_ent:
            max_ent = ent
    return max_ent


def _from_utf16(data: bytes) -> bytes:
    """Two-byte text with a byte order mark, as Windows and every browser read it."""
    return data.decode("utf-16", "ignore").encode("utf-8", "ignore")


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
    if data.startswith(_ZIP_MAGICS):
        return "zip"
    if data.startswith(_BYTE_ORDER_MARKS):
        kind = _detect_magic_type(_from_utf16(data[:2048]), filename)
        return kind if kind in _TEXT_TYPES else "binary"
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
    if data.startswith(b"{\\rt"):
        return "rtf"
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
        (_SCRIPT_OBFUSCATION_PATTERNS[4], (b"hidden",)), (_PS_SHORT_ENC_RE, (b"powershell",)),
        (_WEBSHELL_PATTERNS[0], (b"<?",)), (_WEBSHELL_PATTERNS[1], (b"<?",)), (_WEBSHELL_PATTERNS[2], (b"<%",)),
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
        self.lower = data.lower()
        self._words: dict[bytes, bool] = {}

    def _holds(self, word: bytes) -> bool:
        if word not in self._words:
            self._words[word] = word in self.lower
        return self._words[word]

    def has(self, pattern: re.Pattern[bytes]) -> bool:
        if pattern is _IEX_IN_TEXT_RE:  # in packed data the letters are there often, readable text beside them is not
            return any(pattern.search(self.lower[max(0, m.start() - 9) : m.end() + 9]) for m in _IEX_LETTERS_RE.finditer(self.lower))
        words = _NEEDS.get(pattern)
        return (words is None or any(map(self._holds, words))) and pattern.search(self.lower) is not None


def _plain_text(data: bytes, detected_type: str) -> bytes:
    """What the script patterns should read: the same content without the usual disguises. Only the start of a very
    large file is changed; the rest is read as it is, so that a hostile file cannot take memory many times its size."""
    head = data[:MAX_MEMBER_BYTES]
    if head.startswith(_BYTE_ORDER_MARKS):  # two-byte text, the Windows default for scripts
        head = _from_utf16(head)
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


# The key with a value behind it: the bare word can stand in a comment.
_PDF_FORM_RE = re.compile(rb"/AcroForm\s{0,8}(?:\d{1,10}\s{1,8}\d{1,5}\s{1,8}R\b|<<)")
_PDF_COMMENT_RE = re.compile(rb"%[^\r\n]*")


def _pdf_runs(data: bytes) -> bool:
    """Whether a document starts a program or runs a script. Forms check their fields with scripts, and nearly every
    document says at which page it opens: neither counts."""
    names = _PDF_HEX_RE.sub(lambda h: bytes((int(h.group(1), 16),)), data)
    return _PDF_LAUNCH_RE.search(names) is not None or (
        _PDF_SCRIPT_RE.search(names) is not None and _PDF_FORM_RE.search(_PDF_COMMENT_RE.sub(b"", names)) is None)


@dataclass
class Reading:
    """What a document says once its own packing is undone."""

    text: bytes = b""
    office: contents.OfficeContents | None = None
    object_kinds: list[str] = field(default_factory=list)  # of an RTF file
    loads_itself: bool = False


class Member(NamedTuple):
    name: str
    data: bytes
    reading: Reading = Reading()


def _look_first(info: zipfile.ZipInfo) -> tuple[int, int]:
    return _rank(info.filename)


def _rank(name: str) -> tuple[int, int]:
    name = name.lower()
    rank = next((i for i, endings in enumerate(_LOOK_FIRST) if name.endswith(endings)), len(_LOOK_FIRST))
    return rank, name.count("/")


@dataclass
class Unpacked:
    """The first files of an archive, archives inside it included."""

    members: list[Member] = field(default_factory=list)
    left: int = MAX_MEMBERS_BYTES
    bomb: bool = False
    odd: bool = False
    deep: bool = False  # more archives inside each other than MAX_ARCHIVE_DEPTH
    room: int = MAX_INNER_TOTAL  # for archives inside
    packed: int = MAX_PACKED_BYTES  # packed bytes that may still be read
    unreadable: str = ""  # why nothing at all can be said about the file
    incomplete: list[str] = field(default_factory=list)  # what was not looked at
    locked: list[str] = field(default_factory=list)  # names of files that need a password
    reading: Reading = field(default_factory=lambda: Reading())  # of the file itself

    def skipped(self, why: str) -> None:
        if why not in self.incomplete:
            self.incomplete.append(why)


class _ZipFiles(NamedTuple):
    infos: list[zipfile.ZipInfo]
    found: bool    # a directory, or at least one file
    strange: bool  # asks for a ZIP version no program has


def _zip_files(data: bytes) -> _ZipFiles:
    """The files in a ZIP archive. zipfile refuses a whole archive for one odd entry, for bytes behind its end or a split mark
    in front, which other programs forgive; then the entries are looked up one by one."""
    strange = False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = z.infolist()
        # Two archives in a row: zipfile reads the last one, some programs the first.
        if not data.startswith(b"PK\x03\x04") or not infos or min(i.header_offset for i in infos) == 0:
            return _ZipFiles(infos, True, False)
    except NotImplementedError:
        strange = True
    except (zipfile.BadZipFile, OSError, struct.error, ValueError, EOFError, RuntimeError, IndexError):
        pass
    by_place: dict[int, zipfile.ZipInfo] = {}
    first = max(0, data.find(b"PK\x03\x04"))
    listed = []
    for at in itertools.islice(_find_all(data, b"PK\x01\x02"), MAX_ZIP_GUESSES):
        if at + 46 <= len(data):
            _, _, flags, kind, _, _, _, packed, size, name = struct.unpack_from("<4HHHIIIH", data, at + 4)[:10]
            listed.append((struct.unpack_from("<I", data, at + 42)[0], flags, kind, packed, size, data[at + 46 : at + 46 + name]))
    shift = first - min((x[0] for x in listed), default=0)  # what stands in front of the archive
    for place, *entry in listed:
        for start in (place, place + shift):
            if data.startswith(b"PK\x03\x04", start):
                by_place.setdefault(start, _zip_info(start, *entry))
                break
    for at in itertools.islice(_find_all(data, b"PK\x03\x04"), MAX_ZIP_GUESSES):
        if at not in by_place and at + 30 <= len(data):
            flags, kind, _, _, _, packed, size, name = struct.unpack_from("<4HIIIH", data, at + 6)
            by_place[at] = _zip_info(at, flags, kind, packed, size, data[at + 30 : at + 30 + name])
    return _ZipFiles(list(by_place.values()), bool(listed), strange)


def _find_all(data: bytes, what: bytes) -> Iterator[int]:
    at = data.find(what)
    while at != -1:
        yield at
        at = data.find(what, at + 1)


def _zip_info(place: int, flags: int, kind: int, packed: int, size: int, name: bytes) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name.decode("utf-8" if flags & 0x800 else "cp437", "replace") or "?")
    info.header_offset, info.flag_bits, info.compress_type = place, flags, kind
    # Sizes that only stand behind the data (bit 3) or in a longer field: everything up to the end is tried.
    info.compress_size = 1 << 31 if packed == 0xFFFFFFFF or packed == 0 and flags & 8 else packed
    info.file_size = 0 if size == 0xFFFFFFFF else size
    return info


def member_hashes(data: bytes, unpacked: Unpacked) -> Iterator[str]:
    """SHA-256 of the files in an archive, also of such that are too large to be looked at."""
    for member in unpacked.members:
        if len(member.data) < MAX_MEMBER_BYTES:
            yield hashlib.sha256(member.data).hexdigest()
    left, room = MAX_HASHED_BYTES, Unpacked()
    try:
        if data.startswith(_ZIP_MAGICS):
            for info in sorted(_zip_files(data).infos, key=_look_first)[:MAX_MEMBERS]:
                if info.flag_bits & 1 or info.file_size < MAX_MEMBER_BYTES:
                    continue
                whole = hashlib.sha256()
                try:
                    for piece in _zip_pieces(data, info, room):
                        left -= len(piece)
                        whole.update(piece)
                        if left <= 0:
                            return
                except _DAMAGED:
                    continue
                yield whole.hexdigest()
        elif data.startswith(b"\x1f\x8b"):
            whole = hashlib.sha256()
            stream = zlib.decompressobj(31)
            pending = data
            while left > 0 and pending and not stream.eof:
                piece = stream.decompress(pending, 1 << 18)
                pending = stream.unconsumed_tail
                left -= len(piece)
                whole.update(piece)
            if left > 0:
                yield whole.hexdigest()
        elif data[257:262] == b"ustar":
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
                for _, info in zip(range(MAX_MEMBERS), t):
                    if info.isreg() and info.size >= MAX_MEMBER_BYTES:
                        yield hashlib.sha256(data[info.offset_data:info.offset_data + info.size]).hexdigest()
    except _DAMAGED:
        return


# What the readers of the standard library raise on damaged input.
_DAMAGED = (zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, OSError, EOFError, ValueError, struct.error,
            NotImplementedError, RuntimeError, MemoryError)


def only_text(data: bytes | bytearray) -> bool:
    """Whether a file is text that carries no file and is no document: nothing in it has to be taken apart."""
    head = bytes(data[:1024])
    return (_detect_magic_type(head) in ("text", "script", "php") and data[257:262] != b"ustar"
            and not head.startswith((b"BZh", b"MZ", *_BYTE_ORDER_MARKS))
            and contents.FILE_START_RE.search(data) is None)


def _read_document(data: bytes) -> tuple[Reading, list[Member]]:
    """The packed parts of a document, and the files it carries."""
    reading, files = Reading(), []
    if data.startswith(_OLE2_MAGIC):
        office = contents.read_office(data)
        reading.office, reading.text = office, office.source
        files = [Member(e.name, e.data) for e in office.files]
    elif data.startswith(b"{\\rt"):
        rtf = contents.read_rtf(data)
        reading.loads_itself = rtf.loads_itself
        for raw in rtf.objects:
            kind, inside = contents.rtf_files(raw)
            reading.object_kinds.append(kind)
            files += [Member(e.name, e.data) for e in inside]
    elif b"%PDF-" in data[:1024]:
        reading.text = contents.read_pdf(data)
    elif data.startswith(_BYTE_ORDER_MARKS):
        reading.text = _from_utf16(data)
        files = [Member("", raw) for raw in contents.written_out_files(reading.text)]
    elif _looks_textual(data[:1024]):
        files = [Member("", raw) for raw in contents.written_out_files(data)]
    return reading, files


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
            box.skipped("a packed part is damaged or needs too much memory")
            break
        if not part.eof:
            if len(out) <= limit:
                box.skipped("a packed part is cut off")
            break
        data = part.unused_data
    return out[:limit], len(out) > limit


def _zip_pieces(data: bytes, info: zipfile.ZipInfo, box: Unpacked) -> Iterator[bytes]:
    """The content of a file in a ZIP archive. The size that the archive states may be false, so it is not used."""
    start = info.header_offset + 30 + sum(struct.unpack_from("<HH", data, info.header_offset + 26))
    raw, kind = data[start:start + info.compress_size], info.compress_type
    if kind == zipfile.ZIP_STORED:
        for at in range(0, len(raw), 1 << 18):
            yield raw[at : at + (1 << 18)]
        return
    if kind == zipfile.ZIP_DEFLATED:
        part = zlib.decompressobj(-zlib.MAX_WBITS)
    elif kind == zipfile.ZIP_BZIP2:
        part = bz2.BZ2Decompressor()
    elif kind == zipfile.ZIP_LZMA:
        length, setup, memory = struct.unpack_from("<HBI", raw, 2)
        if length != 5 or setup >= 225 or memory > XZ_MEMORY:
            raise NotImplementedError
        part = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{
            "id": lzma.FILTER_LZMA1, "dict_size": max(memory, 4096), "lc": setup % 9, "lp": setup // 9 % 5, "pb": setup // 45}])
        raw = raw[9:]
    elif kind == 95:
        part = lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=XZ_MEMORY)
    else:
        raise NotImplementedError
    at, rest, more = 0, b"", False  # rest: input that zlib gives back; more: output may be waiting
    while not part.eof:
        if not rest and not more:
            if at >= len(raw):
                break
            if box.packed <= 0:
                box.bomb = True  # entries that share their data: no honest archive gets here
                box.skipped("more packed data than is read")
                break
            rest = raw[at : at + PACKED_PIECE]
            at += len(rest)
            box.packed -= len(rest)
        piece = part.decompress(rest, 1 << 18)
        if kind == zipfile.ZIP_DEFLATED:
            rest, more = part.unconsumed_tail, len(piece) == 1 << 18
        else:
            rest, more = b"", not part.eof and not part.needs_input
        if piece:
            yield piece


def _read_zipped(data: bytes, info: zipfile.ZipInfo, box: Unpacked) -> bytes:
    """The start of a file in a ZIP archive, or all of it if it is an archive too."""
    out, limit = bytearray(), MAX_MEMBER_BYTES
    try:
        for piece in _zip_pieces(data, info, box):
            out += piece
            if len(out) > MAX_MEMBER_BYTES and limit == MAX_MEMBER_BYTES and _is_archive(out):
                limit = max(limit, min(MAX_INNER_BYTES, box.room))
            if len(out) > limit:
                break
    except NotImplementedError:
        box.skipped("packed in a way that is not read")
    except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError, struct.error):
        box.skipped("a file in the archive is damaged")  # what came before the damage counts, and so do the other files
    if len(out) > max(info.file_size, 1024) and len(out) > MAX_ARCHIVE_RATIO * max(1, min(info.compress_size, len(data))):
        box.bomb = True
    return bytes(out[: limit + 1])


def _is_archive(data: bytes | bytearray) -> bool:
    return (data.startswith((*_ZIP_MAGICS, b"\x1f\x8b", b"BZh", b"\xfd7zXZ\0")) or data[257:262] == b"ustar"
            or data[0x8001:0x8006] == b"CD001")


def _members_of(data: bytes, box: Unpacked) -> Iterator[Member]:
    """The files in an archive or disc image, what can do harm first and small before large, so that other files do not
    use up the limits."""
    if data.startswith(_ZIP_MAGICS):
        infos, found, _ = _zip_files(data)
        if not found:
            box.skipped("the archive is damaged or cut off")
        infos = [i for i in infos if not i.is_dir()]
        locked = [i for i in infos if i.flag_bits & 1]
        box.locked += [i.filename for i in locked][:MAX_MEMBERS]
        for info in sorted((i for i in infos if not i.flag_bits & 1), key=lambda i: (*_look_first(i), i.file_size)):
            yield Member(info.filename, _read_zipped(data, info, box))
    elif data.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\0")):
        out, more = _open_stream(data, MAX_MEMBER_BYTES, box)
        if more and _is_archive(out):
            out, more = _open_stream(data, max(MAX_MEMBER_BYTES, min(MAX_INNER_BYTES, box.room)), box)
        if len(out) >= MAX_MEMBER_BYTES:  # a small file that packs well is no danger to anyone
            box.bomb |= len(out) > max(MIN_BOMB_BYTES, MAX_ARCHIVE_RATIO * len(data))
        if more:
            box.skipped("the rest of a large packed file")
        yield Member("", out)
    elif data[257:262] == b"ustar":
        found: list[tarfile.TarInfo] = []
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
                # A Python without the fix for CVE-2025-8194 accepts a member of negative size and then reads it for ever.
                for count, info in enumerate(t):
                    if count >= MAX_TAR_HEADERS:
                        box.skipped("more files than are looked at")
                        break
                    if info.isreg():
                        found.append(info)
        except _DAMAGED:
            box.skipped("the archive is damaged or cut off")
        for info in sorted(found, key=lambda i: (*_rank(i.name), i.size)):
            yield Member(info.name, data[info.offset_data:info.offset_data + min(info.size, MAX_INNER_BYTES)])
    elif data[0x8001:0x8006] == b"CD001":
        for name, start, size in sorted(contents.disc_files(data), key=lambda f: (*_rank(f[0]), f[2])):
            yield Member(name, data[start : start + min(size, MAX_INNER_BYTES)])


def unpack(data: bytes) -> Unpacked:
    """The files in a file, read in memory within the limits above. Damaged parts are left out."""
    box = Unpacked()
    todo: list[tuple[bytes, int, list[Member]]] = []

    def take(outer: bytes, depth: int) -> Reading:
        try:
            reading, files = _read_document(outer[:MAX_MEMBER_BYTES] if depth and _is_archive(outer) else outer)
        except (ValueError, struct.error, IndexError, MemoryError):
            reading, files = Reading(), []
        archive = _is_archive(outer)
        # Packing a tar file is one step for whoever does it, and so it is here.
        levels = depth + (archive and outer[257:262] != b"ustar" or bool(files))
        box.deep |= archive and levels > MAX_ARCHIVE_DEPTH
        if levels > MAX_READ_DEPTH:
            box.bomb = True
        elif archive or files:
            todo.append((outer, levels, files))
        return reading

    if data.startswith(_ZIP_MAGICS):
        found = _zip_files(data)
        if not found.found:
            box.unreadable = "the archive is damaged or cut off"
        box.odd |= found.strange
    box.reading = take(data, 0)
    while todo:
        outer, depth, files = todo.pop(0)
        try:
            for member in itertools.chain(files, _members_of(outer, box)):
                if len(box.members) >= MAX_MEMBERS or box.left <= 0:
                    box.skipped("more files than are looked at")
                    return box
                archive = _is_archive(member.data)
                inner = member.data[: max(MAX_MEMBER_BYTES, min(MAX_INNER_BYTES, box.room)) if archive else MAX_MEMBER_BYTES]
                if len(inner) < len(member.data):
                    box.skipped("the rest of a large file")
                if len(inner) > MAX_MEMBER_BYTES:
                    box.room -= len(inner)
                shown = inner[: min(MAX_MEMBER_BYTES, box.left)]
                box.left -= len(shown)
                box.members.append(Member(member.name, shown, take(inner if archive else shown, depth)))
        except _DAMAGED:
            box.skipped("a part is damaged")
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
    # Pages and scripts are text, and say so. Pictures of the SVG kind may hold a script.
    text = detected_type in _TEXT_TYPES
    if mime_base.startswith("image/") and not (text and mime_base == "image/svg+xml") or mime_base == "application/pdf":
        return True
    if mime_base.startswith("text/"):  # then the address may end in anything, as in /File:cat.jpg
        return not text
    ext = _extract_extension(filename)
    if ext in _CLAIMED_BENIGN_EXTENSIONS and not (text and ext in (".txt", ".csv")):
        return True
    return False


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
        "writable_exec_sections": 0,
        "packed_name": False,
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
        _timestamp,
        _sym_ptr,
        _num_syms,
        opt_size,
        _chars,
    ) = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)

    sec_table_off = e_lfanew + 24 + opt_size
    if num_sections == 0 or sec_table_off + 40 > len(data):
        res["max_section_entropy"] = _chunk_max_entropy(data)
        return res

    bounded_sections = min(num_sections, MAX_PE_SECTIONS)
    max_ent = 0.0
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

    if parsed == 0:
        max_ent = _chunk_max_entropy(data)

    res["max_section_entropy"] = max_ent
    res["writable_exec_sections"] = w_exec
    res["packed_name"] = packed
    return res


def _parse_elf_metrics(data: bytes) -> dict[str, float | int | bool]:
    res: dict[str, float | int | bool] = {
        "max_section_entropy": 0.0,
        "writable_exec_sections": 0,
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
    res["max_section_entropy"] = max_ent
    res["writable_exec_sections"] = w_exec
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

    # An archive that asks for a ZIP version no program has was built to stop a scanner.
    infos, _, strange = _zip_files(data)
    state["unreadable"] = bool(state["unreadable"]) or strange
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
    if ratio > MAX_ARCHIVE_RATIO and total_uncomp > MIN_BOMB_BYTES:
        state["zip_bomb"] = True


def _inspect_gzip_bytes(data: bytes) -> bool:
    """Whether the data unpacks to more than 100 times its size and 1 MB. Memory stays small.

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
                        return True
            pos -= len(stream.unused_data)
    except zlib.error:
        pass
    return False


def _judge_macro(source: bytes, names: bytes) -> tuple[int, str]:
    """source: the text of the macros; names: where the names in them can be found, if the text was taken out."""
    text = source.lower() if source else names.lower()
    auto = (_MACRO_AUTO_SOURCE_RE if source else _MACRO_AUTO_RE).search(text) is not None
    run = _MACRO_RUN_RE.search(text) is not None
    fetch = _MACRO_FETCH_RE.search(text) is not None
    inject = _MACRO_INJECT_RE.search(text) is not None and _MACRO_INJECT_RUN_RE.search(text) is not None
    # Many offices use macros, also such that start with the document and open a program. Bringing the program along,
    # hiding its name or writing to the memory of a process is a different matter.
    if auto and (inject or run and fetch or (run or _MACRO_UNNAMED_RE.search(text)) and _MACRO_HIDE_RE.search(text)):
        return 85, "macro_starts_programs"
    if inject or auto and (run or fetch) or run and fetch:
        return 55, "macro_can_start_programs"
    return (30, "macro_starts_by_itself") if auto else (0, "")


def _judge_office(office: contents.OfficeContents) -> tuple[int, list[str]]:
    score, reason = _judge_macro(office.source, office.compiled) if office.compiled else (0, "")
    reasons = [reason] if reason else []
    if office.old_macro_runs and office.old_macro_sheet == "hidden":
        score, reasons = max(score, 80), [*reasons, "hidden_macro_sheet_runs_programs"]
    elif office.old_macro_runs:
        score, reasons = max(score, 55), [*reasons, "macro_sheet_runs_programs"]
    return score, reasons


def _judge_part(member: Member) -> tuple[int, str]:
    """A part of an Office document in the newer format, which is a zip archive."""
    name = member.name.lower()
    if name.endswith(".rels"):
        for relation in _RELATION_RE.findall(member.data[:MAX_MEMBER_BYTES].lower()):
            if b"external" in relation and b"/hyperlink" not in relation:
                if _BAD_TARGET_RE.search(relation):
                    return 85, "document_calls_a_program"
                if _BARE_ADDRESS_RE.search(relation) and b"/image" not in relation:
                    return 80, "document_loads_from_bare_address"
                if b"/attachedtemplate" in relation and re.search(rb"target\s*=\s*[\"']https?:", relation):
                    return 50, "document_loads_template"
    elif "/macrosheets/" in name and _OLD_MACRO_RUN_RE.search(member.data.lower()):
        return 80, "macro_sheet_runs_programs"
    elif name in ("word/document.xml", "word/footnotes.xml", "word/header1.xml") and b"instrText" in member.data:
        # A field may be cut into pieces.
        if _DDE_RE.search(b"".join(_FIELD_TEXT_RE.findall(member.data[:MAX_MEMBER_BYTES].lower()))):
            return 80, "document_starts_a_program"
    return 0, ""


def _judge_members(unpacked: Unpacked, outer_type: str, outer_text: bytes) -> tuple[int, list[str]]:
    """The worst score of the files in a file, and why."""
    worst: tuple[int, list[str]] = (0, [])
    macros = auto = launch = shortcut = False
    office_parts = any(m.name == "[Content_Types].xml" or m.name.startswith(("word/", "xl/", "ppt/")) for m in unpacked.members)

    def note(score: int, *reasons: str) -> None:
        nonlocal worst
        if score > worst[0]:
            worst = (score, list(reasons))

    for member in unpacked.members:
        # An archive's own members are in the list already, so nothing is unpacked a second time.
        report = analyze_bytes(member.data, filename=member.name, unpacked=Unpacked(reading=member.reading))
        kind = report.detected_type
        if member.reading.office is not None:
            score, reasons = _judge_office(member.reading.office)
            note(score, *reasons)
            if member.reading.office.compiled:
                continue
        if office_parts:
            score, reason = _judge_part(member)
            note(score, reason)
        if outer_type in ("ole2", "rtf") and kind in _CARRIED_PROGRAMS | {"script"}:
            note(80 if kind in _CARRIED_PROGRAMS else 50, "document_carries_program")
        elif outer_type in ("text", "script", "hta", "php") and kind in _CARRIED_PROGRAMS:
            brings = _PAGE_SAVES_RE.search(outer_text) or _SCRIPT_LOADS_RE.search(outer_text)
            note(80 if brings else 50, "text_carries_program")
        shortcut |= kind == "lnk"
        if kind == "zip" and not report.zip_bomb:
            continue  # what is in it is judged on its own
        if b"_VBA_PROJECT" in member.data or member.name.lower().endswith("vbaproject.bin"):
            macros = True
            auto |= any(m in member.data for m in _AUTO_START)
            launch |= _MACRO_LAUNCH_RE.search(member.data) is not None
            continue
        note(report.score, *report.reasons)
    # The macros of a file that is damaged or no compound file, read as they stand there.
    if macros and auto and launch:
        note(85, "macro_starts_programs")
    if outer_type == "iso" and shortcut:
        note(80, "disc_image_with_shortcut")
    if any(_TWO_ENDINGS_RE.search(name) for name in unpacked.locked):
        note(85, "two_file_endings")
    elif any(_LOCKED_RE.search(name) for name in unpacked.locked):
        # Whoever sends a program under a password wants no scanner to see it, or has a mail server that takes no programs.
        note(80 if outer_type in ("text", "script", "hta") and _PAGE_SAVES_RE.search(outer_text) else 50, "locked_archive_with_program")
    return worst


def _judge_device_script(text: bytes) -> tuple[int, str]:
    """text: a lower-case shell script."""
    places = {m.group(1) for m in _FETCH_BARE_RE.finditer(text)}
    if not places or not _MAKE_RUNNABLE_RE.search(text) or not _RUN_LOCAL_RE.search(text):
        return 0, ""
    processors = len(set(_PROCESSOR_RE.findall(text)))
    if processors >= 3 or _HIDDEN_PLACE_RE.search(text):
        return 80, "script_brings_program_from_bare_address"
    return 50, "script_runs_download_from_bare_address"


def analyze_bytes(
    data: bytes,
    filename: str = "",
    declared_mime: str = "",
    unpacked: Unpacked | None = None,
) -> FileHeuristicReport:
    """Static checks of a file and of the files in it.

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
        )
    if not buf:
        return FileHeuristicReport(
            score=0,
            reasons=[],
            detected_type="empty",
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
        reasons.append("mime_extension_masquerade")
        score += 38

    if detected_type in _ACTIVE_TYPES and _TWO_ENDINGS_RE.search(filename):
        reasons.append("two_file_endings")
        score = max(score, 85)

    max_sec_ent = overall_ent
    w_exec_sections = 0
    packed_name = False
    susp_import_hits = 0

    if detected_type == "pe":
        pe = _parse_pe_metrics(buf)
        max_sec_ent = float(pe["max_section_entropy"])
        w_exec_sections = int(pe["writable_exec_sections"])
        packed_name = bool(pe["packed_name"])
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
        w_exec_sections = int(elf["writable_exec_sections"])
        if w_exec_sections > 0:
            reasons.append("elf_writable_executable_section")
            score += 20

    if detected_type in ("pe", "elf") and max_sec_ent > 7.2:
        reasons.append("high_section_entropy")
        score += 30

    # Office programs and build tools hold these words as well. A document is no program, unless a zip archive hangs at its end.
    no_document = detected_type in ("pe", "elf") and b"PK\x05\x06" not in buf[-65557:] or detected_type in _TEXT_TYPES or (
        detected_type == "binary" and b"PK\x05\x06" not in buf and _OLE2_MAGIC not in buf)
    macro_hits = 0 if no_document else sum(1 for m in _MACRO_MARKERS if m in buf)
    text = _plain_text(buf, detected_type)
    if unpacked is None:
        unpacked = unpack(buf)
    reading = unpacked.reading
    pdf_action_hits = _pdf_actions(reading.text or buf) if detected_type == "pdf" or b"%PDF-" in buf[:1024] else 0
    seen = _Text(text)
    script_hits = sum(1 for pat in _SCRIPT_OBFUSCATION_PATTERNS if seen.has(pat))
    if not seen.has(_PS_INVOKE_RE) and seen.has(_IEX_RE if detected_type in _TEXT_TYPES else _IEX_IN_TEXT_RE):
        script_hits += 1  # the short and the long name count once, as one command
    webshell_hits = sum(1 for pat in _WEBSHELL_PATTERNS if seen.has(pat)) if b"(" in text else 0
    if b"<?" in text[:4096] and _PHP_VARIABLE_CALL_RE.search(seen.lower) and _PHP_COMMAND_NAME_RE.search(_PHP_JOINED_RE.sub(b"", seen.lower[:MAX_MEMBER_BYTES])):
        webshell_hits += 1

    if macro_hits > 0:
        reasons.append("ole2_ooxml_macro")
        # Where the macros can be read, what they do counts and not how many names there are.
        readable = any(r.office is not None and r.office.compiled for r in (reading, *(m.reading for m in unpacked.members)))
        score += 55 if readable else min(85, 55 + (macro_hits - 1) * 10)
    if pdf_action_hits > 0:
        reasons.append(f"pdf_active_actions:{pdf_action_hits}")
        if _pdf_runs(reading.text or buf):
            reasons.append("pdf_runs_something")
        score += 30 + min(25, (pdf_action_hits - 1) * 15)
    if script_hits > 0:
        reasons.append(f"obfuscated_script:{script_hits}")
        score += min(65, 30 + (script_hits - 1) * 15)
    if (
        _PS_ENCODED_CMD_RE.search(seen.lower)
        or (seen.has(_PS_SHORT_ENC_RE))
        or (seen.has(_PS_DOWNLOAD_STR_RE) and seen.has(_PS_IEX_RE))
        or (seen.has(_VBS_WSH_RE) and _VBS_EXEC_CTX_RE.search(seen.lower))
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
        words = buf.lower().replace(b"\0", b"")  # the arguments are two-byte text
        if _SHORTCUT_TOOL_RE.search(words):
            reasons.append("lnk_command_execution")
            score += 55 if _SHORTCUT_TASK_RE.search(words) else 35
    elif detected_type == "iso" and _ISO_SMUGGLE_RE.search(buf[:131072]):
        reasons.append("iso_executable_smuggling")
        score += 40
    elif detected_type in ("hta", "onenote"):
        reasons.append(f"{detected_type}_smuggling")
        score += 40
    elif detected_type in ("text", "script") and b"chmod" in seen.lower:
        fetched, reason = _judge_device_script(seen.lower[:MAX_MEMBER_BYTES])
        if fetched:
            reasons.append(reason)
            score = max(score, fetched)
    elif detected_type == "rtf" and any(k in ("equation.3", "ole2link", "package", "htmlfile") for k in reading.object_kinds):
        reasons.append("rtf_object_that_runs")
        score = max(score, 85 if reading.loads_itself else 50)
    if reading.office is not None:
        office_score, office_reasons = _judge_office(reading.office)
        reasons += office_reasons
        score = max(score, office_score)

    zip_bomb = False
    archive_depth = 0

    if detected_type == "zip":
        zip_state: dict[str, object] = {
            "max_depth": 1,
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
        if bool(zip_state["zip_bomb"]) or bool(zip_state["nested_bomb"]):
            zip_bomb = True
            reasons.append("zip_bomb_detected")
            score = max(score, 95)
        if bool(zip_state["has_macro"]) and "ole2_ooxml_macro" not in reasons:
            reasons.append("ole2_ooxml_macro")
            score += 55
        if bool(zip_state["unreadable"]):
            reasons.append("archive_built_to_be_unreadable")
            score += 40
        if bool(zip_state["dangerous_member"]):
            reasons.append("archive_executable_member")
            score += 25
    elif detected_type == "gzip":
        archive_depth = 1
        if _inspect_gzip_bytes(buf):
            zip_bomb = True
            reasons.append("gzip_bomb_detected")
            score = max(score, 95)

    if unpacked.deep and not zip_bomb:
        reasons.append("archives_nested_too_deep")
        score = max(score, 40)
    if unpacked.members or unpacked.bomb or unpacked.odd or unpacked.locked:
        if unpacked.bomb and not zip_bomb:
            zip_bomb = True
            reasons.append("archive_bomb_detected")
            score = max(score, 95)
        if unpacked.odd and "archive_built_to_be_unreadable" not in reasons:
            reasons.append("archive_built_to_be_unreadable")
            score += 40
        inner_score, inner_reasons = (0, []) if zip_bomb else _judge_members(unpacked, detected_type, seen.lower)
        if inner_score > score or (inner_score >= 40 and inner_reasons):
            reasons += [f"inside:{r}" for r in inner_reasons]
            score = max(score, inner_score)

    return FileHeuristicReport(
        score=max(0, min(100, int(score))),
        reasons=reasons,
        detected_type=detected_type,
        mime_mismatch=mime_mismatch,
        zip_bomb=zip_bomb,
        archive_depth=archive_depth,
        max_section_entropy=round(max_sec_ent, 4),
    )
