"""What a file holds in packed or written-out form: macro source, PDF objects, disc images, embedded files.

A document rarely shows what it does in its plain bytes. Office packs macro source, PDF packs its objects, RTF writes
files as hexadecimal digits and web pages as Base64. Everything here only reads, in memory and within fixed limits,
and gives up on damaged input: a caller gets what could be read before the damage.
"""

from __future__ import annotations

import base64
import binascii
import codecs
from dataclasses import dataclass, field
import re
import struct
from typing import Iterator, NamedTuple
import zlib

MAX_OLE_ENTRIES = 4096
MAX_OLE_STREAM = 2 * 1024 * 1024
MAX_MACRO_BYTES = 512 * 1024
MAX_PDF_STREAMS = 2000
MAX_PDF_PACKED = 4 * 1024 * 1024
MAX_PDF_BYTES = 4 * 1024 * 1024
MAX_PDF_STREAM = 512 * 1024
MAX_DISC_FILES = 256
MAX_DISC_FOLDERS = 64
MAX_WRITTEN_OUT = 2 * 1024 * 1024
MAX_WRITTEN_PARTS = 16

OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_FREE = 0xFFFFFFFA  # from here on a sector number has a special meaning


class Entry(NamedTuple):
    """A file inside a file."""

    name: str
    data: bytes


# --- Compound files (OLE2): .doc, .xls, .msi and the vbaProject.bin of newer documents -------------------------------

class _Ole:
    def __init__(self, data: bytes) -> None:
        self.data = data
        shift, mini_shift = struct.unpack_from("<HH", data, 30)
        if shift not in (9, 12) or mini_shift != 6:
            raise ValueError("sector size")
        self.size = 1 << shift
        self.sectors = len(data) // self.size + 1
        first_dir, _, self.mini_cut, first_mini, _, first_di, n_di = struct.unpack_from("<7I", data, 48)
        fat_at = [s for s in struct.unpack_from("<109I", data, 76) if s < _FREE]
        seen = set()
        while first_di < _FREE and first_di not in seen and len(seen) < min(n_di, self.sectors):
            seen.add(first_di)
            block = self._sector(first_di)
            numbers = struct.unpack(f"<{len(block) // 4}I", block)
            fat_at += [s for s in numbers[:-1] if s < _FREE]
            first_di = numbers[-1] if numbers else _FREE
        fat = b"".join(self._sector(s) for s in fat_at[: self.sectors // (self.size // 4) + 2])
        self.fat = struct.unpack(f"<{len(fat) // 4}I", fat)
        mini = self._chain(first_mini, self.fat, self.size, data, 1, 1 << 22)
        self.mini_fat = struct.unpack(f"<{len(mini) // 4}I", mini[: len(mini) // 4 * 4])
        self.entries = []
        raw = self._chain(first_dir, self.fat, self.size, data, 1, MAX_OLE_ENTRIES * 128)
        for at in range(0, len(raw) - 127, 128):
            length = struct.unpack_from("<H", raw, at + 64)[0]
            name = raw[at : at + max(0, min(length, 64) - 2)].decode("utf-16-le", "replace")
            left, right, child = struct.unpack_from("<3I", raw, at + 68)
            start, size = struct.unpack_from("<II", raw, at + 116)
            self.entries.append((name, raw[at + 66], left, right, child, start, size, raw[at + 80 : at + 96]))
        root = self.entries[0] if self.entries else None
        self.mini = self._chain(root[5], self.fat, self.size, data, 1, min(root[6], len(data))) if root else b""

    def _sector(self, number: int) -> bytes:
        block = self.data[(number + 1) * self.size : (number + 2) * self.size]
        return block if len(block) == self.size else block + bytes(self.size - len(block)) if block else b""

    @staticmethod
    def _chain(start: int, fat: tuple[int, ...], size: int, data: bytes, skip: int, limit: int) -> bytes:
        out, got, left = [], 0, len(data) // size + 1  # a chain with a loop ends when it is longer than the file
        while start < _FREE and got < limit and left > 0:
            part = data[(start + skip) * size : (start + skip + 1) * size]
            if not part:
                break
            out.append(part)
            got += len(part)
            left -= 1
            start = fat[start] if start < len(fat) else _FREE
        return b"".join(out)[:limit]

    def read(self, entry: tuple) -> bytes:
        start, size = entry[5], min(entry[6], MAX_OLE_STREAM)
        if entry[6] < self.mini_cut:
            return self._chain(start, self.mini_fat, 64, self.mini, 0, size)
        return self._chain(start, self.fat, self.size, self.data, 1, size)

    def walk(self) -> Iterator[tuple[str, tuple]]:
        """Every stream and storage with the name of the storage it is in, lower case."""
        todo, seen = [(self.entries[0][4], "")] if self.entries else [], set()
        while todo:
            number, parent = todo.pop()
            if number >= len(self.entries) or number in seen:
                continue
            seen.add(number)
            entry = self.entries[number]
            todo += [(entry[2], parent), (entry[3], parent)]
            if entry[1] == 1:
                todo.append((entry[4], entry[0].lower()))
            yield parent, entry


def unpack_macro(data: bytes, at: int, limit: int) -> bytes:
    """The compressed container of [MS-OVBA] 2.4.1 that starts at this place, as far as it is sound."""
    out = bytearray()
    if data[at : at + 1] != b"\x01":
        return b""
    at += 1
    while at + 2 <= len(data) and len(out) < limit:
        header = data[at] | data[at + 1] << 8
        if header >> 12 & 7 != 3:
            break
        end, begin = min(len(data), at + (header & 0xFFF) + 3), len(out)
        at += 2
        if not header & 0x8000:
            out += data[at : at + 4096]
            at += 4096
            continue
        while at < end:
            flags = data[at]
            at += 1
            for bit in range(8):
                if at >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[at])
                    at += 1
                    continue
                if at + 2 > end:
                    return bytes(out)
                token = data[at] | data[at + 1] << 8
                at += 2
                done = len(out) - begin
                if done < 1:
                    return bytes(out)
                bits = max(4, (done - 1).bit_length())
                length, back = (token & 0xFFFF >> bits) + 3, (token >> 16 - bits) + 1
                if back > done or done + length > 4096 + 16:
                    return bytes(out)
                if back >= length:
                    out += out[-back : len(out) - back + length]
                else:
                    out += (out[-back:] * (length // back + 1))[:length]
        at = end
    return bytes(out[:limit])


_CONTAINER_RE = re.compile(rb"\x01[\x00-\xff][\xb0-\xbf]")
_TEXT_BYTES = bytes(range(32, 127)) + b"\t\r\n"


def _macro_source(stream: bytes, limit: int) -> bytes:
    """The source in a module stream. It follows compiled code of unknown length, so every possible start is tried. All
    that reads like text is kept: the code in front may look like another start, by chance or on purpose."""
    out, tried = [], 0
    for match in _CONTAINER_RE.finditer(stream):
        tried += 1
        if tried > 512:
            break
        start = unpack_macro(stream, match.start(), 64)
        if len(start) >= 16 and len(start.translate(None, _TEXT_BYTES)) * 8 < len(start):
            out.append(unpack_macro(stream, match.start(), limit))
            limit -= len(out[-1])
            if limit <= 0:
                break
    return b"\n".join(out)


@dataclass
class OfficeContents:
    source: bytes = b""     # of all macro modules
    compiled: bytes = b""   # their streams as stored: names and texts are readable there even without source
    files: list[Entry] = field(default_factory=list)
    old_macro_sheet: str = ""  # "hidden", "visible" or none
    old_macro_runs: bool = False
    locked: bool = False
    classes: list[bytes] = field(default_factory=list)


def _embedded_package(stream: bytes) -> Entry | None:
    """The file in an "Ole10Native" stream, which is how a document carries any file to be opened by a double click."""
    if len(stream) < 12:
        return None
    try:
        at = 6
        label_end = stream.index(b"\0", at)
        path_end = stream.index(b"\0", label_end + 1)
        at = path_end + 1 + 4
        temp = struct.unpack_from("<I", stream, at)[0]
        at += 4 + temp
        size = struct.unpack_from("<I", stream, at)[0]
        return Entry(stream[6:label_end].decode("latin-1"), stream[at + 4 : at + 4 + size])
    except (ValueError, struct.error):
        return None


_RUN_FUNCTION_RE = re.compile(rb"[\x21\x22\x41\x42\x61\x62][\x00-\x1e]?(?:\x6e\x00|\x96\x00|\x95\x00)")  # EXEC, CALL, REGISTER


def _old_macro_sheets(book: bytes, found: OfficeContents) -> None:
    """Excel 4 macro sheets, which are older than VBA and not shown as macros by most tools."""
    at, records = 0, 0
    while at + 4 <= len(book) and records < 200000:
        kind, size = struct.unpack_from("<HH", book, at)
        body = book[at + 4 : at + 4 + size]
        at += 4 + size
        records += 1
        if kind == 0x85 and len(body) >= 6 and body[5] == 1:
            found.old_macro_sheet = "hidden" if body[4] & 3 or found.old_macro_sheet == "hidden" else "visible"
        elif kind == 0x06 and found.old_macro_sheet and _RUN_FUNCTION_RE.search(body[20:]):
            found.old_macro_runs = True
        elif kind == 0 and size == 0:
            break


def read_office(data: bytes) -> OfficeContents:
    """What is in a compound file."""
    found = OfficeContents()
    try:
        ole = _Ole(data)
        source, compiled = [], []
        room = MAX_MACRO_BYTES
        budget = 4 * MAX_OLE_STREAM
        if ole.entries and ole.entries[0][7].strip(b"\0"):
            found.classes.append(ole.entries[0][7])  # what the whole file is
        for parent, entry in ole.walk():
            name = entry[0].lower()
            if entry[7].strip(b"\0"):
                found.classes.append(entry[7])
            if entry[1] != 2 or budget <= 0:
                continue
            if parent == "vba" and room > 0:
                stream = ole.read(entry)
                budget -= len(stream)
                compiled.append(stream[:MAX_MACRO_BYTES])
                if name != "dir" and not name.startswith("__srp_"):
                    text = _macro_source(stream, room)
                    room -= len(text)
                    source.append(text)
            elif name == "\x01ole10native":
                stream = ole.read(entry)
                budget -= len(stream)
                package = _embedded_package(stream)
                if package is not None:
                    found.files.append(package)
            elif name in ("workbook", "book"):
                stream = ole.read(entry)
                budget -= len(stream)
                _old_macro_sheets(stream, found)
            elif name == "encryptedpackage":
                found.locked = True
        found.source, found.compiled = b"\n".join(source), b"\n".join(compiled)
    except (struct.error, ValueError, IndexError, MemoryError):
        pass
    return found


# --- PDF -------------------------------------------------------------------------------------------------------------

_PDF_STREAM_RE = re.compile(rb"stream[ \t\0\f]{0,64}(?:\r\n|\n|\r)")
_PDF_OBJECT_RE = re.compile(rb"\d\s{1,64}\d{1,10}\s{1,64}obj(?![A-Za-z0-9])")
_PDF_SPACE = rb"(?:[\s\0]|%[^\r\n]{0,200}[\r\n]){0,64}"
_PDF_FILTER_RE = re.compile(rb"/(?:Filter|F)" + _PDF_SPACE + rb"(\[[^\]]{0,300}\]|/[A-Za-z0-9]{1,40})")
_PDF_PREDICTOR_RE = re.compile(rb"/(Predictor|Columns|Colors|BitsPerComponent)" + _PDF_SPACE + rb"(\d{1,6})")
_PDF_NAME_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
MAX_PDF_HEAD = 8192
MAX_PDF_LONG = 16
MAX_PDF_ROWS = 512 * 1024


def _pdf_unpack(raw: bytes, filters: bytes, limit: int) -> tuple[bytes, bool]:
    """The content of a stream, and whether the packed data was there to its end."""
    whole = True
    for name in re.findall(rb"/([A-Za-z0-9]{1,20})", re.sub(rb"%[^\r\n]*", b"", filters))[:4]:
        if name in (b"FlateDecode", b"Fl"):
            work = zlib.decompressobj()
            try:
                raw = work.decompress(raw, limit)
            except zlib.error:
                work = zlib.decompressobj(-15)
                raw = work.decompress(raw[2:], limit)  # readers forgive a wrong start or checksum
            whole = work.eof or len(raw) >= limit
        elif name in (b"ASCIIHexDecode", b"AHx"):
            digits = re.sub(rb"[^0-9A-Fa-f]", b"", raw.split(b">", 1)[0])
            raw = binascii.unhexlify(digits[: len(digits) // 2 * 2])
        elif name in (b"ASCII85Decode", b"A85"):
            raw = base64.a85decode(raw.split(b"~>", 1)[0].strip().removeprefix(b"<~"))
        else:
            return b"", True
    return raw[:limit], whole


def _pdf_unpredict(text: bytes, head: bytes) -> bytes:
    """Undo the PNG row filters (PDF 32000-1, 7.4.4.4), which otherwise change every name in the text."""
    told = {k: int(v) for k, v in _PDF_PREDICTOR_RE.findall(head)}
    if told.get(b"Predictor", 1) < 10:
        return text
    bits = max(1, min(32, told.get(b"Colors", 1))) * max(1, min(16, told.get(b"BitsPerComponent", 8)))
    step, width = max(1, bits // 8), max(1, (bits * told.get(b"Columns", 1) + 7) // 8)
    if width > MAX_PDF_STREAM:
        return text
    out, above = bytearray(), bytes(width)
    for at in range(0, len(text), width + 1):
        kind, row = text[at], bytearray(text[at + 1 : at + 1 + width])
        if kind == 2:
            row = bytearray((x + y) & 255 for x, y in zip(row, above))
        elif kind in (1, 3, 4):
            for i, x in enumerate(row):
                a, b, c = (row[i - step], above[i], above[i - step]) if i >= step else (0, above[i], 0)
                if kind == 1:
                    guess = a
                elif kind == 3:
                    guess = (a + b) // 2
                else:
                    pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                    guess = a if pa <= pb and pa <= pc else b if pb <= pc else c
                row[i] = (x + guess) & 255
        out += row
        above = bytes(row).ljust(width, b"\0")
    return bytes(out)


def read_pdf(data: bytes) -> bytes:
    """The objects of a document and its scripts, unpacked, without pictures, fonts and drawn pages."""
    plain, out, room, packed, rows, number, after, long = [], [], MAX_PDF_BYTES, MAX_PDF_PACKED, MAX_PDF_ROWS, 0, 0, 0
    for match in _PDF_STREAM_RE.finditer(data):
        begin = match.start()
        if begin < after or data[begin - 3 : begin] == b"end":
            continue
        number += 1
        if number > MAX_PDF_STREAMS or room <= 0 or packed <= 0:
            break
        plain.append(data[after:begin][-MAX_PDF_STREAM:])
        room -= len(plain[-1])
        head = plain[-1][-MAX_PDF_HEAD:]
        starts = [m.end() for m in _PDF_OBJECT_RE.finditer(head)]
        head = head[starts[-1] :] if starts else head
        end = data.find(b"endstream", match.end())
        after = end if end != -1 else len(data)
        if b"#" in head:
            head = _PDF_NAME_RE.sub(lambda m: bytes((int(m.group(1), 16),)), head)
        filters = _PDF_FILTER_RE.search(head)
        if filters is None:
            continue
        objects = b"/ObjStm" in head
        most = match.end() + 4 * MAX_PDF_STREAM
        raw = data[match.end() : min(after, most)]
        try:
            # A drawn page or a picture shows itself in its first bytes; only scripts and objects are read further.
            text, whole = _pdf_unpack(raw, filters.group(1), MAX_PDF_STREAM if objects else 4096)
            if not objects:
                if not _PDF_SCRIPT_RE.search(text):
                    continue
                text, whole = _pdf_unpack(raw, filters.group(1), MAX_PDF_STREAM)
            if not whole and long < MAX_PDF_LONG:  # the word endstream can stand inside the packed data
                long += 1
                raw = data[match.end() : most]
                text, _ = _pdf_unpack(raw, filters.group(1), MAX_PDF_STREAM)
            if objects and rows > 0 and b"/Predictor" in head:
                rows -= len(text)
                text = _pdf_unpredict(text, head)
        except (zlib.error, ValueError, binascii.Error):
            continue
        packed -= len(raw)
        room -= len(text)
        out.append(text)
    plain.append(data[after:][-MAX_PDF_STREAM:])
    return b"%PDF-1.7\n" + b"\n".join(plain + out)


_PDF_SCRIPT_RE = re.compile(rb"\b(?:function|var|eval|unescape|app\.|this\.|event\.|util\.|String\.fromCharCode)")


# --- Disc images -----------------------------------------------------------------------------------------------------

def read_disc(data: bytes, limit: int) -> Iterator[Entry]:
    """The files of a disc image. limit is for one file."""
    for name, start, size in disc_files(data):
        yield Entry(name, data[start : start + min(size, limit)])


def disc_files(data: bytes) -> Iterator[tuple[str, int, int]]:
    """Name, place and size of the files of an ISO 9660 image, by their long names (Joliet) where it has them."""
    volume, wide = None, False
    for number in range(16, 32):
        block = data[number * 2048 : number * 2048 + 2048]
        if len(block) < 2048 or block[1:6] != b"CD001" or block[0] == 255:
            break
        if block[0] == 1 and volume is None:
            volume = block
        elif block[0] == 2 and block[88:91] in (b"%/@", b"%/C", b"%/E"):
            volume, wide = block, True
    if volume is None:
        return
    todo, seen, files = [(struct.unpack_from("<I", volume, 158)[0], struct.unpack_from("<I", volume, 166)[0])], set(), 0
    while todo and len(seen) < MAX_DISC_FOLDERS:
        place, size = todo.pop(0)
        if place in seen:
            continue
        seen.add(place)
        folder = data[place * 2048 : place * 2048 + min(size, 1 << 20)]
        at = 0
        while at < len(folder):
            length = folder[at]
            if length == 0:  # records do not cross a block
                at = (at // 2048 + 1) * 2048
                continue
            record = folder[at : at + length]
            at += length
            if len(record) < 34:
                break
            start, _, bytes_, = struct.unpack_from("<III", record, 2)
            raw = record[33 : 33 + record[32]]
            if raw in (b"\0", b"\1"):
                continue
            if record[25] & 2:
                todo.append((start, bytes_))
                continue
            files += 1
            if files > MAX_DISC_FILES:
                return
            name = raw.decode("utf-16-be" if wide else "latin-1", "replace").split(";", 1)[0]
            yield name, start * 2048, bytes_


# --- RTF -------------------------------------------------------------------------------------------------------------

EQUATION_CLASS = bytes.fromhex("02ce020000000000c000000000000046")
_RTF_OBJECT_RE = re.compile(rb"\\objdata\b")
_RTF_CONTROL_RE = re.compile(rb"\\\*|\\'[0-9a-fA-F]{2}|\\[A-Za-z]{1,32}-?\d{0,10} ?|\\[^A-Za-z]|[{}]")


@dataclass
class RtfContents:
    objects: list[bytes] = field(default_factory=list)
    loads_itself: bool = False


def read_rtf(data: bytes) -> RtfContents:
    found = RtfContents(loads_itself=re.search(rb"\\objupdate\b", data) is not None)
    room = MAX_WRITTEN_OUT
    for match in _RTF_OBJECT_RE.finditer(data):
        if room <= 0 or len(found.objects) >= MAX_WRITTEN_PARTS:
            break
        # The digits end where the group with them ends. Groups inside it and control words are there to disturb.
        end, depth = match.end(), 0
        for brace in re.finditer(rb"[{}]", data[match.end() : match.end() + 3 * room]):
            depth += 1 if brace.group() == b"{" else -1
            if depth < 0:
                end = match.end() + brace.start()
                break
        else:
            end = match.end() + 3 * room
        digits = re.sub(rb"[^0-9A-Fa-f]", b"", _RTF_CONTROL_RE.sub(b"", data[match.end() : end]))[: 2 * room]
        raw = binascii.unhexlify(digits[: len(digits) // 2 * 2])
        room -= len(raw)
        found.objects.append(raw)
    return found


def rtf_files(raw: bytes) -> tuple[str, list[Entry]]:
    """The class of an embedded object, and the files in it."""
    name, files = "", []
    try:
        size = struct.unpack_from("<I", raw, 8)[0]
        if size < 128:
            name = raw[12 : 12 + size].rstrip(b"\0").decode("latin-1").lower()
        at = raw.find(OLE2_MAGIC)
        if at != -1:
            inner = read_office(raw[at:])
            files = inner.files
            if EQUATION_CLASS in inner.classes:
                name = "equation.3"
        elif name == "package":
            package = _embedded_package(raw[12 + size + 12 :])
            files = [package] if package is not None else []
    except struct.error:
        pass
    return name, files


# --- Files written out as text ----------------------------------------------------------------------------------------

_BASE64_RUN_RE = re.compile(rb"[A-Za-z0-9+/]{40,}(?:\r?\n[A-Za-z0-9+/]{40,})*[A-Za-z0-9+/\r\n]{0,80}={0,2}")
_JOINED_TEXT_RE = re.compile(rb"[\"']\s{0,8}[+&]\s{0,8}(?:_\s{0,8})?[\"']")
# First characters of the Base64 form of: MZ, ELF, PK 3 4, gzip, compound file, shortcut.
FILE_START_RE = re.compile(rb"(?:TV[nopqr]|f0VM|UEsD|H4sI|0M8R|TAAA)[A-Za-z0-9+/]{4}")


def written_out_files(text: bytes) -> list[bytes]:
    """Programs, shortcuts, archives and documents that stand in a script or web page as Base64."""
    out: list[bytes] = []
    if FILE_START_RE.search(text) is None:
        return out
    room = MAX_WRITTEN_OUT
    for match in _BASE64_RUN_RE.finditer(_JOINED_TEXT_RE.sub(b"", text)):
        run = match.group()
        if len(run) < 400 or not FILE_START_RE.match(run):
            continue
        run = run[: room * 3 // 2].translate(None, b"\r\n=")
        run = run[: len(run) - (len(run) % 4 == 1)]
        raw = base64.b64decode(run + b"=" * (-len(run) % 4))
        out.append(raw[:room])
        room -= len(raw)
        if room <= 0 or len(out) >= MAX_WRITTEN_PARTS:
            break
    return out


def load_text_codings() -> None:
    """Python loads some text codings at first use, which needs to open files. Call this before that is forbidden."""
    for name in ("utf-8", "utf-16", "utf-16-le", "utf-16-be", "latin-1", "cp437", "ascii", "idna"):
        codecs.lookup(name)
