#!/usr/bin/env python3
"""5-stage Active Antivirus pipeline scanner and Suricata filestore watcher."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import hashlib
import ipaddress
import itertools
import json
import logging
import math
import os
from pathlib import Path
import re
import signal
import socket
import stat
import threading
import time
import sys
from typing import Any, Callable, Iterable

from clamd_client import ClamAVClient
from file_heuristics import Unpacked, analyze_bytes, member_hashes, unpack
from file_contents import load_text_codings
from quarantine import QuarantineVault
from scan_load import ScanProcesses

try:
    import tlsh as _tlsh_ext  # type: ignore[import-not-found]
except ImportError:
    _tlsh_ext = None

try:
    import yara as _yara_ext  # type: ignore[import-not-found]
except ImportError:
    _yara_ext = None

LOGGER = logging.getLogger("karamazov-avd.scanner")
ML_CORROBORATION_SCORE = 40

DEFAULT_FILESTORE_DIR = "/var/spool/karamazov/filestore"
DEFAULT_ENFORCER_SOCK = Path("/var/run/karamazov/enforcer.sock")
DEFAULT_ENGINE_SOCK = Path("/var/run/karamazov/eve.sock")
DEFAULT_MAX_SCAN_BYTES = 25 * 1024 * 1024
DEFAULT_TLSH_THRESHOLD = 35
DEFAULT_YARA_TIMEOUT_SEC = 5
MAX_YARA_TIMEOUT_SEC = 5  # Security invariant: the YARA stage never runs longer than 5 s
MAX_YARA_TOTAL_SEC = 10  # for a file and all files in it
SCAN_TIMEOUT_SEC = 40.0  # a scan process that takes longer has failed
MAX_CLAMD_TIMEOUT_SEC = 10  # Security invariant: the ClamAV stage never runs longer than 10 s
DEFAULT_BLOCK_SCORE = 75
MIN_BLOCK_SCORE = 60
MAX_BLOCK_SCORE = 85  # keeps executable masquerade (score >= 85) always blocked
DEFAULT_BAN_TTL_SEC = 900

_EICAR_BYTES = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"
    b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

_SHA256_RE = re.compile(r"^[a-f0-9]{64}\Z")
_REASON_UNSAFE_RE = re.compile(r"[^a-zA-Z0-9_.:-]")

_DOC_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked

# Deterministic 256-byte Pearson permutation table for pure-Python TLSH fallback.
_V_TABLE = tuple(((i * 167 + 13) ^ (i >> 2)) & 0xFF for i in range(256))


def _pearson_triplet(b0: int, b1: int, b2: int, salt: int) -> int:
    h = _V_TABLE[(b0 ^ salt) & 0xFF]
    h = _V_TABLE[(h ^ b1) & 0xFF]
    h = _V_TABLE[(h ^ b2) & 0xFF]
    return h


def _pure_python_tlsh(data: bytes) -> str:
    """Compute a deterministic 72-char structural quartile digest (P1 + 70 hex)."""
    n = len(data)
    if n < 50:
        return ""

    buckets = [0] * 128
    # Bound window work on large payloads while preserving deterministic sampling.
    stride = 1 if n <= 262144 else max(1, (n - 4) // 262144)
    view = memoryview(data)
    checksum = 0
    for i in range(0, n - 4, stride):
        b0, b1, b2, b3, b4 = view[i], view[i + 1], view[i + 2], view[i + 3], view[i + 4]
        checksum = _V_TABLE[(checksum ^ b0 ^ b4) & 0xFF]
        buckets[_pearson_triplet(b0, b1, b2, 11) & 0x7F] += 1
        buckets[_pearson_triplet(b0, b1, b3, 37) & 0x7F] += 1
        buckets[_pearson_triplet(b0, b2, b3, 73) & 0x7F] += 1
        buckets[_pearson_triplet(b0, b1, b4, 109) & 0x7F] += 1
        buckets[_pearson_triplet(b0, b2, b4, 151) & 0x7F] += 1
        buckets[_pearson_triplet(b0, b3, b4, 197) & 0x7F] += 1

    sorted_counts = sorted(buckets)
    q1 = sorted_counts[31]
    q2 = sorted_counts[63]
    q3 = sorted_counts[95]
    if q3 == 0:
        q3 = 1

    lvalue = min(255, int(round(math.log2(max(n, 2)) * 12.0)))
    q1_ratio = min(15, int((q1 * 15) / q3))
    q2_ratio = min(15, int((q2 * 15) / q3))
    q_byte = (q1_ratio << 4) | q2_ratio

    body = bytearray(32)
    for idx in range(32):
        packed = 0
        base = idx * 4
        for j in range(4):
            val = buckets[base + j]
            if val <= q1:
                code = 0
            elif val <= q2:
                code = 1
            elif val <= q3:
                code = 2
            else:
                code = 3
            packed |= code << (j * 2)
        body[idx] = packed

    header = bytes((checksum, lvalue, q_byte))
    return "P1" + header.hex().upper() + bytes(body).hex().upper()


def _pure_python_tlsh_distance(h1: str, h2: str) -> int:
    if len(h1) != 72 or len(h2) != 72 or h1[:2] != h2[:2]:
        return 1000
    try:
        b1 = bytes.fromhex(h1[2:])
        b2 = bytes.fromhex(h2[2:])
    except ValueError:
        return 1000

    dist = 0
    if b1[0] != b2[0]:
        dist += 1
    ldiff = abs(b1[1] - b2[1])
    dist += ldiff if ldiff <= 1 else ldiff * 6

    q1a, q2a = b1[2] >> 4, b1[2] & 0x0F
    q1b, q2b = b2[2] >> 4, b2[2] & 0x0F
    dist += abs(q1a - q1b) + abs(q2a - q2b)

    for i in range(3, 35):
        v1 = b1[i]
        v2 = b2[i]
        for shift in (0, 2, 4, 6):
            c1 = (v1 >> shift) & 0x03
            c2 = (v2 >> shift) & 0x03
            d = abs(c1 - c2)
            if d == 3:
                dist += 6
            else:
                dist += d
    return dist


def compute_structural_tlsh(data: bytes) -> str:
    """Compute structural TLSH hash via C extension when available or pure-Python fallback."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    buf = bytes(data)
    if len(buf) < 50:
        return ""
    if _tlsh_ext is not None:
        try:
            digest = _tlsh_ext.hash(buf)
            if isinstance(digest, str) and digest and digest != "TNULL":
                return digest
        except Exception:  # noqa: BLE001
            pass
    return _pure_python_tlsh(buf)


def tlsh_distance(h1: str, h2: str) -> int:
    """Compute structural distance between two TLSH-compatible digests."""
    if not h1 or not h2:
        return 1000
    if h1.startswith("T1") and h2.startswith("T1") and _tlsh_ext is not None:
        try:
            return int(_tlsh_ext.diff(h1, h2))
        except Exception:  # noqa: BLE001
            pass
    return _pure_python_tlsh_distance(h1, h2)


@dataclass(frozen=True)
class ScanVerdict:
    malicious: bool
    stage: str
    signature: str
    score: int
    sha256: str
    tlsh: str
    details: dict[str, Any] = field(default_factory=dict)


def _normalize_tlsh_cache(
    tlsh_cache: dict[str, str] | Iterable[str | tuple[str, str]] | None,
) -> dict[str, str]:
    if not tlsh_cache:
        return {}
    if isinstance(tlsh_cache, dict):
        return {str(k).strip().upper(): str(v) for k, v in tlsh_cache.items() if k}
    out: dict[str, str] = {}
    for item in tlsh_cache:
        if isinstance(item, tuple) and len(item) == 2:
            h, sig = item
            if h:
                out[str(h).strip().upper()] = str(sig)
        elif isinstance(item, str) and item:
            out[item.strip().upper()] = "tlsh_variant_match"
    return out


class PipelineScanner:
    """5-stage Active Antivirus scanner (SHA-256 -> TLSH -> Heuristics+ML -> YARA -> ClamAV)."""

    def __init__(
        self,
        sha256_cache: Iterable[str] | None = None,
        tlsh_cache: dict[str, str] | Iterable[str | tuple[str, str]] | None = None,
        tlsh_threshold: int = DEFAULT_TLSH_THRESHOLD,
        ml_gbdt_scorer: Callable[[list[float]], float] | None = None,
        yara_rules_path: str | Path | None = None,
        yara_scanner: Callable[[bytes], list[str]] | None = None,
        clamd_client: ClamAVClient | None = None,
        vt_hash_lookup: Callable[[str], dict[str, Any] | None] | None = None,
        max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
        yara_timeout_sec: int = DEFAULT_YARA_TIMEOUT_SEC,
        block_score: int = DEFAULT_BLOCK_SCORE,
        hash_files: dict[str, str | Path] | None = None,
        hash_recheck_sec: float = 60.0,
    ) -> None:
        self.sha256_cache: set[str] = {
            h.strip().lower()
            for h in (sha256_cache or ())
            if isinstance(h, str) and _SHA256_RE.match(h.strip().lower())
        }
        # Known-bad hash files by source ("custom" = Rules page, "feed" = threat feeds), re-read on change.
        self._hash_files: dict[str, Path] = {k: Path(v) for k, v in (hash_files or {}).items()}
        self._hash_sets: dict[str, frozenset[str]] = {k: frozenset() for k in self._hash_files}
        self._hash_mtimes: dict[str, float | None] = {k: None for k in self._hash_files}
        self._hash_recheck_sec = max(0.0, float(hash_recheck_sec))
        self._hash_next_check = float("-inf")
        self.tlsh_cache: dict[str, str] = _normalize_tlsh_cache(tlsh_cache)
        self.tlsh_threshold = int(tlsh_threshold)
        self.ml_gbdt_scorer = ml_gbdt_scorer
        self.yara_scanner = yara_scanner
        self.clamd_client = clamd_client
        self.vt_hash_lookup = vt_hash_lookup
        # AV invariant: 25 MiB scan cap holds even if a caller passes more.
        self.max_scan_bytes = max(1, min(DEFAULT_MAX_SCAN_BYTES, int(max_scan_bytes)))
        self.yara_timeout_sec = max(1, min(MAX_YARA_TIMEOUT_SEC, int(yara_timeout_sec)))
        self.block_score = max(MIN_BLOCK_SCORE, min(MAX_BLOCK_SCORE, int(block_score)))
        self._yara_path = Path(yara_rules_path) if yara_rules_path is not None else None
        self._yara_mark = self._mark_of(self._yara_path)
        self._compiled_yara = self._load_yara_rules(yara_rules_path)

    @staticmethod
    def _mark_of(path: Path | None) -> tuple[int, int, int] | None:
        try:
            st = path.stat() if path is not None else None
        except OSError:
            return None
        return (st.st_ino, st.st_size, st.st_mtime_ns) if st is not None else None

    def prepare(self) -> None:
        """In the process that makes the scan processes, which are too locked down to read any of this themselves."""
        self.refresh_lists()
        self._hash_next_check = float("inf")
        if self.ml_gbdt_scorer is not None:
            self.ml_gbdt_scorer([0.0] * 16)  # reads the model again if it was replaced
        load_text_codings()

    def clamd_connections(self, count: int = 1) -> list[socket.socket]:
        """For a scan in a process of its own."""
        out: list[socket.socket] = []
        try:
            while self.clamd_client is not None and len(out) < count:
                out.append(self.clamd_client.connect())
        except OSError as exc:
            LOGGER.warning("clamd cannot be reached: %s", exc)
        return out

    def refresh_lists(self) -> None:
        """Take up hash lists and YARA rules that a feed update has replaced."""
        self.refresh_hash_files()
        mark = self._mark_of(self._yara_path)
        if mark is not None and mark != self._yara_mark:
            rules = self._load_yara_rules(self._yara_path)
            self._yara_mark = mark
            if rules is not None:  # rules that cannot be read do not replace good ones
                self._compiled_yara = rules

    def _load_yara_rules(self, rules_path: str | Path | None) -> Any:
        if rules_path is None or _yara_ext is None:
            return None
        path = Path(rules_path)
        if not path.is_file():
            LOGGER.warning("YARA rules file not found, waiting for it: %s", path)
            return None
        try:
            _yara_ext.set_config(
                max_strings_per_rule=20000,
                max_match_data=51200,
                stack_size=16384,
            )
            if path.suffix.lower() == ".yarc":
                return _yara_ext.load(str(path))
            return _yara_ext.compile(filepath=str(path))
        except Exception as exc:  # noqa: BLE001
            LOGGER.error("Failed to load YARA rules %s: %s", path, exc)
            return None

    def _run_yara(self, data: bytes, ends: float | None = None) -> list[str]:
        """Names of the rules that match. ends: when all YARA work for this file has to be over."""
        matches: list[str] = []
        if _EICAR_BYTES in data:
            matches.append("Karamazov_EICAR_Test_File")
        if self.yara_scanner is not None:
            custom = self.yara_scanner(data)
            for name in custom:
                if name and name not in matches:
                    matches.append(str(name))
        if self._compiled_yara is not None:
            left = self.yara_timeout_sec if ends is None else math.ceil(ends - time.monotonic())
            if left <= 0:
                raise TimeoutError("no time left for YARA")
            for hit in self._compiled_yara.match(data=data, timeout=min(left, self.yara_timeout_sec)):
                rule_name = getattr(hit, "rule", str(hit))
                if rule_name not in matches:
                    matches.append(rule_name)
        return matches

    def _all_yara(self, buf: bytes, unpacked: Unpacked, details: dict[str, Any]) -> list[str]:
        """The rules look at the start of a file, so each file in an archive gets its own turn, and so does what was
        packed inside a document."""
        matches: list[str] = []
        ends = time.monotonic() + MAX_YARA_TOTAL_SEC
        parts = itertools.chain((buf, unpacked.reading.text), *((m.data, m.reading.text) for m in unpacked.members))
        for part in parts:
            if not part:
                continue
            try:
                matches += [name for name in self._run_yara(part, ends) if name not in matches]
            except Exception as exc:  # noqa: BLE001 - one part that takes too long does not excuse the others
                LOGGER.warning("YARA scan error: %s", exc)
                details["yara_error"] = str(exc)[:200]
                if time.monotonic() >= ends:
                    break
        return matches

    def refresh_hash_files(self) -> None:
        for source, path in self._hash_files.items():
            try:
                mtime: float | None = path.stat().st_mtime
            except OSError:
                mtime = None
            if mtime == self._hash_mtimes[source]:
                continue
            self._hash_mtimes[source] = mtime
            self._hash_sets[source] = _load_hash_file(path) if mtime is not None else frozenset()

    def _hash_source(self, sha256_hex: str) -> str | None:
        if self._hash_files or self._yara_path is not None:
            now = time.monotonic()
            if now >= self._hash_next_check:
                self._hash_next_check = now + self._hash_recheck_sec
                self.refresh_lists()
        if sha256_hex in self.sha256_cache:
            return "cache"
        for source in ("custom", "feed"):
            if sha256_hex in self._hash_sets.get(source, ()):
                return source
        for source, hashes in self._hash_sets.items():
            if sha256_hex in hashes:
                return source
        return None

    def scan_bytes(
        self,
        data: bytes,
        filename: str = "",
        declared_mime: str = "",
    ) -> ScanVerdict:
        """Execute the 5-stage AV pipeline on an in-memory payload."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        buf = bytes(data)
        sha256_hex = hashlib.sha256(buf).hexdigest()

        if len(buf) > self.max_scan_bytes:
            return ScanVerdict(
                malicious=False,
                stage="skipped_oversize",
                signature="",
                score=0,
                sha256=sha256_hex,
                tlsh="",
                details={"size_bytes": len(buf), "max_scan_bytes": self.max_scan_bytes},
            )

        # Stage 1: known-bad SHA-256 (threat feeds and the Rules page list), a set lookup.
        hash_source = self._hash_source(sha256_hex)
        if hash_source is not None:
            prefix = "Custom.SHA256" if hash_source == "custom" else "SHA256"
            return ScanVerdict(
                malicious=True,
                stage="sha256",
                signature=f"{prefix}.{sha256_hex[:12]}",
                score=100,
                sha256=sha256_hex,
                tlsh="",
                details={"size_bytes": len(buf), "hash_list": hash_source},
            )

        # Stage 2: Structural TLSH fuzzy similarity hash. Without a list to compare with it would only take time,
        # four fifths of the scan of an ordinary web page.
        tlsh_hash = compute_structural_tlsh(buf) if self.tlsh_cache else ""
        tlsh_suspicious_prox = 0.0
        if tlsh_hash:
            best_dist = 1000
            best_sig = ""
            best_hash = ""
            for known_hash, sig in self.tlsh_cache.items():
                dist = tlsh_distance(tlsh_hash, known_hash)
                if dist < best_dist:
                    best_dist = dist
                    best_sig = sig
                    best_hash = known_hash
            if best_dist < 1000:
                tlsh_suspicious_prox = max(0.0, min(1.0, (100.0 - best_dist) / 100.0))
            if best_dist <= self.tlsh_threshold:
                return ScanVerdict(
                    malicious=True,
                    stage="tlsh",
                    signature=best_sig or f"TLSH.{best_hash[:12]}",
                    score=95,
                    sha256=sha256_hex,
                    tlsh=tlsh_hash,
                    details={"distance": best_dist, "matched_tlsh": best_hash},
                )

        # Stage 3: Deep static heuristics + optional karamazov-ml GBDT fusion.
        unpacked = unpack(buf)
        if unpacked.members and (self.sha256_cache or any(self._hash_sets.values())):
            for digest in member_hashes(buf, unpacked):
                hash_source = self._hash_source(digest)
                if hash_source is not None:
                    prefix = "Custom.SHA256" if hash_source == "custom" else "SHA256"
                    return ScanVerdict(malicious=True, stage="sha256", signature=f"{prefix}.{digest[:12]}", score=100,
                                       sha256=sha256_hex, tlsh=tlsh_hash,
                                       details={"size_bytes": len(buf), "hash_list": hash_source, "inside": digest})
        report = analyze_bytes(buf, filename=filename, declared_mime=declared_mime, unpacked=unpacked)
        features = list(report.features_16)
        features[15] = tlsh_suspicious_prox
        score = report.score
        details: dict[str, Any] = {
            "detected_type": report.detected_type,
            "heuristic_score": report.score,
            "heuristic_reasons": list(report.reasons),
            "mime_mismatch": report.mime_mismatch,
            "zip_bomb": report.zip_bomb,
            "archive_depth": report.archive_depth,
            "max_section_entropy": report.max_section_entropy,
            "tlsh_suspicious_prox": round(tlsh_suspicious_prox, 4),
        }

        if self.ml_gbdt_scorer is not None:
            ml_prob = max(0.0, min(1.0, float(self.ml_gbdt_scorer(features))))
            details["ml_gbdt_prob"] = round(ml_prob, 4)
            ml_score = int(round(ml_prob * 100.0))
            # The model can push a file over the line only when the static checks already found
            # something; on its own it can make a file suspicious, never block it.
            ml_cap = 100 if report.score >= ML_CORROBORATION_SCORE else self.block_score - 1
            before = score
            if ml_prob >= 0.85:
                score = max(score, min(ml_cap, ml_score))
            elif ml_prob >= 0.70:
                score = max(score, min(ml_cap, int(round(0.45 * score + 0.55 * ml_score))))
            if score > before and ml_cap < 100:
                details["ml_needs_corroboration"] = True

        # Gray-zone (50..block_score-1) hash-only VT enrichment: passes ONLY sha256_hex, never raw bytes.
        if 50 <= score < self.block_score and self.vt_hash_lookup is not None:
            try:
                vt_res = self.vt_hash_lookup(sha256_hex)
            except Exception as exc:  # noqa: BLE001
                LOGGER.warning("VT hash lookup failed: %s", exc)
                details["vt_error"] = str(exc)
                vt_res = None
            if isinstance(vt_res, dict):
                details["vt"] = vt_res
                positives = int(vt_res.get("positives") or 0)
                if vt_res.get("malicious") is True or positives >= 3:
                    score = max(score, 85)

        if report.zip_bomb or score >= self.block_score:
            sig_reason = report.reasons[0] if report.reasons else "static_heuristic"
            return ScanVerdict(
                malicious=True,
                stage="heuristics",
                signature=f"Heuristic.{sig_reason}",
                score=score,
                sha256=sha256_hex,
                tlsh=tlsh_hash,
                details=details,
            )

        # Stage 4: YARA behavioral and family scanner.
        yara_matches = self._all_yara(buf, unpacked, details)
        if yara_matches:
            details["yara_matches"] = yara_matches
            return ScanVerdict(
                malicious=True,
                stage="yara",
                signature=yara_matches[0],
                score=max(score, 95),
                sha256=sha256_hex,
                tlsh=tlsh_hash,
                details=details,
            )

        # Stage 5: ClamAV clamd zINSTREAM scan.
        if self.clamd_client is not None:
            clam_res = self.clamd_client.scan_bytes(buf)
            if not clam_res.clean and clam_res.signature:
                details["clamd_signature"] = clam_res.signature
                return ScanVerdict(
                    malicious=True,
                    stage="clamav",
                    signature=clam_res.signature,
                    score=100,
                    sha256=sha256_hex,
                    tlsh=tlsh_hash,
                    details=details,
                )
            if clam_res.error:
                details["clamd_error"] = clam_res.error

        return ScanVerdict(
            malicious=False,
            stage="clean",
            signature="",
            score=score,
            sha256=sha256_hex,
            tlsh=tlsh_hash,
            details=details,
        )


def _is_external_ip(raw_ip: str) -> bool:
    if not raw_ip:
        return False
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if any(addr in doc for doc in _DOC_TEST_NETS):
        return True
    if addr.version == 4 and addr in _CGNAT_NET:
        return False
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _sanitize_enforcer_reason(reason: str) -> str:
    cleaned = _REASON_UNSAFE_RE.sub("_", reason).lstrip("-")[:64]
    return cleaned or "karamazov_avd_match"


def default_enforcer_sender(
    payload: dict[str, Any],
    sock_path: str | os.PathLike[str] = DEFAULT_ENFORCER_SOCK,
    timeout_sec: float = 2.0,
) -> dict[str, Any] | None:
    """Send a newline-delimited JSON IPC command to karamazov-enforcer."""
    if not hasattr(socket, "AF_UNIX"):
        return None
    path = Path(sock_path)
    if not path.exists():
        return None
    raw_line = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout_sec)
            conn.connect(str(path))
            conn.sendall(raw_line)
            resp = conn.recv(4096)
        if resp:
            return json.loads(resp.decode("utf-8", errors="replace").splitlines()[0])
    except (OSError, ValueError, RecursionError) as exc:
        LOGGER.warning("Enforcer IPC error: %s", exc)
    return None


def default_verdict_sender(
    event: dict[str, Any],
    sock_path: str | os.PathLike[str] = DEFAULT_ENGINE_SOCK,
    timeout_sec: float = 2.0,
) -> bool:
    """Hand a verdict to the behaviour engine; False when it is not running."""
    if not hasattr(socket, "AF_UNIX") or not Path(sock_path).exists():
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout_sec)
            conn.connect(str(sock_path))
            conn.sendall((json.dumps(event, separators=(",", ":")) + "\n").encode("utf-8"))
        return True
    except OSError as exc:
        LOGGER.warning("Behaviour engine unreachable: %s", exc)
        return False


def enforcing(cfg: dict[str, Any]) -> bool:
    """Whether the global mode allows blocking. Anything but "enforce", or no mode at all, does not."""
    return str(cfg.get("mode", "")).strip().lower() == "enforce"


# How long a stored file may wait for the record that Suricata writes right after it.
RECORD_WAIT_SEC = 2.0
# Suricata builds files in tmp/ and moves them when complete. What it left there this long ago is from a crash.
UNFINISHED_KEEP_SEC = 6 * 3600.0
MAX_RECORDS_PER_FILE = 16
MAX_NAMES_PER_REMOVAL = 32
MAX_KEPT = 65536
_STORED_NAME_RE = re.compile(r"[0-9a-f]{64}\Z")
_RECORD_NAME_RE = re.compile(r"([0-9a-f]{64})\.\d+\.\d+\.json\Z")


def _valid_ip(raw: Any) -> str:
    try:
        return str(ipaddress.ip_address(raw)) if isinstance(raw, str) and "%" not in raw else ""
    except ValueError:
        return ""


def _meta_from_record(raw: bytes) -> dict[str, str] | None:
    """Name, type and addresses from Suricata's fileinfo record; None if it is not complete yet."""
    try:
        rec = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(rec, dict):
        return None
    info = rec.get("fileinfo") if isinstance(rec.get("fileinfo"), dict) else {}
    http = rec.get("http") if isinstance(rec.get("http"), dict) else {}
    sender, receiver = _valid_ip(rec.get("src_ip")), _valid_ip(rec.get("dest_ip"))
    name = str(info.get("filename") or "").split("?", 1)[0].replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    meta = {"filename": name, "mimetype": str(http.get("http_content_type") or "")}
    # src_ip is the device in the own network, dst_ip the other side, as in all findings.
    if _is_external_ip(receiver) and not _is_external_ip(sender):
        meta.update(src_ip=sender, dst_ip=receiver)
    else:
        meta.update(src_ip=receiver, dst_ip=sender)
    return {k: v for k, v in meta.items() if v}


def _unlink_all(paths: Iterable[Path]) -> list[Path]:
    """Delete what may be deleted here; returns the paths that only the owner of the folder can delete."""
    refused: list[Path] = []
    for path in paths:
        try:
            path.unlink(missing_ok=True)
        except PermissionError:
            refused.append(path)
        except OSError:
            pass
    return refused


def removal_requests(paths: Iterable[Path]) -> list[tuple[dict[str, Any], list[Path]]]:
    """Commands that ask the enforcer to delete stored files and records, each with the paths it covers."""
    by_hash: dict[str, list[Path]] = {}
    for path in paths:
        if _STORED_NAME_RE.match(path.name) or _RECORD_NAME_RE.match(path.name):
            by_hash.setdefault(path.name[:64], []).append(path)
    out: list[tuple[dict[str, Any], list[Path]]] = []
    for sha256, group in by_hash.items():
        for i in range(0, len(group), MAX_NAMES_PER_REMOVAL):
            part = group[i:i + MAX_NAMES_PER_REMOVAL]
            out.append(({"action": "drop_stored", "sha256": sha256, "names": [p.name[64:] for p in part]}, part))
    return out


class FilestoreWatcher:
    """Watch Suricata file-store v2 tmpfs directory, scan, quarantine, and notify enforcer."""

    def __init__(
        self,
        filestore_dir: str | os.PathLike[str] = DEFAULT_FILESTORE_DIR,
        scanner: PipelineScanner | None = None,
        quarantine: QuarantineVault | None = None,
        enforcer_sender: Callable[[dict[str, Any]], Any] | None = None,
        verdict_sender: Callable[[dict[str, Any]], bool] | None = None,
        max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
        ban_ttl: int = DEFAULT_BAN_TTL_SEC,
        allow_internal_ban: bool = False,
        remover: Callable[[dict[str, Any]], Any] | None = None,
        processes: ScanProcesses | None = None,  # made with scan_apart()
    ) -> None:
        self.filestore_dir = Path(filestore_dir)
        self.processes = processes
        # On OPNsense the store belongs to root and is read-only here. The enforcer deletes on request.
        self.remover = remover
        self._kept: dict[Path, tuple[int, int]] = {}  # done, but not deleted yet: inode and change time
        self.scanner = scanner or PipelineScanner(max_scan_bytes=max_scan_bytes)
        self.quarantine = quarantine
        self.enforcer_sender = enforcer_sender
        self.verdict_sender = verdict_sender
        self.max_scan_bytes = max(1, min(DEFAULT_MAX_SCAN_BYTES, int(max_scan_bytes)))
        self.ban_ttl = int(ban_ttl)
        self.allow_internal_ban = bool(allow_internal_ban)
        self.file_errors = 0

    def _safe_read_regular(
        self,
        target_path: Path,
        root_resolved: Path,
        max_bytes: int,
    ) -> tuple[bytes | None, str, int]:
        """Safely read a bounded regular file inside root_resolved without following symlinks."""
        if target_path.is_symlink():
            return None, "symlink_rejected", 0
        try:
            parent_resolved = target_path.parent.resolve()
        except OSError:
            return None, "resolve_error", 0
        if not parent_resolved.is_relative_to(root_resolved):
            return None, "outside_filestore", 0

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(target_path, flags)
        except OSError:
            return None, "open_failed", 0

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                os.close(fd)
                return None, "not_regular_file", 0
            if st.st_size > max_bytes:
                os.close(fd)
                return None, "oversize", st.st_size
            with os.fdopen(fd, "rb") as fh:
                data = fh.read(max_bytes + 1)
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            return None, "read_failed", 0

        if len(data) > max_bytes:
            return None, "oversize", len(data)
        return data, "", len(data)

    def _load_sidecar_meta(self, file_path: Path, root_resolved: Path) -> dict[str, str]:
        meta_path = Path(f"{file_path}.meta")
        raw_bytes, err, _ = self._safe_read_regular(meta_path, root_resolved, 65536)
        if err or raw_bytes is None:
            return {}
        try:
            raw = raw_bytes.decode("utf-8", errors="replace")
            if raw.lstrip().startswith("{"):
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    return {str(k): str(v) for k, v in parsed.items() if v is not None}
            out: dict[str, str] = {}
            for line in raw.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    out[k.strip().lower().replace(" ", "_")] = v.strip()
            return out
        except (ValueError, RecursionError):
            return {}

    def _read_records(self, file_path: Path, records: list[Path], root_resolved: Path) -> list[dict[str, str]] | None:
        """What Suricata recorded about a stored file, once per pair of addresses; None if it is still to come."""
        metas: list[dict[str, str]] = []
        for path in records:
            raw, _, _ = self._safe_read_regular(path, root_resolved, 65536)
            meta = _meta_from_record(raw) if raw is not None else None
            if meta is not None and meta not in metas:
                metas.append(meta)
        if not metas:
            try:
                age = time.time() - file_path.lstat().st_ctime
            except OSError:
                return []
            if 0 <= age < RECORD_WAIT_SEC:
                return None
        return metas[:MAX_RECORDS_PER_FILE]

    @staticmethod
    def _mark(path: Path) -> tuple[int, int] | None:
        try:
            st = path.lstat()
        except OSError:
            return None
        return st.st_ino, st.st_ctime_ns

    def _remove(self, paths: Iterable[Path]) -> None:
        """Delete files that are done with; one that cannot be deleted now is not scanned again."""
        refused = _unlink_all(paths)
        if refused:
            self._ask_removal(refused)
        for path in refused:
            mark = self._mark(path)
            if mark is not None and len(self._kept) < MAX_KEPT:
                self._kept[path] = mark

    def _ask_removal(self, paths: list[Path]) -> None:
        if self.remover is None:
            return
        for request, _ in removal_requests(paths):
            answer = self.remover(request)
            if not isinstance(answer, dict) or answer.get("ok") is not True:
                return  # the enforcer is not there or does not agree: next time

    def _retry_kept(self) -> None:
        if not self._kept:
            return
        self._kept = {p: m for p, m in self._kept.items() if self._mark(p) == m}
        self._ask_removal(list(self._kept))
        self._kept = {p: m for p, m in self._kept.items() if self._mark(p) == m}

    def _process_stored(self, file_path: Path, records: list[Path], root_resolved: Path) -> ScanVerdict | None:
        metas = self._read_records(file_path, records, root_resolved)
        if metas is None:
            return None
        return self.process_file(file_path, metas, records)

    def process_file(
        self,
        file_path: Path,
        metas: list[dict[str, str]] | None = None,
        records: Iterable[Path] = (),
    ) -> ScanVerdict | None:
        """Scan a single spooled file, quarantine/enforce if malicious, and clean spool."""
        try:
            root_resolved = self.filestore_dir.resolve()
            in_root = file_path.parent.resolve().is_relative_to(root_resolved)
        except OSError:
            return None

        if not in_root:
            return None

        meta_path = Path(f"{file_path}.meta")
        if file_path.is_symlink():
            self._remove((file_path, meta_path, *records))
            return None

        if not file_path.is_file():
            return None

        metas = metas or [self._load_sidecar_meta(file_path, root_resolved)]
        meta = metas[0]
        try:
            data, err, size_bytes = self._safe_read_regular(
                file_path,
                root_resolved,
                self.max_scan_bytes,
            )
            if err == "oversize":
                return ScanVerdict(
                    malicious=False,
                    stage="skipped_oversize",
                    signature="",
                    score=0,
                    sha256="",
                    tlsh="",
                    details={"size_bytes": size_bytes, "max_scan_bytes": self.max_scan_bytes},
                )
            if err or data is None:
                return None

            filename = meta.get("filename", file_path.name)
            declared_mime = meta.get("mimetype", meta.get("content_type", ""))
            src_ip = meta.get("src_ip", "")
            dst_ip = meta.get("dst_ip", "")

            verdict = self._scan(data, filename, declared_mime)
            if verdict.malicious:
                if self.quarantine is not None:
                    try:
                        self.quarantine.quarantine_bytes(
                            data,
                            filename=filename,
                            reason=verdict.signature,
                            stage=verdict.stage,
                            score=verdict.score,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                        )
                    except (OSError, ValueError) as exc:
                        # A full disk must not keep the verdict from being acted on.
                        LOGGER.error("Could not store %s in quarantine: %s", verdict.sha256, exc)
                for one in metas:
                    self._act_on(verdict, one.get("src_ip", ""), one.get("dst_ip", ""))
            return verdict
        finally:
            self._remove((file_path, meta_path, *records))

    def _scan(self, data: bytes, filename: str, declared_mime: str) -> ScanVerdict:
        if self.processes is None:
            return self.scanner.scan_bytes(data, filename=filename, declared_mime=declared_mime)
        clamd = self.scanner.clamd_connections()
        try:
            answer, _ = self.processes.run({"filename": filename, "mime": declared_mime}, data, SCAN_TIMEOUT_SEC, clamd)
            return ScanVerdict(**answer)
        except (OSError, EOFError, ValueError, TypeError) as exc:
            sha256 = hashlib.sha256(data).hexdigest()
            LOGGER.error("The scan of %s did not finish: %s", sha256, exc or type(exc).__name__)
            if not self.processes.alive():  # the watchdog starts this service again
                raise SystemExit("No more scans can be started") from exc
            return ScanVerdict(False, "scan_failed", "", 0, sha256, "", {"size_bytes": len(data)})
        finally:
            for conn in clamd:
                conn.close()

    def _act_on(self, verdict: ScanVerdict, src_ip: str, dst_ip: str) -> None:
        """Report a harmful file, and block if the mode allows it."""
        # With the engine running, it weighs the verdict with everything else known about the
        # address, so one bad file does not block a server many people use.
        told = self.verdict_sender is not None and self.verdict_sender({
            "event_type": "av", "timestamp": time.time(), "src_ip": src_ip, "dest_ip": dst_ip,
            "av": {"stage": verdict.stage, "signature": verdict.signature, "score": verdict.score,
                   "sha256": verdict.sha256},
        })
        if self.enforcer_sender is not None:
            kill_ip = src_ip or dst_ip
            if kill_ip:
                self.enforcer_sender({"action": "kill_state", "ip": kill_ip})
            ban_ip: str | None = None
            allow_int = False
            if _is_external_ip(dst_ip):
                ban_ip = dst_ip
            elif _is_external_ip(src_ip):
                ban_ip = src_ip
            elif self.allow_internal_ban and (src_ip or dst_ip):
                ban_ip = src_ip or dst_ip
                allow_int = True
            if ban_ip and not told:
                self.enforcer_sender({
                    "action": "ban",
                    "ip": ban_ip,
                    "ttl": self.ban_ttl,
                    "reason": _sanitize_enforcer_reason(f"av_{verdict.stage}_{verdict.signature}"),
                    "allow_internal": allow_int,
                })

    def scan_once(self) -> list[ScanVerdict]:
        """Scan all currently spooled files in filestore_dir (including 2-char fanout subdirs)."""
        if not self.filestore_dir.exists() or self.filestore_dir.is_symlink():
            return []
        root_resolved = self.filestore_dir.resolve()
        verdicts: list[ScanVerdict] = []
        candidates: list[Path] = []
        records: dict[Path, list[Path]] = {}
        self._drop_unfinished()
        self._retry_kept()
        for dirpath, dirnames, filenames in os.walk(self.filestore_dir, followlinks=False):
            dp = Path(dirpath)
            dirnames[:] = sorted(d for d in dirnames if not (dp / d).is_symlink()
                                 and not (dp == self.filestore_dir and d == "tmp"))
            for fname in sorted(filenames):
                if fname.endswith((".meta", ".tmp")):
                    continue
                entry = dp / fname
                if entry.is_symlink():
                    _unlink_all((entry,))
                    continue
                if entry in self._kept:
                    if self._mark(entry) == self._kept[entry]:
                        continue
                    del self._kept[entry]
                try:
                    if not entry.parent.resolve().is_relative_to(root_resolved):
                        continue
                except OSError:
                    continue
                record = _RECORD_NAME_RE.match(fname)
                if record:
                    records.setdefault(dp / record.group(1), []).append(entry)
                else:
                    candidates.append(entry)

        for file_path in candidates:
            try:
                if _STORED_NAME_RE.match(file_path.name) and not Path(f"{file_path}.meta").exists():
                    verdict = self._process_stored(file_path, records.pop(file_path, []), root_resolved)
                else:
                    verdict = self.process_file(file_path)
            except Exception:  # noqa: BLE001 - one crafted file must not end file scanning
                self.file_errors += 1
                if self.file_errors <= 10 or self.file_errors % 1000 == 0:
                    LOGGER.exception("A file could not be scanned (%d so far)", self.file_errors)
                continue
            if verdict is not None:
                verdicts.append(verdict)
        for file_path, left in records.items():  # the file was scanned before this record came
            if not file_path.exists():
                self._remove(left)
        return verdicts

    def _drop_unfinished(self) -> None:
        now = time.time()
        try:
            with os.scandir(self.filestore_dir / "tmp") as entries:
                old = [Path(e.path) for e in entries
                       if not e.is_dir(follow_symlinks=False) and now - e.stat(follow_symlinks=False).st_mtime > UNFINISHED_KEEP_SEC]
        except OSError:
            return
        if _unlink_all(old) and self.remover is not None:
            self.remover({"action": "drop_unfinished"})

    def close(self) -> None:
        if self.processes is not None:
            self.processes.close()

    def watch(
        self,
        stop_event: threading.Event | None = None,
        poll_interval: float = 0.2,
    ) -> None:
        """Continuously poll filestore_dir until stop_event is set."""
        while stop_event is None or not stop_event.is_set():
            self.scan_once()
            if stop_event is not None:
                stop_event.wait(poll_interval)
            else:
                time.sleep(poll_interval)


def scan_apart(scanner: PipelineScanner) -> ScanProcesses:
    """Processes for the watcher. To be made before anything else that opens files."""

    def work(info: dict[str, Any], body: bytearray, clamd: list[socket.socket]) -> tuple[Any, bytes]:
        if clamd and scanner.clamd_client is not None:
            scanner.clamd_client.ready = clamd
        return asdict(scanner.scan_bytes(bytes(body), filename=info["filename"], declared_mime=info["mime"])), b""

    return ScanProcesses(work, scanner.prepare)


DEFAULT_AVD_CONFIG = Path("/usr/local/etc/karamazov/avd.json")


def load_avd_config(config_path: Path) -> dict[str, Any]:
    """Load AV daemon JSON configuration safely."""
    if not config_path.is_file():
        return {}
    try:
        parsed = json.loads(config_path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (OSError, ValueError, RecursionError) as exc:
        LOGGER.warning("Failed to parse %s (%s); using defaults", config_path, exc)
        return {}


def _cfg_int(cfg: dict[str, Any], key: str, default: int, lo: int, hi: int) -> int:
    """Read an int from avd.json, falling back to default and clamping to [lo, hi]."""
    try:
        value = int(cfg.get(key, default))
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


MAX_HASH_FILE_BYTES = 256 * 1024 * 1024
DEFAULT_HASH_FILES: dict[str, str] = {
    "feed": "/var/db/karamazov/feeds/karamazov-sha256.txt",
    "custom": "/var/db/karamazov/custom/sha256.txt",
}


def _load_hash_file(path: Path) -> frozenset[str]:
    """One SHA-256 per line (first token); anything else is ignored. Missing or odd files are empty."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_HASH_FILE_BYTES:
            return frozenset()
        out: set[str] = set()
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                token = raw.split("#", 1)[0].strip().split(" ", 1)[0].lower()
                if _SHA256_RE.match(token):
                    out.add(token)
        return frozenset(out)
    except OSError:
        return frozenset()


DEFAULT_MODEL_PATH = Path("/var/db/karamazov/models/active.karamazovml")
_ML_MODULE_DIRS = (
    Path("/usr/local/libexec/karamazov/karamazov-ml"),
    Path(__file__).resolve().parent.parent / "karamazov-ml",
)


def _build_file_model_scorer(cfg: dict[str, Any]) -> Callable[[list[float]], float] | None:
    """The active model's file classifier, re-read after a rollback or promotion; None if absent."""
    if cfg.get("ml_enabled", True) is False:
        return None
    for candidate in _ML_MODULE_DIRS:
        if candidate.is_dir() and str(candidate) not in sys.path:
            sys.path.insert(0, str(candidate))
    try:
        import live_model  # noqa: PLC0415
    except ImportError as exc:
        LOGGER.warning("File model unavailable (%s); scanning without it", exc)
        return None
    return live_model.LiveModel(Path(str(cfg.get("ml_model_path") or DEFAULT_MODEL_PATH))).file_probability


def build_scanner_from_config(cfg: dict[str, Any]) -> PipelineScanner:
    """Build a PipelineScanner configured from avd.json fields."""
    max_scan_bytes = int(cfg.get("max_scan_bytes", DEFAULT_MAX_SCAN_BYTES))
    clamd_timeout = float(_cfg_int(cfg, "clamd_timeout_sec", MAX_CLAMD_TIMEOUT_SEC, 1, MAX_CLAMD_TIMEOUT_SEC))
    yara_path: str | None = None
    if cfg.get("yara_enabled", True):
        yara_path = str(cfg.get("yara_compiled_path", "/var/db/karamazov/feeds/karamazov-compiled.yarc"))

    clamd_client: ClamAVClient | None = None
    if cfg.get("clamav_enabled", True):
        if str(cfg.get("clamd_mode", "local")) == "remote" and str(cfg.get("clamd_host", "")).strip():
            clamd_client = ClamAVClient(
                tcp_host=str(cfg["clamd_host"]).strip(),
                tcp_port=int(cfg.get("clamd_port", 3310)),
                max_bytes=max_scan_bytes,
                timeout=clamd_timeout,
            )
        else:
            clamd_client = ClamAVClient(
                unix_socket=str(cfg.get("clamd_socket", "/var/run/clamav/clamd.sock")),
                max_bytes=max_scan_bytes,
                timeout=clamd_timeout,
            )

    return PipelineScanner(
        ml_gbdt_scorer=_build_file_model_scorer(cfg),
        yara_rules_path=yara_path,
        clamd_client=clamd_client,
        max_scan_bytes=max_scan_bytes,
        yara_timeout_sec=_cfg_int(cfg, "yara_timeout_sec", DEFAULT_YARA_TIMEOUT_SEC, 1, MAX_YARA_TIMEOUT_SEC),
        block_score=_cfg_int(cfg, "block_score", DEFAULT_BLOCK_SCORE, MIN_BLOCK_SCORE, MAX_BLOCK_SCORE),
        hash_files=dict(DEFAULT_HASH_FILES),
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for karamazov-avd filestore watcher daemon."""
    parser = argparse.ArgumentParser(description="Karamazov NGFW 5-stage Active AV daemon")
    parser.add_argument("--config", default=str(DEFAULT_AVD_CONFIG))
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    cfg = load_avd_config(Path(args.config))
    max_scan_bytes = cfg.get("max_scan_bytes", DEFAULT_MAX_SCAN_BYTES)
    if type(max_scan_bytes) is not int or not 1 <= max_scan_bytes <= DEFAULT_MAX_SCAN_BYTES:
        LOGGER.error("max_scan_bytes must be a positive integer at most %d", DEFAULT_MAX_SCAN_BYTES)
        return 1
    scanner = build_scanner_from_config(cfg)
    quarantine = QuarantineVault(
        vault_dir=str(cfg.get("quarantine_dir", "/var/db/karamazov/quarantine")),
        max_vault_bytes=int(cfg.get("quarantine_max_bytes", 500 * 1024 * 1024)),
    )
    watcher = FilestoreWatcher(
        filestore_dir=str(cfg.get("filestore_dir", DEFAULT_FILESTORE_DIR)),
        scanner=scanner,
        quarantine=quarantine,
        # Without a sender nothing is cut or banned. Monitor mode still scans, quarantines and reports.
        enforcer_sender=default_enforcer_sender if enforcing(cfg) else None,
        verdict_sender=default_verdict_sender,
        remover=default_enforcer_sender,
        max_scan_bytes=max_scan_bytes,
        ban_ttl=_cfg_int(cfg, "ban_ttl", DEFAULT_BAN_TTL_SEC, 60, 86400),
        allow_internal_ban=cfg.get("allow_internal_ban", False) is True,
        processes=scan_apart(scanner),
    )

    if args.once:
        watcher.scan_once()
        watcher.close()
        return 0

    stop_event = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)
    try:
        watcher.watch(stop_event=stop_event)
    finally:
        watcher.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
