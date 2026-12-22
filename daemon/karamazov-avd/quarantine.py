#!/usr/bin/env python3
"""Non-executable XOR-masked quarantine vault with strict path-traversal defense."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any

DEFAULT_VAULT_DIR = "/var/db/karamazov/quarantine"
DEFAULT_MAX_VAULT_BYTES = 500 * 1024 * 1024
QUARANTINE_XOR_KEY = 0x5A
_XOR_TRANSLATION = bytes.maketrans(
    bytes(range(256)),
    bytes(b ^ QUARANTINE_XOR_KEY for b in range(256)),
)

SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}\Z")
QUARANTINE_SUFFIX = ".karamazovq"
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_XSS_UNSAFE_RE = re.compile(r"""[<>"'`&]""")


def validate_sha256_hex(sha256_hex: Any) -> str:
    """Strictly validate a 64-character lowercase SHA-256 hex digest."""
    if not isinstance(sha256_hex, str) or not SHA256_HEX_RE.match(sha256_hex):
        raise ValueError("Invalid sha256_hex: expected 64 lowercase hex characters")
    return sha256_hex


def sanitize_display_filename(name: Any, max_len: int = 128) -> str:
    """Sanitize untrusted filenames for metadata display only (never used on disk)."""
    if not isinstance(name, str):
        return "unnamed"
    cleaned = _CONTROL_CHARS_RE.sub("", name)
    while "../" in cleaned or "..\\" in cleaned:
        cleaned = cleaned.replace("../", "").replace("..\\", "")
    cleaned = cleaned.replace("..", "")
    cleaned = cleaned.replace("/", "_").replace("\\", "_")
    cleaned = _XSS_UNSAFE_RE.sub("", cleaned)
    cleaned = cleaned.strip(" .")
    if not cleaned:
        return "unnamed"
    return cleaned[:max_len]


def _sanitize_meta_text(value: Any, fallback: str = "", max_len: int = 128) -> str:
    if not isinstance(value, str):
        return fallback
    cleaned = _CONTROL_CHARS_RE.sub("", value)
    cleaned = _XSS_UNSAFE_RE.sub("", cleaned).strip()
    return cleaned[:max_len] if cleaned else fallback


def _best_effort_chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _atomic_write_0600(dest_path: Path, payload: bytes) -> None:
    """Atomically write payload using mkstemp (0600), flush+fsync, and os.replace."""
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest_path.name}.tmp.", dir=str(dest_path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        _best_effort_chmod(Path(tmp_name), 0o600)
        os.replace(tmp_name, dest_path)
        _best_effort_chmod(dest_path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class QuarantineVault:
    """Manage non-executable 0600 .karamazovq quarantine files and 500 MiB ring cap."""

    def __init__(
        self,
        vault_dir: str | os.PathLike[str] = DEFAULT_VAULT_DIR,
        max_vault_bytes: int = DEFAULT_MAX_VAULT_BYTES,
    ) -> None:
        if max_vault_bytes <= 0:
            raise ValueError("max_vault_bytes must be positive")
        self.vault_dir = Path(vault_dir)
        self.max_vault_bytes = int(max_vault_bytes)
        self._lock = threading.Lock()
        self._seq = 0
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        _best_effort_chmod(self.vault_dir, 0o700)

    def _payload_path(self, sha256_hex: str) -> Path:
        valid = validate_sha256_hex(sha256_hex)
        return self.vault_dir / f"{valid}.karamazovq"

    def _meta_path(self, sha256_hex: str) -> Path:
        valid = validate_sha256_hex(sha256_hex)
        return self.vault_dir / f"{valid}.json"

    def quarantine_bytes(
        self,
        data: bytes,
        filename: str = "",
        reason: str = "",
        stage: str = "",
        score: int = 0,
        src_ip: str = "",
        dst_ip: str = "",
    ) -> dict[str, Any]:
        """XOR-mask payload with 0x5A, store strictly as <sha256>.karamazovq, and enforce cap."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes-like")
        raw = bytes(data)
        sha256_hex = hashlib.sha256(raw).hexdigest()
        masked = raw.translate(_XOR_TRANSLATION)
        display_name = sanitize_display_filename(filename)

        with self._lock:
            self._seq += 1
            order_ns = time.time_ns() + self._seq
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            meta: dict[str, Any] = {
                "sha256": sha256_hex,
                "display_filename": display_name,
                "reason": _sanitize_meta_text(reason, fallback="malicious", max_len=256),
                "stage": _sanitize_meta_text(stage, fallback="unknown", max_len=64),
                "score": max(0, min(100, int(score))),
                "src_ip": _sanitize_meta_text(src_ip, fallback="", max_len=64),
                "dst_ip": _sanitize_meta_text(dst_ip, fallback="", max_len=64),
                "size_bytes": len(raw),
                "quarantined_at": now_iso,
                "order_ns": order_ns,
            }

            q_path = self._payload_path(sha256_hex)
            m_path = self._meta_path(sha256_hex)
            _atomic_write_0600(q_path, masked)
            meta_bytes = json.dumps(meta, indent=2, sort_keys=True).encode("utf-8")
            _atomic_write_0600(m_path, meta_bytes)

            self._evict_oldest_locked(keep_sha256=sha256_hex)
            return dict(meta)

    def _collect_entries_locked(self) -> list[tuple[int, int, str, Path, Path | None, int]]:
        entries: list[tuple[int, int, str, Path, Path | None, int]] = []
        for entry in self.vault_dir.iterdir():
            name = entry.name
            if not name.endswith(".karamazovq"):
                continue
            digest = name[: -len(QUARANTINE_SUFFIX)]
            if not SHA256_HEX_RE.match(digest) or not entry.is_file():
                continue
            try:
                st = entry.stat()
            except OSError:
                continue
            m_path = self.vault_dir / f"{digest}.json"
            order_ns = st.st_mtime_ns
            if m_path.is_file():
                try:
                    parsed = json.loads(m_path.read_text(encoding="utf-8"))
                    if isinstance(parsed, dict) and isinstance(parsed.get("order_ns"), int):
                        order_ns = parsed["order_ns"]
                except (OSError, ValueError, RecursionError):
                    pass
            entries.append(
                (order_ns, st.st_mtime_ns, digest, entry, m_path if m_path.exists() else None, st.st_size)
            )
        entries.sort(key=lambda item: (item[0], item[1], item[2]))
        return entries

    def _evict_oldest_locked(self, keep_sha256: str | None = None) -> None:
        entries = self._collect_entries_locked()
        total_bytes = sum(item[5] for item in entries)
        for _order, _mtime, digest, q_path, m_path, size_bytes in entries:
            if total_bytes <= self.max_vault_bytes:
                break
            if keep_sha256 and digest == keep_sha256 and len(entries) > 1:
                continue
            try:
                q_path.unlink(missing_ok=True)
            except OSError:
                pass
            if m_path is not None:
                try:
                    m_path.unlink(missing_ok=True)
                except OSError:
                    pass
            total_bytes -= size_bytes

    def list_items(self) -> list[dict[str, Any]]:
        """List quarantined item metadata sorted newest-first."""
        items: list[dict[str, Any]] = []
        with self._lock:
            for entry in self.vault_dir.iterdir():
                name = entry.name
                if not name.endswith(".json"):
                    continue
                digest = name[:-5]
                if not SHA256_HEX_RE.match(digest) or not entry.is_file():
                    continue
                try:
                    meta = json.loads(entry.read_text(encoding="utf-8"))
                    if isinstance(meta, dict):
                        items.append(meta)
                except (OSError, ValueError, RecursionError):
                    continue
        items.sort(key=lambda item: int(item.get("order_ns", 0)), reverse=True)
        return items

    def delete_item(self, sha256_hex: str) -> bool:
        """Delete a quarantined payload and metadata by strict SHA-256 hex key."""
        valid = validate_sha256_hex(sha256_hex)
        with self._lock:
            q_path = self._payload_path(valid)
            m_path = self._meta_path(valid)
            existed = q_path.exists() or m_path.exists()
            q_path.unlink(missing_ok=True)
            m_path.unlink(missing_ok=True)
            return existed

    def purge_all(self) -> int:
        """Delete all valid quarantined items from the vault and return removed count."""
        removed = 0
        with self._lock:
            digests: set[str] = set()
            for entry in self.vault_dir.iterdir():
                name = entry.name
                if name.endswith(".karamazovq"):
                    d = name[: -len(QUARANTINE_SUFFIX)]
                    if SHA256_HEX_RE.match(d):
                        digests.add(d)
                elif name.endswith(".json"):
                    d = name[:-5]
                    if SHA256_HEX_RE.match(d):
                        digests.add(d)
            for digest in digests:
                self._payload_path(digest).unlink(missing_ok=True)
                self._meta_path(digest).unlink(missing_ok=True)
                removed += 1
        return removed
