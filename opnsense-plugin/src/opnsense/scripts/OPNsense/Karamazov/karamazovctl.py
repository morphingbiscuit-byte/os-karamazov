#!/usr/bin/env python3
"""Karamazov NGFW control CLI invoked by OPNsense configd and operators."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from typing import Any

_HERE = Path(__file__).resolve()
_REPO_CANDIDATE = _HERE.parents[6] if len(_HERE.parents) > 6 else _HERE.parent
for _candidate in (
    _HERE.parent,
    Path("/usr/local/libexec/karamazov"),
    Path("/usr/local/libexec/karamazov/karamazov-avd"),
    Path("/usr/local/libexec/karamazov/karamazov-ml"),
    Path("/usr/local/libexec/karamazov/karamazov-enforcer"),
    _REPO_CANDIDATE / "daemon" / "karamazov-avd",
    _REPO_CANDIDATE / "daemon" / "karamazov-ml",
    _REPO_CANDIDATE / "daemon" / "karamazov-enforcer",
):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from karamazov_enforcer import (  # noqa: E402
    DEFAULT_PROTECTED_NETS_PATH,
    DEFAULT_SOCKET_PATH as DEFAULT_ENFORCER_SOCK,
    FEED_BLOCKLIST_PATH,
    clamp_ttl,
    classify_target_block,
    list_lines,
    listed_addresses,
    load_protected_nets,
    sanitize_reason,
    validate_target_network,
)
from own_addresses import home_networks, own_networks, upstream_networks  # noqa: E402
from model_manager import ModelManager  # noqa: E402
from quarantine import (  # noqa: E402
    DEFAULT_VAULT_DIR,
    QuarantineVault,
    validate_sha256_hex,
)
from custom_lists import (  # noqa: E402
    allow_internal_from_config,
    DEFAULT_OUT_DIR as DEFAULT_CUSTOM_OUT_DIR,
    DEFAULT_RULES_OUT as DEFAULT_LOCAL_RULES_PATH,
    DEFAULT_SRC_DIR as DEFAULT_CUSTOM_SRC_DIR,
    build_custom_lists,
)
import dns_blocklist  # noqa: E402
from drop_root import drop_root  # noqa: E402
import false_alarms  # noqa: E402
from update_feeds import (  # noqa: E402
    FeedUpdater,
    FeedValidationError,
    strip_yara_comments,
    validate_yara_source_syntax,
)

DEFAULT_CONFIG_DIR = Path("/usr/local/etc/karamazov")
DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_DIR / "karamazov.json"
DEFAULT_DPI_POLICY_PATH = DEFAULT_CONFIG_DIR / "dpi-policy.conf"
DEFAULT_CUSTOM_YARA_PATH = DEFAULT_CONFIG_DIR / "custom.yar"
DEFAULT_SNAPSHOTS_DIR = Path("/var/db/karamazov/snapshots")
DEFAULT_MODEL_DIR = Path("/var/db/karamazov/models")
# These open the database, the marks, the models or the quarantine, which belong to the service user.
SERVICE_USER_COMMANDS = frozenset({
    "false-alarm", "confirm-attack", "silenced", "unsilence", "ml-rollback", "training",
    "quarantine-list", "quarantine-delete", "quarantine-purge",
})
DEFAULT_RUN_DIR = Path("/var/run/karamazov")
DEFAULT_RC_CONF_DIR = Path("/etc/rc.conf.d")
DEFAULT_DPID_CONF = DEFAULT_CONFIG_DIR / "dpid.conf"
DEFAULT_BUILD_INFO = Path("/usr/local/share/karamazov/build.json")

SNAPSHOT_FILES = (
    "karamazov.json",
    "dpi-policy.conf",
    "custom.yar",
    "protected-nets.conf",
    "pf-karamazov.conf",
)
MAX_SNAPSHOTS = 20
AUTO_LABEL = "pre-reconfigure"

ALLOWED_SERVICES = (
    "karamazov_enforcer",
    "karamazov_dpid",
    "karamazov_heuristics",
    "karamazov_avd",
    "karamazov_icapd",
    "karamazov_watchdog",
)
SERVICE_NAME_RE = re.compile(r"^(?:all|karamazov_(?:dpid|enforcer|heuristics|avd|icapd|watchdog))\Z")
SAFE_PATH_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,512}\Z")
SNAPSHOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\Z")
SNAPSHOT_LABEL_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}\Z")
SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}\Z")
SILENCE_ID_RE = re.compile(r"^[a-f0-9]{16}\Z")
ZONE_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,15}\Z")


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, sort_keys=True))


def _atomic_write_bytes(dest: Path, raw: bytes, mode: int = 0o640) -> None:
    if dest.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink destination: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.tmp.", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_name, mode)
        except OSError:
            pass
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _atomic_write_json(dest: Path, data: dict[str, Any], mode: int = 0o640) -> None:
    raw = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_bytes(dest, raw, mode=mode)


def _rewrite(path: Path, raw: bytes) -> None:
    """New content, with owner and rights as before: the services read these files without being root."""
    before = path.stat()
    _atomic_write_bytes(path, raw, mode=before.st_mode & 0o777)
    if os.geteuid() == 0:
        os.chown(path, before.st_uid, before.st_gid)


LIVE_MARK = b"# In use at the last start or change of address, written by karamazovctl:\n"


def _without_live(raw: bytes) -> bytes:
    return raw.split(LIVE_MARK, 1)[0]


def protect_live_addresses(path: Path) -> None:
    """Add the addresses, gateways and name servers in use to the protected networks.

    The template only knows those in the settings, not what DHCP, PPPoE or a tracked prefix gave out.
    """
    if not path.is_file() or path.is_symlink():
        return
    raw = path.read_bytes()
    nets = sorted(own_networks(0) | upstream_networks(), key=lambda n: (n.version, n))
    new = _without_live(raw) + LIVE_MARK + "".join(f"{n}\n" for n in nets).encode("ascii")
    if new != raw:
        _rewrite(path, new)


def know_live_networks(path: Path) -> None:
    """Tell the behaviour engine and the enforcer which networks the provider gave out for the inside."""
    try:
        if path.is_symlink():
            return
        cfg = json.loads(path.read_text(encoding="utf-8"))
        static = cfg.setdefault("static_networks", cfg.get("own_networks") or [])
        own = [*static, *sorted(str(n) for n in home_networks(cfg.get("outside_devices") or ()) if str(n) not in static)]
    except (OSError, ValueError, AttributeError, TypeError):
        return  # validated elsewhere
    if own != cfg.get("own_networks"):
        cfg["own_networks"] = own
        _rewrite(path, json.dumps(cfg, indent=2, sort_keys=True).encode("utf-8") + b"\n")


def clean_feed_list(path: Path, enforcer_sock: Path) -> dict[str, Any] | None:
    """Take the machine's own addresses off the feed list: it was made before the last change of address."""
    own = {net.network_address for net in own_networks()}
    if not path.is_file() or path.is_symlink() or not listed_addresses(own, list_lines(str(path))):
        return None
    kept = []
    for line in list_lines(str(path)):
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if not any(addr in net for addr in own):
            kept.append(line)
    _atomic_write_bytes(path, "".join(f"{line}\n" for line in kept).encode("ascii"), mode=0o644)
    return _send_enforcer_ipc(enforcer_sock, {"action": "reload_feed_table"})


def _validate_custom_yara(yara_path: Path) -> list[str]:
    if yara_path.is_symlink():
        return [f"Refusing symlink custom YARA file: {yara_path}"]
    if not yara_path.is_file():
        return []
    try:
        raw_text = yara_path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"Unable to read custom YARA file {yara_path}: {exc}"]
    try:
        if not strip_yara_comments(raw_text).strip():
            return []
        validate_yara_source_syntax(raw_text)
    except FeedValidationError as exc:
        return [f"Invalid custom YARA rules in {yara_path}: {exc}"]
    return []


def _validate_snapshot_id(snapshot_id: str) -> str:
    raw = (snapshot_id or "").strip()
    if (
        not raw
        or not SNAPSHOT_ID_RE.match(raw)
        or raw in (".", "..")
        or ".." in raw
        or "/" in raw
        or "\\" in raw
    ):
        raise ValueError(f"Invalid snapshot ID: {snapshot_id!r}")
    return raw


def _read_snapshot_manifest(snap_dir: Path, expected_id: str) -> dict[str, Any] | None:
    if snap_dir.is_symlink() or not snap_dir.is_dir():
        return None
    manifest_path = snap_dir / "manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return None
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("schema") != "karamazov-snapshot-v1":
        return None
    if data.get("snapshot_id") != expected_id:
        return None
    files = data.get("files")
    if not isinstance(files, list) or not files:
        return None
    return data


def _collect_valid_snapshots(snapshots_dir: Path) -> list[tuple[str, str, Path, dict[str, Any]]]:
    if not snapshots_dir.is_dir() or snapshots_dir.is_symlink():
        return []
    found: list[tuple[str, str, Path, dict[str, Any]]] = []
    for entry in snapshots_dir.iterdir():
        name = entry.name
        try:
            _validate_snapshot_id(name)
        except ValueError:
            continue
        manifest = _read_snapshot_manifest(entry, expected_id=name)
        if manifest is None:
            continue
        created = str(manifest.get("created_at_utc") or "")
        found.append((created, name, entry, manifest))
    return found


def create_snapshot(
    config_dir: Path = DEFAULT_CONFIG_DIR,
    snapshots_dir: Path = DEFAULT_SNAPSHOTS_DIR,
    name: str = "",
    max_snapshots: int = MAX_SNAPSHOTS,
) -> dict[str, Any]:
    """Snapshot present Karamazov config files with SHA-256 manifest and bounded retention."""
    label = (name or "").strip()
    if label:
        if not SNAPSHOT_LABEL_RE.match(label) or ".." in label:
            return {"ok": False, "error": f"Invalid snapshot label: {name!r}"}

    if config_dir.is_symlink() or not config_dir.is_dir():
        return {"ok": False, "error": f"Config directory not found: {config_dir}"}

    present_files: list[tuple[str, bytes]] = []
    for fname in SNAPSHOT_FILES:
        src = config_dir / fname
        if src.is_symlink():
            return {"ok": False, "error": f"Refusing to snapshot symlink config file: {src}"}
        if src.is_file():
            present_files.append((fname, src.read_bytes()))

    if not present_files:
        return {"ok": False, "error": f"No Karamazov config files found in {config_dir}"}

    if snapshots_dir.is_symlink():
        return {"ok": False, "error": f"Refusing symlink snapshots directory: {snapshots_dir}"}
    snapshots_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(snapshots_dir, 0o700)
    except OSError:
        pass

    now = datetime.now(timezone.utc)
    created_utc = now.isoformat()
    base_ts = now.strftime("%Y%m%dT%H%M%S") + f"-{now.microsecond:06d}Z"
    suffix = f"-{label}" if label else ""

    snap_id = ""
    snap_dir: Path | None = None
    for seq in range(100):
        candidate = f"{base_ts}-{seq:02d}{suffix}"
        if len(candidate) > 64:
            candidate = candidate[:64].rstrip(".-_")
        _validate_snapshot_id(candidate)
        cand_dir = snapshots_dir / candidate
        try:
            cand_dir.mkdir(mode=0o700, exist_ok=False)
            snap_id = candidate
            snap_dir = cand_dir
            break
        except FileExistsError:
            continue

    if snap_dir is None or not snap_id:
        return {"ok": False, "error": "Unable to allocate unique snapshot ID"}

    try:
        file_records: list[dict[str, Any]] = []
        for fname, raw in present_files:
            digest = hashlib.sha256(raw).hexdigest()
            _atomic_write_bytes(snap_dir / fname, raw, mode=0o600)
            file_records.append({"name": fname, "sha256": digest, "size": len(raw)})

        manifest = {
            "schema": "karamazov-snapshot-v1",
            "snapshot_id": snap_id,
            "created_at_utc": created_utc,
            "label": label,
            "files": file_records,
        }
        _atomic_write_json(snap_dir / "manifest.json", manifest, mode=0o600)
    except Exception:
        shutil.rmtree(snap_dir, ignore_errors=True)
        raise

    pruned: list[str] = []
    cap = max(1, int(max_snapshots))
    valid_snaps = _collect_valid_snapshots(snapshots_dir)
    valid_snaps.sort(key=lambda item: (item[0], item[1]))
    while len(valid_snaps) > cap:
        # Every Apply makes one, so those go first; the ones that the user asked for stay as long as possible.
        old = next((s for s in valid_snaps if s[3].get("label") == AUTO_LABEL and s[1] != snap_id), None) or valid_snaps[0]
        valid_snaps.remove(old)
        _, old_id, old_dir, _ = old
        if old_id == snap_id:
            continue
        shutil.rmtree(old_dir, ignore_errors=True)
        pruned.append(old_id)

    return {
        "ok": True,
        "snapshot_id": snap_id,
        "created_at_utc": created_utc,
        "files": [rec["name"] for rec in file_records],
        "pruned": pruned,
    }


def list_snapshots(snapshots_dir: Path = DEFAULT_SNAPSHOTS_DIR) -> dict[str, Any]:
    """List valid config snapshots newest-first."""
    valid_snaps = _collect_valid_snapshots(snapshots_dir)
    valid_snaps.sort(key=lambda item: (item[0], item[1]), reverse=True)
    items = [
        {
            "snapshot_id": snap_id,
            "created_at_utc": created,
            "label": str(manifest.get("label") or ""),
            "files": [
                str(entry.get("name", ""))
                for entry in manifest.get("files", [])
                if isinstance(entry, dict)
            ],
        }
        for created, snap_id, _, manifest in valid_snaps
    ]
    return {"ok": True, "count": len(items), "snapshots": items}


def rollback_snapshot(
    snapshot_id: str,
    config_dir: Path = DEFAULT_CONFIG_DIR,
    snapshots_dir: Path = DEFAULT_SNAPSHOTS_DIR,
) -> dict[str, Any]:
    """Verify every snapshot file SHA-256 before atomically restoring active config files."""
    try:
        clean_id = _validate_snapshot_id(snapshot_id)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    if snapshots_dir.is_symlink() or not snapshots_dir.is_dir():
        return {"ok": False, "error": f"Snapshots directory not found: {snapshots_dir}"}

    # Keep the lock inode in place. Closing its descriptor releases the lock
    # even on process exit, so a crashed restore cannot strand a busy marker.
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        # One lock per config dir, beside it (not in it, so snapshots never capture it):
        # restores from different snapshot stores into the same config must still serialize.
        fd = os.open(config_dir.parent / f".{config_dir.name}.restore.lock", flags, 0o600)
    except OSError:
        return {"ok": False, "error": "Cannot open the snapshot restore lock."}
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {"ok": False, "error": "Restore lock unavailable. Retry after the current restore."}
        return _restore_locked(clean_id, config_dir, snapshots_dir)
    finally:
        os.close(fd)


def _restore_locked(clean_id: str, config_dir: Path, snapshots_dir: Path) -> dict[str, Any]:
    snap_dir = snapshots_dir / clean_id
    if snap_dir.is_symlink() or not snap_dir.is_dir():
        return {"ok": False, "error": f"Snapshot not found or unsafe: {clean_id}"}

    resolved_root = snapshots_dir.resolve()
    resolved_snap = snap_dir.resolve()
    if resolved_snap.parent != resolved_root:
        return {"ok": False, "error": f"Snapshot path escapes snapshots directory: {clean_id}"}

    manifest = _read_snapshot_manifest(snap_dir, expected_id=clean_id)
    if manifest is None:
        return {"ok": False, "error": f"Invalid or missing manifest.json in snapshot {clean_id}"}

    if config_dir.is_symlink():
        return {"ok": False, "error": f"Refusing symlink config directory: {config_dir}"}
    if config_dir.exists() and not config_dir.is_dir():
        return {"ok": False, "error": f"Config path is not a directory: {config_dir}"}

    # Phase 1: verify EVERY file and SHA-256 digest before touching active config_dir.
    verified_payloads: list[tuple[str, bytes]] = []
    seen_names: set[str] = set()
    for entry in manifest["files"]:
        if not isinstance(entry, dict):
            return {"ok": False, "error": "Malformed file entry in snapshot manifest"}
        fname = str(entry.get("name") or "")
        expected_sha = str(entry.get("sha256") or "").lower()
        if fname not in SNAPSHOT_FILES or fname in seen_names:
            return {"ok": False, "error": f"Disallowed or duplicate file in manifest: {fname!r}"}
        if not SHA256_HEX_RE.match(expected_sha):
            return {"ok": False, "error": f"Invalid SHA-256 in manifest for {fname}"}
        src_path = snap_dir / fname
        if src_path.is_symlink() or not src_path.is_file():
            return {"ok": False, "error": f"Missing or unsafe snapshot file: {fname}"}
        raw = src_path.read_bytes()
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != expected_sha:
            return {
                "ok": False,
                "error": f"SHA-256 mismatch for {fname}: expected {expected_sha}, got {actual_sha}",
            }
        dest_path = config_dir / fname
        if dest_path.is_symlink():
            return {"ok": False, "error": f"Refusing to overwrite symlink config file: {dest_path}"}
        seen_names.add(fname)
        if fname == "protected-nets.conf" and dest_path.exists():
            # A restore must never undo site protections used by subsequent feed syncs.
            if not dest_path.is_file() or _without_live(dest_path.read_bytes()) != _without_live(raw):
                return {"ok": False, "error": "Protected networks changed. Reconcile site protections before restoring."}
            continue
        verified_payloads.append((fname, raw))
    if not verified_payloads:
        return {"ok": False, "error": "No restorable files beyond current site protections."}

    # Phase 2: all digests verified; restore every file atomically.
    config_dir.mkdir(parents=True, exist_ok=True)
    restored: list[str] = []
    for fname, raw in verified_payloads:
        _atomic_write_bytes(config_dir / fname, raw, mode=0o640)
        restored.append(fname)

    return {
        "ok": True,
        "snapshot_id": clean_id,
        "restored_files": restored,
    }


MAX_DPI_RULES = 1024  # KARAMAZOV_MAX_POLICY_RULES in policy.h: with more, karamazov-dpid would use none


def _validate_dpi_policy(policy_path: Path) -> list[str]:
    errors: list[str] = []
    count = 0
    if not policy_path.is_file():
        return errors
    valid_actions = {"allow", "alert", "drop_rst", "drop", "rst", "ban"}
    for line_no, raw in enumerate(policy_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = [p.strip() for p in stripped.split("|")]
        if len(parts) != 7:
            errors.append(f"{policy_path}:{line_no}: expected 7 pipe-separated fields")
            continue
        count += 1
        if parts[0].lower() not in valid_actions:
            errors.append(f"{policy_path}:{line_no}: invalid action {parts[0]!r}")
        if parts[1] not in ("", "*"):
            if not parts[1].isdigit() or not (0 <= int(parts[1]) <= 4095):
                errors.append(f"{policy_path}:{line_no}: invalid vlan_id {parts[1]!r}")
        if parts[6] not in ("", "*"):
            if not parts[6].isdigit() or not (0 <= int(parts[6]) <= 65535):
                errors.append(f"{policy_path}:{line_no}: invalid min_risk {parts[6]!r}")
    if count > MAX_DPI_RULES:
        errors.append(f"Too many Active DPI rules are on: {count - 1} of at most {MAX_DPI_RULES - 1}")
    return errors


def validate_config_bundle(
    config_path: Path,
    protected_nets_path: Path,
    dpi_policy_path: Path | None = None,
    custom_yara_path: Path | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    if not config_path.is_file():
        errors.append(f"Config file not found: {config_path}")
        cfg: dict[str, Any] = {}
    else:
        try:
            cfg = json.loads(config_path.read_text(encoding="utf-8"))
            if not isinstance(cfg, dict):
                errors.append("karamazov.json root must be a JSON object")
                cfg = {}
        except (OSError, ValueError, RecursionError) as exc:
            errors.append(f"Invalid JSON in {config_path}: {exc}")
            cfg = {}

    if cfg:
        general = cfg.get("general", {})
        if not isinstance(general, dict):
            errors.append("general section must be a JSON object")
        else:
            mode = general.get("mode", "monitor")
            if mode not in ("monitor", "enforce"):
                errors.append(f"Invalid general.mode: {mode!r}")
            mem_cap = general.get("memoryCapMb", 4096)
            if not isinstance(mem_cap, int) or not (1024 <= mem_cap <= 8192):
                errors.append(f"Invalid general.memoryCapMb: {mem_cap!r}")

        zone_modes = ("disabled", "monitor", "enforce")
        default_zone_mode = cfg.get("default_zone_mode", "monitor")
        if default_zone_mode not in zone_modes:
            errors.append(f"Invalid default_zone_mode: {default_zone_mode!r}")
        zones = cfg.get("zones", [])
        if isinstance(zones, list):
            seen: set[str] = set()
            for entry in zones:
                if not isinstance(entry, dict):
                    errors.append(f"Invalid zone entry: {entry!r}")
                    continue
                zname = str(entry.get("name", ""))
                if not ZONE_NAME_RE.match(zname) or zname == "UNZONED":
                    errors.append(f"Invalid zone name: {zname!r}")
                elif zname in seen:
                    errors.append(f"Duplicate zone name: {zname!r}")
                seen.add(zname)
                if entry.get("mode") not in zone_modes:
                    errors.append(f"Invalid zone mode for {zname}: {entry.get('mode')!r}")
        elif isinstance(zones, dict):
            for zname, zval in zones.items():
                if zval not in zone_modes:
                    errors.append(f"Invalid zone mode for {zname}: {zval!r}")
        else:
            errors.append("zones must be a list")

        inspection = cfg.get("inspection", {})
        if isinstance(inspection, dict):
            if inspection.get("clamdMode", "local") not in ("local", "remote"):
                errors.append("Invalid inspection.clamdMode")

    try:
        nets = load_protected_nets(protected_nets_path)
        net_count = len(nets)
    except ValueError as exc:
        errors.append(str(exc))
        net_count = 0

    if dpi_policy_path is not None:
        errors.extend(_validate_dpi_policy(dpi_policy_path))

    yara_target = custom_yara_path if custom_yara_path is not None else (config_path.parent / "custom.yar")
    errors.extend(_validate_custom_yara(yara_target))

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "protected_net_count": net_count,
    }


def _resolve_services(target: str) -> list[str]:
    norm = (target or "all").strip()
    if not SERVICE_NAME_RE.match(norm):
        raise ValueError(f"Unsupported service name: {target!r}")
    if norm == "all":
        return list(ALLOWED_SERVICES)
    return [norm]


def dpid_iface_configured(dpid_conf: Path) -> bool:
    """True when the rendered dpid.conf names a capture interface."""
    try:
        text = dpid_conf.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for line in text.splitlines():
        if line.startswith("iface="):
            return line[len("iface="):].strip() != ""
    return False


ALL_COMPONENTS = frozenset({"dpi", "heuristics", "av"})
_MODULE_COMPONENT = {"dpi": "dpi", "heuristics": "heuristics", "antivirus": "av"}


def installed_components(build_info: Path = DEFAULT_BUILD_INFO) -> frozenset[str]:
    """Components this package was built with (build.json from build_pkg.sh); all when unknown."""
    try:
        data = json.loads(build_info.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ALL_COMPONENTS
    comps = data.get("components") if isinstance(data, dict) else None
    if not isinstance(comps, list):
        return ALL_COMPONENTS
    return frozenset(str(c) for c in comps) & ALL_COMPONENTS


def build_has_capture(build_info: Path = DEFAULT_BUILD_INFO) -> bool:
    """Whether karamazov-dpid was compiled with packet capture (libpcap, only built with nDPI).

    Newer build.json files say so in "capture"; older ones only have "ndpi", which implied it.
    With no build profile at all (a developer checkout) we cannot tell, so assume it is there.
    """
    try:
        data = json.loads(build_info.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return True
    if not isinstance(data, dict):
        return True
    if isinstance(data.get("capture"), bool):
        return data["capture"]
    if isinstance(data.get("ndpi"), bool):
        return data["ndpi"]
    return True


def local_clamav_wanted(cfg_data: dict[str, Any], avd_wanted: bool) -> bool:
    """Run the plugin-managed clamd/freshclam only when the ClamAV stage will actually use them.

    Shared by Apply and the setup check's memory estimate: file scanning on, ClamAV stage on,
    and clamd in local mode (a remote clamd is somebody else's service).
    """
    inspection = cfg_data.get("inspection", {}) if isinstance(cfg_data.get("inspection"), dict) else {}
    antivirus = cfg_data.get("antivirus", {}) if isinstance(cfg_data.get("antivirus"), dict) else {}
    return (
        bool(avd_wanted)
        and antivirus.get("clamavEnabled", True) is not False
        and str(inspection.get("clamdMode", "local")) == "local"
    )


def wanted_services(
    cfg_data: dict[str, Any], dpid_conf: Path, build_info: Path = DEFAULT_BUILD_INFO
) -> dict[str, tuple[bool, str]]:
    """Which daemons should run, and why not, from karamazov.json, dpid.conf and the build profile."""
    general = cfg_data.get("general", {}) if isinstance(cfg_data.get("general"), dict) else {}
    modules = general.get("modules", {}) if isinstance(general.get("modules"), dict) else {}
    inspection = cfg_data.get("inspection", {}) if isinstance(cfg_data.get("inspection"), dict) else {}
    installed = installed_components(build_info)

    def module_on(key: str) -> bool:
        return modules.get(key, True) is not False and _MODULE_COMPONENT[key] in installed

    def off_reason(key: str, turned_off: str) -> str:
        return "not included in this build" if _MODULE_COMPONENT[key] not in installed else turned_off

    if general.get("enabled", False) is not True:
        return {svc: (False, "Karamazov is disabled") for svc in ALLOWED_SERVICES}
    wanted: dict[str, tuple[bool, str]] = {
        "karamazov_enforcer": (True, ""),
        "karamazov_watchdog": (True, ""),
        "karamazov_heuristics": (module_on("heuristics"), off_reason("heuristics", "behaviour checks are turned off")),
        "karamazov_avd": (module_on("antivirus"), off_reason("antivirus", "file scanning is turned off")),
    }
    if not module_on("dpi"):
        wanted["karamazov_dpid"] = (False, off_reason("dpi", "application detection (DPI) is turned off"))
    elif not build_has_capture(build_info):
        wanted["karamazov_dpid"] = (False, "this build has no packet capture (it was built without nDPI)")
    elif not dpid_iface_configured(dpid_conf):
        wanted["karamazov_dpid"] = (False, "no DPI interface configured (Services > Karamazov > Inspection)")
    else:
        wanted["karamazov_dpid"] = (True, "")
    if not module_on("antivirus"):
        wanted["karamazov_icapd"] = (False, off_reason("antivirus", "file scanning is turned off"))
    elif inspection.get("enableIcap", False) is not True:
        wanted["karamazov_icapd"] = (False, "web proxy scanning is turned off")
    else:
        wanted["karamazov_icapd"] = (True, "")
    return {svc: wanted[svc] for svc in ALLOWED_SERVICES}


def _load_cfg_or_none(cfg_path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _write_rc_conf_enable(rc_conf_dir: Path, service_name: str, enabled: bool) -> None:
    if not SERVICE_NAME_RE.match(service_name) or service_name == "all":
        raise ValueError(f"Invalid service name: {service_name!r}")
    rc_conf_dir.mkdir(parents=True, exist_ok=True)
    target = rc_conf_dir / service_name
    val = "YES" if enabled else "NO"
    target.write_text(f'{service_name}_enable="{val}"\n', encoding="utf-8")


CLAMAV_RC_MARKER = "# managed by karamazovctl"
KARAMAZOV_CLAMD_CONF = "/usr/local/etc/karamazov/clamd.conf"


def _manage_local_clamav(rc_conf_dir: Path, enabled: bool) -> list[dict[str, Any]]:
    """Run local clamd (with the Karamazov clamd.conf) and freshclam when Karamazov owns them.

    An rc.conf.d file without our marker belongs to someone else (os-clamav or the
    operator), so it is never rewritten, started or stopped.
    """
    results: list[dict[str, Any]] = []
    # freshclam first: clamd refuses to start without a signature database.
    for svc in ("clamav_freshclam", "clamav_clamd"):
        target = rc_conf_dir / svc
        if target.exists() and CLAMAV_RC_MARKER not in target.read_text(encoding="utf-8", errors="replace"):
            continue
        if not enabled and not target.exists():
            continue
        lines = [CLAMAV_RC_MARKER, f'{svc}_enable="{"YES" if enabled else "NO"}"']
        if svc == "clamav_clamd":
            lines.append(f'clamav_clamd_flags="-c {KARAMAZOV_CLAMD_CONF}"')
        rc_conf_dir.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        results.append(_service_cmd("restart" if enabled else "stop", svc))
    return results


def _service_cmd(action: str, service_name: str) -> dict[str, Any]:
    if action not in ("start", "stop", "restart", "status"):
        raise ValueError(f"Unsupported service action: {action}")
    try:
        proc = subprocess.run(
            ["/usr/sbin/service", service_name, action],
            shell=False,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        # One slow service must not keep the other services and lists from being applied.
        return {"service": service_name, "action": action, "returncode": 124, "stdout": "",
                "stderr": f"service {service_name} {action} took longer than 30 seconds"}
    return {
        "service": service_name,
        "action": action,
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def apply_custom_lists(
    cfg_data: dict[str, Any],
    *,
    protected_nets_path: Path,
    enforcer_sock: Path,
    src_dir: Path = DEFAULT_CUSTOM_SRC_DIR,
    out_dir: Path = DEFAULT_CUSTOM_OUT_DIR,
    rules_out: Path = DEFAULT_LOCAL_RULES_PATH,
    cmd_runner: Any = None,
) -> dict[str, Any]:
    """Publish the Rules page lists, then refresh only what changed (pf table, IDS rules)."""
    network = cfg_data.get("network", {}) if isinstance(cfg_data.get("network"), dict) else {}
    try:
        res = build_custom_lists(
            src_dir=src_dir,
            out_dir=out_dir,
            rules_out=rules_out,
            protected_nets_path=protected_nets_path,
            allow_internal=bool(network.get("internalIsolationOptIn", False)),
        )
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}
    if "ip" in res["changed"]:
        res["pf_table"] = _send_enforcer_ipc(enforcer_sock, {"action": "reload_custom_table"})
    if "rules" in res["changed"]:
        runner = cmd_runner or (
            lambda argv: subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=120, check=False)
        )
        try:
            proc = runner(["/usr/local/sbin/configctl", "ids", "reload"])
            res["ids_reload"] = {"returncode": getattr(proc, "returncode", 1)}
        except (OSError, subprocess.SubprocessError) as exc:
            res["ids_reload"] = {"returncode": -1, "error": str(exc)}
    return res


def _send_enforcer_ipc(sock_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    if not sock_path.exists():
        return {"ok": False, "status": "enforcer_socket_unavailable", "socket": str(sock_path)}
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        sock.connect(str(sock_path))
        sock.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
        line = b"".join(chunks).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            return {"ok": False, "status": "empty_response"}
        parsed = json.loads(line)
        return parsed if isinstance(parsed, dict) else {"ok": False, "status": "invalid_response"}
    except (OSError, ValueError, RecursionError) as exc:
        return {"ok": False, "status": f"ipc_error: {exc}"}
    finally:
        sock.close()


def _handle_ban_or_unban(
    action: str,
    raw_ip: str,
    ttl: int,
    reason: str,
    allow_internal: bool,
    protected_nets_path: Path,
    enforcer_sock: Path,
) -> tuple[int, dict[str, Any]]:
    try:
        net = validate_target_network(raw_ip)
    except ValueError as exc:
        return 1, {"ok": False, "status": "invalid_target", "error": str(exc)}

    try:
        site_protected = load_protected_nets(protected_nets_path)
    except ValueError as exc:
        return 1, {"ok": False, "status": "invalid_protected_nets", "error": str(exc)}

    if action == "ban":
        block_reason = classify_target_block(
            net,
            allow_internal=allow_internal,
            site_protected_nets=site_protected,
        )
        if block_reason is not None:
            return 1, {"ok": False, "status": block_reason, "target": str(net)}

    try:
        clamped_ttl = clamp_ttl(ttl)
    except ValueError as exc:
        return 1, {"ok": False, "status": "invalid_ttl", "error": str(exc)}
    cmd = {
        "action": action,
        "ip": str(net),
        "ttl": clamped_ttl,
        "reason": sanitize_reason(reason),
        "allow_internal": bool(allow_internal),
    }
    resp = _send_enforcer_ipc(enforcer_sock, cmd)
    return (0 if resp.get("ok") else 1), resp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Karamazov NGFW control utility")
    sub = parser.add_subparsers(dest="command", required=True)

    for svc_cmd in ("start", "stop", "restart", "status"):
        p_svc = sub.add_parser(svc_cmd)
        p_svc.add_argument("service", nargs="?", default="all")
        p_svc.add_argument("--run-dir", default=str(DEFAULT_RUN_DIR))
        p_svc.add_argument("--rc-conf-dir", default=str(DEFAULT_RC_CONF_DIR))
        p_svc.add_argument("--dpid-conf", default=str(DEFAULT_DPID_CONF))
        p_svc.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))

    p_val = sub.add_parser("validate")
    p_val.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    p_val.add_argument("--protected-nets", default=str(DEFAULT_PROTECTED_NETS_PATH))
    p_val.add_argument("--dpi-policy", default=str(DEFAULT_DPI_POLICY_PATH))
    p_val.add_argument("--custom-yara", default=None)

    p_rec = sub.add_parser("reconfigure")
    p_rec.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    p_rec.add_argument("--protected-nets", default=str(DEFAULT_PROTECTED_NETS_PATH))
    p_rec.add_argument("--dpi-policy", default=str(DEFAULT_DPI_POLICY_PATH))
    p_rec.add_argument("--custom-yara", default=None)
    p_rec.add_argument("--snapshots-dir", default=str(DEFAULT_SNAPSHOTS_DIR))
    p_rec.add_argument("--rc-conf-dir", default=str(DEFAULT_RC_CONF_DIR))
    p_rec.add_argument("--dpid-conf", default=None, help="defaults to dpid.conf next to --config")
    p_rec.add_argument("--custom-src", default=str(DEFAULT_CUSTOM_SRC_DIR))
    p_rec.add_argument("--custom-out", default=str(DEFAULT_CUSTOM_OUT_DIR))
    p_rec.add_argument("--local-rules", default=str(DEFAULT_LOCAL_RULES_PATH))
    p_rec.add_argument("--enforcer-sock", default=str(DEFAULT_ENFORCER_SOCK))
    p_rec.add_argument("--dns-conf", default=str(dns_blocklist.DEFAULT_UNBOUND_CONF))
    p_rec.add_argument("--feed-domains", default=str(dns_blocklist.DEFAULT_FEED_DOMAINS))

    p_snap = sub.add_parser("snapshot")
    p_snap.add_argument("--name", default="")
    p_snap.add_argument("--snapshots-dir", default=str(DEFAULT_SNAPSHOTS_DIR))
    p_snap.add_argument("--config-dir", default=str(DEFAULT_CONFIG_DIR))

    p_lsnap = sub.add_parser("list-snapshots")
    p_lsnap.add_argument("--snapshots-dir", default=str(DEFAULT_SNAPSHOTS_DIR))

    p_rb = sub.add_parser("rollback")
    p_rb.add_argument("--to", dest="to_snapshot", required=True)
    p_rb.add_argument("--snapshots-dir", default=str(DEFAULT_SNAPSHOTS_DIR))
    p_rb.add_argument("--config-dir", default=str(DEFAULT_CONFIG_DIR))

    for act_name in ("ban", "unban"):
        p_ban = sub.add_parser(act_name)
        p_ban.add_argument("--ip", required=True)
        p_ban.add_argument("--ttl", type=int, default=900)
        p_ban.add_argument("--reason", default="manual_cli")
        p_ban.add_argument("--allow-internal", action="store_true")
        p_ban.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
        p_ban.add_argument("--protected-nets", default=str(DEFAULT_PROTECTED_NETS_PATH))
        p_ban.add_argument("--enforcer-sock", default=str(DEFAULT_ENFORCER_SOCK))

    p_ml = sub.add_parser("ml-rollback")
    p_ml.add_argument("--model-dir", default=str(DEFAULT_MODEL_DIR))
    p_ml.add_argument("--target", default="previous", choices=["previous", "factory-default"])

    p_fa = sub.add_parser("false-alarm")
    p_fa.add_argument("--id", required=True)
    p_fa.add_argument("--set", default="yes", choices=["yes", "no"])
    p_fa.add_argument("--db", default=str(false_alarms.DEFAULT_DB_PATH))
    p_fa.add_argument("--model-dir", default=str(DEFAULT_MODEL_DIR))
    p_fa.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))

    for name in ("silenced", "unsilence"):
        p_si = sub.add_parser(name)
        p_si.add_argument("--db", default=str(false_alarms.DEFAULT_DB_PATH))
        p_si.add_argument("--model-dir", default=str(DEFAULT_MODEL_DIR))
        if name == "unsilence":
            p_si.add_argument("--id", required=True)
    p_ca = sub.add_parser("confirm-attack")
    p_ca.add_argument("--id", required=True)
    p_ca.add_argument("--set", default="yes", choices=["yes", "no"])
    p_ca.add_argument("--db", default=str(false_alarms.DEFAULT_DB_PATH))
    p_ca.add_argument("--model-dir", default=str(DEFAULT_MODEL_DIR))

    p_tr = sub.add_parser("training")
    p_tr.add_argument("--action", required=True, choices=["preview", "send", "delete", "join"])
    p_tr.add_argument("--code", default="")
    p_tr.add_argument("--model-dir", default=str(DEFAULT_MODEL_DIR))

    p_ql = sub.add_parser("quarantine-list")
    p_ql.add_argument("--vault-dir", default=str(DEFAULT_VAULT_DIR))

    p_qd = sub.add_parser("quarantine-delete")
    p_qd.add_argument("--vault-dir", default=str(DEFAULT_VAULT_DIR))
    p_qd.add_argument("--sha256", required=True)

    p_qp = sub.add_parser("quarantine-purge")
    p_qp.add_argument("--vault-dir", default=str(DEFAULT_VAULT_DIR))

    args = parser.parse_args(argv)

    settings: dict[str, Any] = {}
    if args.command in SERVICE_USER_COMMANDS:
        if args.command == "false-alarm":
            settings = _load_cfg_or_none(Path(args.config)) or {}
        drop_root()

    if args.command in ("start", "stop", "restart", "status"):
        try:
            targets = _resolve_services(args.service)
        except ValueError as exc:
            _print_json({"ok": False, "error": str(exc)})
            return 1

        if args.command == "status":
            run_dir = Path(args.run_dir)
            statuses: dict[str, Any] = {}
            for svc in targets:
                pid_file = run_dir / f"{svc}.pid"
                running = False
                pid_val = None
                if pid_file.is_file():
                    raw_pid = pid_file.read_text(encoding="utf-8").strip()
                    if raw_pid.isdigit():
                        pid_val = int(raw_pid)
                        try:
                            os.kill(pid_val, 0)
                            running = True
                        except OSError:
                            running = False
                rc_file = Path(args.rc_conf_dir) / svc
                enabled = None
                if rc_file.is_file():
                    enabled = f'{svc}_enable="YES"' in rc_file.read_text(encoding="utf-8", errors="replace")
                statuses[svc] = {"running": running, "pid": pid_val, "enabled": enabled}
            _print_json({"ok": True, "services": statuses})
            return 0

        ordered = list(reversed(targets)) if args.command == "stop" else list(targets)
        rc_conf_dir = Path(args.rc_conf_dir)
        results: list[dict[str, Any]] = []
        if args.command in ("start", "restart") and (args.service or "all").strip() == "all":
            cfg_data = _load_cfg_or_none(Path(args.config))
            if cfg_data is not None:
                wanted = wanted_services(cfg_data, Path(args.dpid_conf))
            else:
                # No rendered config yet: start everything except DPI without an interface.
                wanted = {svc: (True, "") for svc in ordered}
                if not dpid_iface_configured(Path(args.dpid_conf)):
                    wanted["karamazov_dpid"] = (False, "no DPI interface configured (Services > Karamazov > Inspection)")
            for svc in list(ordered):
                on, why = wanted.get(svc, (True, ""))
                if not on:
                    # Turned off or not set up: leave it stopped rather than fail the whole start.
                    ordered.remove(svc)
                    _write_rc_conf_enable(rc_conf_dir, svc, False)
                    results.append({"service": svc, "action": args.command, "returncode": 0, "skipped": why})
        if args.command in ("start", "restart"):
            for svc in ordered:
                _write_rc_conf_enable(rc_conf_dir, svc, True)
        elif args.command == "stop":
            for svc in ordered:
                _write_rc_conf_enable(rc_conf_dir, svc, False)
        results += [_service_cmd(args.command, svc) for svc in ordered]
        ok = all(r["returncode"] == 0 for r in results)
        _print_json({"ok": ok, "results": results})
        return 0 if ok else 1

    if args.command == "validate":
        res = validate_config_bundle(
            Path(args.config),
            Path(args.protected_nets),
            Path(args.dpi_policy),
            custom_yara_path=Path(args.custom_yara) if args.custom_yara else None,
        )
        _print_json(res)
        return 0 if res["ok"] else 1

    if args.command == "snapshot":
        res = create_snapshot(
            config_dir=Path(args.config_dir),
            snapshots_dir=Path(args.snapshots_dir),
            name=args.name,
        )
        _print_json(res)
        return 0 if res["ok"] else 1

    if args.command == "list-snapshots":
        res = list_snapshots(snapshots_dir=Path(args.snapshots_dir))
        _print_json(res)
        return 0 if res["ok"] else 1

    if args.command == "rollback":
        res = rollback_snapshot(
            snapshot_id=args.to_snapshot,
            config_dir=Path(args.config_dir),
            snapshots_dir=Path(args.snapshots_dir),
        )
        _print_json(res)
        return 0 if res["ok"] else 1

    if args.command == "reconfigure":
        cfg_path = Path(args.config)
        protect_live_addresses(Path(args.protected_nets))
        know_live_networks(cfg_path.parent / "heuristics.json")
        res = validate_config_bundle(
            cfg_path,
            Path(args.protected_nets),
            Path(args.dpi_policy),
            custom_yara_path=Path(args.custom_yara) if args.custom_yara else None,
        )
        if not res["ok"]:
            _print_json({"ok": False, "stage": "preflight_validate", "errors": res["errors"]})
            return 1

        snapshot_id: str | None = None
        try:
            snap_res = create_snapshot(
                config_dir=cfg_path.parent,
                snapshots_dir=Path(args.snapshots_dir),
                name=AUTO_LABEL,
            )
            if snap_res.get("ok"):
                snapshot_id = str(snap_res["snapshot_id"])
        except OSError:
            snapshot_id = None

        cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
        dpid_conf = Path(args.dpid_conf) if args.dpid_conf else cfg_path.parent / "dpid.conf"
        wanted = wanted_services(cfg_data, dpid_conf)
        rc_conf_dir = Path(args.rc_conf_dir)
        # Before the scanner starts again, so that it reads the new rules.
        feeds_dir = Path(args.feed_domains).parent
        yara_errors = FeedUpdater(
            feeds_dir=feeds_dir, staging_root=feeds_dir.parent / "staging",
            custom_yara_path=Path(args.custom_yara) if args.custom_yara else cfg_path.parent / "custom.yar",
        ).apply_custom_yara(cfg_path) if wanted["karamazov_avd"][0] else []
        results: list[dict[str, Any]] = []
        for svc in ALLOWED_SERVICES:
            svc_enabled, why = wanted[svc]
            _write_rc_conf_enable(rc_conf_dir, svc, svc_enabled)
            action = "restart" if svc_enabled else "stop"
            res = _service_cmd(action, svc)
            if why:
                res["reason"] = why
            results.append(res)

        ok = all(
            r["returncode"] == 0 or (r["action"] == "stop" and r["returncode"] == 1)
            for r in results
        )
        clamav_local = local_clamav_wanted(cfg_data, wanted["karamazov_avd"][0])
        # Reported, not gating: karamazov-avd keeps its own heuristics if clamd is down.
        clamav_results = _manage_local_clamav(rc_conf_dir, clamav_local)
        # After the services loop, so the enforcer that refreshes the pf table is already running.
        custom_results = apply_custom_lists(
            cfg_data,
            protected_nets_path=Path(args.protected_nets),
            enforcer_sock=Path(args.enforcer_sock),
            src_dir=Path(args.custom_src),
            out_dir=Path(args.custom_out),
            rules_out=Path(args.local_rules),
        )
        feed_table = clean_feed_list(feeds_dir / Path(FEED_BLOCKLIST_PATH).name, Path(args.enforcer_sock))
        try:  # pf read the file before the addresses in use were in it
            subprocess.run(["/sbin/pfctl", "-a", "karamazov", "-t", "karamazov_allowlist", "-T", "replace", "-f",
                            str(args.protected_nets)], capture_output=True, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError):
            pass  # no pf here, or its rules are not loaded yet
        # After the custom lists, so a domain you just added is in the DNS block list too.
        # Reported, not gating: a resolver problem must not undo the rest of the apply.
        dns_results = dns_blocklist.apply(
            cfg_data,
            feed_path=Path(args.feed_domains),
            custom_path=Path(args.custom_out) / "domains.txt",
            out_path=Path(args.dns_conf),
        )
        # Parts that did not take effect. They do not undo the apply, but Apply must not say
        # "done" while they are outstanding.
        warnings: list[str] = [f"YARA rules: {why}" for why in yara_errors]
        if isinstance(dns_results, dict) and dns_results.get("ok") is False:
            warnings.append("DNS blocking: " + str(dns_results.get("error") or "not applied"))
        _print_json(
            {
                "ok": ok,
                "partial": bool(ok and warnings),
                "warnings": warnings,
                "stage": "reload",
                "snapshot_id": snapshot_id,
                "results": results,
                "clamav": clamav_results,
                "custom": custom_results,
                "feed_table": feed_table,
                "dns": dns_results,
            }
        )
        return 0 if ok else 1

    if args.command in ("ban", "unban"):
        rc, payload = _handle_ban_or_unban(
            action=args.command,
            raw_ip=args.ip,
            ttl=args.ttl,
            reason=args.reason,
            allow_internal=args.allow_internal or allow_internal_from_config(Path(args.config)),
            protected_nets_path=Path(args.protected_nets),
            enforcer_sock=Path(args.enforcer_sock),
        )
        _print_json(payload)
        return rc

    if args.command == "confirm-attack":
        raw_id = str(args.id).strip()
        res = (false_alarms.confirm(Path(args.db), int(raw_id), args.set == "yes",
                                    model_dir=Path(args.model_dir)) if raw_id.isdigit() and len(raw_id) <= 18
               else {"ok": False, "error": "Finding id must be a positive integer"})
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.command == "false-alarm":
        raw_id = str(args.id).strip()
        if not raw_id.isdigit() or len(raw_id) > 18:
            _print_json({"ok": False, "error": "Finding id must be a positive integer"})
            return 1
        res = false_alarms.mark(Path(args.db), int(raw_id), args.set == "yes", model_dir=Path(args.model_dir))
        if res.get("ok") and args.set == "yes":
            # A new mark may tip a zone over the false-alarm limit: check now, not at the next cycle.
            try:
                res["rollback_check"] = false_alarms.evaluate(settings, db_path=Path(args.db),
                                                              model_dir=Path(args.model_dir))
            except (OSError, ValueError) as exc:
                res["rollback_check"] = {"checked": False, "reason": str(exc)}
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.command == "silenced":
        res = false_alarms.silenced(Path(args.db), model_dir=Path(args.model_dir))
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.command == "unsilence":
        if not SILENCE_ID_RE.match(args.id):
            _print_json({"ok": False, "error": "Invalid id"})
            return 1
        res = false_alarms.unsilence(Path(args.db), args.id, model_dir=Path(args.model_dir))
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.command == "training":
        import training_share  # noqa: PLC0415

        res = training_share.run(args.action, Path(args.model_dir), args.code[:64])
        _print_json(res)
        return 0 if res.get("ok") else 1

    if args.command == "ml-rollback":
        try:
            mgr = ModelManager(model_dir=Path(args.model_dir))
            ev = mgr.rollback(target=args.target)
            _print_json({"ok": True, **ev})
            return 0
        except Exception as exc:  # noqa: BLE001
            _print_json({"ok": False, "error": str(exc)})
            return 1

    if args.command == "quarantine-list":
        vault = QuarantineVault(vault_dir=Path(args.vault_dir))
        items = vault.list_items()
        _print_json({"ok": True, "count": len(items), "items": items})
        return 0

    if args.command == "quarantine-delete":
        try:
            digest = validate_sha256_hex(args.sha256)
        except ValueError as exc:
            _print_json({"ok": False, "error": str(exc)})
            return 1
        vault = QuarantineVault(vault_dir=Path(args.vault_dir))
        deleted = vault.delete_item(digest)
        _print_json({"ok": True, "sha256": digest, "deleted": deleted})
        return 0

    if args.command == "quarantine-purge":
        vault = QuarantineVault(vault_dir=Path(args.vault_dir))
        removed = vault.purge_all()
        _print_json({"ok": True, "removed": removed})
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
