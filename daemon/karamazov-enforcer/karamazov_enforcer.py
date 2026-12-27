#!/usr/bin/env python3
"""Privilege-separated Karamazov NGFW enforcer daemon and anti-lockout guard."""

from __future__ import annotations

from bisect import bisect_left
import concurrent.futures
import contextlib
import errno
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, Iterable, Iterator, Union

from own_addresses import own_networks

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
CmdRunner = Callable[[list[str]], Any]

# KARAMAZOV_ETC_DIR moves the config directory (OpenWrt keeps it in /etc/karamazov).
ETC_DIR = Path(os.environ.get("KARAMAZOV_ETC_DIR") or "/usr/local/etc/karamazov")
DEFAULT_PROTECTED_NETS_PATH = ETC_DIR / "protected-nets.conf"
DEFAULT_ZONES_PATH = ETC_DIR / "heuristics.json"
DEFAULT_SOCKET_PATH = Path("/var/run/karamazov/enforcer.sock")
# Active bans and repeat-offender history, so a restart or reboot neither forgets a ban
# nor leaves an untracked entry in the pf table that would never expire.
DEFAULT_STATE_PATH = Path("/var/db/karamazov/enforcer/bans.json")
STATE_SCHEMA = "karamazov-enforcer-state-v1"
STATE_SAVE_INTERVAL_SEC = 5.0
OWN_CHECK_INTERVAL_SEC = 30.0  # how often bans are compared with the machine's own addresses
MAX_STATE_BYTES = 32 * 1024 * 1024
KARAMAZOV_PF_ANCHOR = "karamazov"
KARAMAZOV_FEED_BAN_TABLE = "karamazov_feed_ban"
# Fixed path written by update_feeds.py; never taken from an IPC message.
FEED_BLOCKLIST_PATH = "/var/db/karamazov/feeds/karamazov-blocklist.txt"
KARAMAZOV_CUSTOM_BAN_TABLE = "karamazov_custom_ban"
# Fixed path written by custom_lists.py after it strips protected networks.
CUSTOM_BLOCKLIST_PATH = "/var/db/karamazov/custom/blocklist.txt"
KARAMAZOV_BAN_TABLE = "karamazov_ban"
_PF_IDENT_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}\Z")

MIN_TTL_SEC = 60
MAX_TTL_SEC = 2592000
DEFAULT_TTL_SEC = 900
MAX_ACTIVE_BANS = 65536
BANS_BEFORE_EVICTION = 32  # a full table gets the new address first, and then loses the oldest
MAX_IPC_LINE_BYTES = 4096
MAX_IPC_WORKERS = 8
ROOT_IPC_WORKERS = 2  # of these, kept free for root: services that hold all others cannot lock the administrator out
CLOCK_JUMP_SEC = 60.0
# accept() can fail this way without anything being wrong with the socket.
PASSING_ERRORS = frozenset({errno.ECONNABORTED, errno.EINTR, errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM})
MAX_CONN_DEADLINE_SEC = 10.0
MAX_REQUESTS_PER_CONN = 64
DEFAULT_REASON = "unspecified"

# Repeat offenders: an address banned again within OFFENCE_WINDOW_SEC of its previous ban
# ending goes up one level, and each level multiplies an escalating ban by 4
# (15 min, 1 h, 4 h, 16 h, 2.7 days, 10.7 days, then the 30-day cap). A clean window resets it.
OFFENCE_WINDOW_SEC = 30 * 86400
ESCALATION_FACTOR = 4
MAX_ESCALATION_STEPS = 8
MAX_OFFENDER_TARGETS = 65536

ALLOWED_ACTIONS = frozenset({"ban", "unban", "kill_state", "list", "expire", "reload_feed_table", "reload_custom_table", "ping",
                             "drop_stored", "drop_unfinished"})
# What the services ask for. The rest is for root: the web page, the command line and the feed update.
SERVICE_ACTIONS = frozenset({"ban", "kill_state", "ping", "drop_stored", "drop_unfinished"})
# Suricata's file store. It belongs to root; the file scanner asks for the removal of what it has scanned.
FILESTORE_DIR = "/var/spool/karamazov/filestore"
UNFINISHED_KEEP_SEC = 6 * 3600.0
MAX_NAMES_PER_REMOVAL = 32
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_STORED_SUFFIX_RE = re.compile(r"(?:\.[0-9]{1,20}\.[0-9]{1,20}\.json)?\Z")

TARGET_ALLOWLIST_RE = re.compile(r"^[0-9a-fA-F.:/]{2,49}\Z")
REASON_UNSAFE_RE = re.compile(r"[^a-zA-Z0-9_.:-]")
REASON_ALLOWLIST_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,64}\Z")

IMMUTABLE_BASE_PROTECTED_NETS: frozenset[IPNetwork] = frozenset(
    (
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("169.254.0.0/16"),  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("0.0.0.0/32"),
        ipaddress.ip_network("::/128"),
        ipaddress.ip_network("224.0.0.0/4"),  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
        ipaddress.ip_network("ff00::/8"),
        ipaddress.ip_network("255.255.255.255/32"),
    )
)

# Public resolvers: a detection that names one (a DoH check, say) must not cut every client
# off from DNS. Remove them from this list only by editing the code, deliberately.
PUBLIC_RESOLVER_NETS: frozenset[IPNetwork] = frozenset(ipaddress.ip_network(n) for n in (
    "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "149.112.112.112/32",
    "208.67.222.222/32", "208.67.220.220/32", "94.140.14.14/32", "94.140.15.15/32",
    "2606:4700:4700::1111/128", "2606:4700:4700::1001/128",
    "2001:4860:4860::8888/128", "2001:4860:4860::8844/128", "2620:fe::fe/128", "2620:fe::9/128",
))

# RFC 5737 and RFC 3849 documentation prefixes. Python counts them as private; here they are not internal addresses.
_DOC_TEST_NETS: frozenset[IPNetwork] = frozenset(
    (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    )
)
_INTERNAL_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")  # NOSONAR (S1313) RFC special-use range, deliberately protected or blocked
_V4_MAPPED_V6_NET = ipaddress.ip_network("::ffff:0.0.0.0/96")

try:
    import grp
except ImportError:  # pragma: no cover
    grp = None  # type: ignore[assignment]

LOGGER = logging.getLogger("karamazov-enforcer")


def _atomic_write_text(path: Path, text: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".state.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# A long list takes far longer than one ban: 50000 networks need several seconds on a slow router.
COMMAND_TIMEOUT_SEC = 5
LIST_TIMEOUT_SEC = 120


def command_timeout(argv: list[str]) -> int:
    """Seconds a firewall command may take: more for loading a list or reading all connections."""
    return LIST_TIMEOUT_SEC if {"-f", "-L", "-ss"} & set(argv[1:]) and "-D" not in argv else COMMAND_TIMEOUT_SEC


def default_cmd_runner(argv: list[str]) -> subprocess.CompletedProcess[str]:
    """Execute a validated command list without shell interpolation."""
    return subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=command_timeout(argv),
        check=False,
    )


def _open_store(sub: str) -> int:
    """Open a folder of the file store without following a link at either step."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    top = os.open(FILESTORE_DIR, flags)
    try:
        return os.open(sub, flags, dir_fd=top)
    finally:
        os.close(top)


def stored_names_ok(sha256: Any, names: Any) -> bool:
    """A stored file ("") or its records (".<seconds>.<id>.json"). Nothing else can be named."""
    return (isinstance(sha256, str) and _SHA256_RE.match(sha256) is not None
            and isinstance(names, list) and 0 < len(names) <= MAX_NAMES_PER_REMOVAL
            and all(isinstance(n, str) and _STORED_SUFFIX_RE.match(n) for n in names))


def drop_stored(sha256: Any, names: Any) -> dict[str, Any]:
    """Delete a stored file or its records."""
    if not stored_names_ok(sha256, names):
        return {"ok": False, "status": "invalid_name"}
    dropped = 0
    try:
        folder = _open_store(sha256[:2])
        try:
            for name in names:
                try:
                    os.unlink(sha256 + name, dir_fd=folder)
                    dropped += 1
                except FileNotFoundError:
                    pass
        finally:
            os.close(folder)
    except FileNotFoundError:
        pass
    except OSError as exc:
        return {"ok": False, "status": "store_error", "error": str(exc)}
    return {"ok": True, "status": "dropped", "count": dropped}


def drop_unfinished(now: float | None = None) -> dict[str, Any]:
    """Delete what a crash of Suricata left in the store's tmp/ hours ago."""
    limit = (time.time() if now is None else now) - UNFINISHED_KEEP_SEC
    dropped = 0
    try:
        folder = _open_store("tmp")
        try:
            for name in os.listdir(folder):
                try:
                    st = os.stat(name, dir_fd=folder, follow_symlinks=False)
                    if not stat.S_ISDIR(st.st_mode) and st.st_mtime < limit:
                        os.unlink(name, dir_fd=folder)
                        dropped += 1
                except FileNotFoundError:  # Suricata finished it just now
                    pass
        finally:
            os.close(folder)
    except OSError as exc:
        return {"ok": False, "status": "store_error", "error": str(exc)}
    return {"ok": True, "status": "dropped", "count": dropped}


def load_protected_nets(
    path: str | os.PathLike[str] = DEFAULT_PROTECTED_NETS_PATH,
) -> frozenset[IPNetwork]:
    """Load immutable site-specific protected CIDRs from configuration file."""
    conf_path = Path(path)
    if not conf_path.is_file():
        LOGGER.warning("Protected nets file not found: %s", conf_path)
        return frozenset()

    loaded: list[IPNetwork] = []
    with conf_path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped:
                continue
            if not TARGET_ALLOWLIST_RE.match(stripped):
                raise ValueError(
                    f"Invalid protected network token at {conf_path}:{line_no}: {stripped!r}"
                )
            loaded.append(ipaddress.ip_network(stripped, strict=False))
    return frozenset(loaded)


def _setting_is(path: str | os.PathLike[str] | None, name: str, value: Any) -> bool:
    """Whether the settings of the behaviour engine say so now. Without a file to ask, yes."""
    if path is None:
        return True
    try:
        found = json.loads(Path(path).read_text(encoding="utf-8")).get(name)
    except (OSError, ValueError, AttributeError, RecursionError):
        return False
    return type(found) is type(value) and found == value


def may_ban_inside(path: str | os.PathLike[str] | None) -> bool:
    """Whether the user allowed automatic bans of devices of their own. The services say so too, but they read hostile data."""
    return _setting_is(path, "allow_internal_ban", True)


def peer_is_root(conn: socket.socket) -> bool:
    """Who opened the connection, as the kernel tells it. True as well where it cannot tell."""
    try:
        if hasattr(socket, "SO_PEERCRED"):  # Linux: pid, uid, gid
            return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] == 0
        # FreeBSD: struct xucred begins with a version and the uid; LOCAL_PEERCRED is 1 at level 0.
        return struct.unpack_from("2I", conn.getsockopt(0, 1, 256))[1] == 0
    except (OSError, struct.error):
        return True


def load_own_nets(path: str | os.PathLike[str] = DEFAULT_ZONES_PATH) -> frozenset[IPNetwork]:
    """Networks of the configured zones and the other networks behind the router. Devices in them can have public
    addresses and still are not strangers."""
    own: set[IPNetwork] = set()
    try:
        cfg = json.loads(Path(path).read_text(encoding="utf-8"))
        zones = cfg.get("zones")
        for zone in [{"networks": cfg.get("own_networks")}, *(zones if isinstance(zones, list) else [])]:
            for raw in zone.get("networks") or []:
                try:
                    net = ipaddress.ip_network(str(raw).strip(), strict=False)
                except ValueError:  # one bad entry must not cost the others their protection
                    continue
                if net.prefixlen >= (8 if net.version == 4 else 16):  # wider means "everything", not a network of one's own
                    own.add(net)
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError, TypeError, RecursionError) as exc:
        LOGGER.warning("Zone networks not read from %s: %s", path, exc)
    return frozenset(own)


def validate_target_network(raw_target: Any) -> IPNetwork:
    """Strictly validate an IP/CIDR string and enforce minimum prefix bounds."""
    if not isinstance(raw_target, str):
        raise ValueError("Target must be a string")
    if not TARGET_ALLOWLIST_RE.match(raw_target):
        raise ValueError("Target contains disallowed characters or length")

    net = ipaddress.ip_network(raw_target, strict=False)
    if net.version == 4 and net.prefixlen < 24:
        raise ValueError(f"IPv4 prefix /{net.prefixlen} is too broad (minimum /24)")
    if net.version == 6 and net.prefixlen < 64:
        raise ValueError(f"IPv6 prefix /{net.prefixlen} is too broad (minimum /64)")
    return net


def sanitize_reason(reason: Any, default: str = DEFAULT_REASON) -> str:
    """Sanitize a ban reason string to strict safe characters without leading dashes."""
    safe_default = default if (isinstance(default, str) and default and not default.startswith("-")) else DEFAULT_REASON
    if not isinstance(reason, str) or not reason:
        return safe_default
    cleaned = REASON_UNSAFE_RE.sub("_", reason).lstrip("-")[:64].lstrip("-")
    if not cleaned or not REASON_ALLOWLIST_RE.match(cleaned):
        return safe_default
    return cleaned


def clamp_ttl(raw_ttl: Any) -> int:
    """Parse and clamp a ban TTL to [MIN_TTL_SEC, MAX_TTL_SEC]."""
    if raw_ttl is None:
        return DEFAULT_TTL_SEC
    if isinstance(raw_ttl, bool) or not isinstance(raw_ttl, (int, float)):
        raise ValueError("TTL must be numeric")
    if isinstance(raw_ttl, float) and not math.isfinite(raw_ttl):
        raise ValueError("TTL must be finite")
    ttl_int = int(raw_ttl)
    return max(MIN_TTL_SEC, min(MAX_TTL_SEC, ttl_int))


def _extract_v4_mapped(net: IPNetwork) -> ipaddress.IPv4Network | None:
    if net.version != 6 or not net.overlaps(_V4_MAPPED_V6_NET):
        return None
    if net.prefixlen < 96:
        return None
    mapped_addr = net.network_address.ipv4_mapped
    if mapped_addr is None:
        return None
    return ipaddress.IPv4Network((mapped_addr, net.prefixlen - 96), strict=False)


def classify_target_block(
    net: IPNetwork,
    allow_internal: bool = False,
    site_protected_nets: frozenset[IPNetwork] = frozenset(),
    own_nets: frozenset[IPNetwork] = frozenset(),
) -> str | None:
    """Return block reason ('blocked_protected' or 'blocked_internal_default') or None."""
    protected = IMMUTABLE_BASE_PROTECTED_NETS | PUBLIC_RESOLVER_NETS | site_protected_nets
    mapped_v4 = _extract_v4_mapped(net)

    if net.version == 6 and net.overlaps(_V4_MAPPED_V6_NET) and net.prefixlen < 120:
        return "blocked_protected"

    for p in protected:
        if p.version == net.version and net.overlaps(p):
            return "blocked_protected"
        if mapped_v4 is not None and p.version == 4 and mapped_v4.overlaps(p):
            return "blocked_protected"

    if not allow_internal:
        candidates: list[IPNetwork] = [net]
        if mapped_v4 is not None:
            candidates.append(mapped_v4)
        for cand in candidates:
            if any(own.version == cand.version and cand.overlaps(own) for own in own_nets):
                return "blocked_internal_default"
            is_doc = any(cand.overlaps(doc) for doc in _DOC_TEST_NETS)
            if not is_doc and (
                cand.is_private
                or not cand.is_global
                or (cand.version == 4 and cand.overlaps(_INTERNAL_CGNAT_NET))
                or cand.is_link_local
                or cand.is_loopback
                or cand.is_reserved
                or cand.is_multicast
                or cand.is_unspecified
            ):
                return "blocked_internal_default"

    return None


def is_protected_target(
    net: IPNetwork,
    allow_internal: bool = False,
    site_protected_nets: frozenset[IPNetwork] = frozenset(),
    own_nets: frozenset[IPNetwork] = frozenset(),
) -> bool:
    """Return True if target network is protected by anti-lockout or default internal guard."""
    return (
        classify_target_block(
            net,
            allow_internal=allow_internal,
            site_protected_nets=site_protected_nets,
            own_nets=own_nets,
        )
        is not None
    )


def _format_kill_target(net: IPNetwork) -> tuple[str, bool]:
    """Return (host_or_cidr, is_single_host) for pfctl -k and cscli flags."""
    is_single_host = (net.version == 4 and net.prefixlen == 32) or (
        net.version == 6 and net.prefixlen == 128
    )
    if is_single_host:
        return str(net.network_address), True
    return str(net), False


def kill_state_commands(net: IPNetwork) -> list[list[str]]:
    """pfctl commands that drop every state to or from the target, in both directions.

    "pfctl -k X" alone only matches states whose source is X, so a connection an internal host
    opened to a banned C2 server would survive the ban. The second form matches destination X.
    """
    target, _ = _format_kill_target(net)
    any_net = "0.0.0.0/0" if net.version == 4 else "::/0"
    return [["pfctl", "-k", target], ["pfctl", "-k", any_net, "-k", target]]


def crowdsec_command(net: IPNetwork, ttl: int, reason: str) -> list[str]:
    target, is_single_host = _format_kill_target(net)
    return ["cscli", "decisions", "add", "--ip" if is_single_host else "--range", target,
            "--duration", f"{ttl}s", "--type", "ban", "--reason", reason]


class PfBackend:
    """FreeBSD pf tables (OPNsense)."""

    name = "pf"
    overlapping_bans = True  # a table may hold a network and an address inside it
    # A failed state kill rolls the ban back: pfctl -k only fails when pf itself is broken.
    kill_best_effort = False

    def __init__(self, pf_anchor: str = KARAMAZOV_PF_ANCHOR, ban_table: str = KARAMAZOV_BAN_TABLE) -> None:
        if pf_anchor and not _PF_IDENT_RE.match(pf_anchor):
            raise ValueError(f"Invalid pf_anchor: {pf_anchor!r}")
        if not _PF_IDENT_RE.match(ban_table):
            raise ValueError(f"Invalid ban_table: {ban_table!r}")
        self.pf_anchor = pf_anchor
        self.ban_table = ban_table
        self._tables = {"ban": ban_table, "feed": KARAMAZOV_FEED_BAN_TABLE, "custom": KARAMAZOV_CUSTOM_BAN_TABLE}

    def _table_cmd(self, subcmd: str, target: str) -> list[str]:
        if self.pf_anchor:
            return ["pfctl", "-a", self.pf_anchor, "-t", self.ban_table, "-T", subcmd, target]
        return ["pfctl", "-t", self.ban_table, "-T", subcmd, target]

    def add_cmds(self, target: str) -> list[list[str]]:
        return [self._table_cmd("add", target)]

    def delete_cmds(self, target: str) -> list[list[str]]:
        return [self._table_cmd("delete", target)]

    def kill_cmds(self, net: IPNetwork) -> list[list[str]]:
        return kill_state_commands(net)

    def replace_cmds(self, kind: str, path: str) -> list[list[str]]:
        argv = ["pfctl", "-t", self._tables[kind], "-T", "replace", "-f", path]
        if self.pf_anchor:
            argv[1:1] = ["-a", self.pf_anchor]
        return [argv]

    def list_state_cmds(self) -> list[list[str]]:
        return [["pfctl", "-ss"]]


NFT_TABLE = "karamazov"
NFT_SETS = {"ban": ("ban4", "ban6"), "feed": ("feed4", "feed6"), "custom": ("custom4", "custom6")}
# Single feed addresses go into hash sets: loading 50000 of them needs about a quarter of the
# memory of an interval set, and nft does not read them back when it bans an address.
NFT_HOST_SETS = {"feed": ("feedip4", "feedip6")}
NFT_CHUNK = 1000
# nft needs about 30 MB for a list of 60000 entries in one transaction, 13 MB in parts of this many
# chunks. Shorter lists (every list of bans) still change in one step.
NFT_CHUNKS_PER_PART = 8
# After a list changes, open connections to at most this many listed addresses are cut.
MAX_SWEEP_KILLS = 512
# Nearly every line of a feed is one IPv4 address: this test costs a tenth of ipaddress.
_IPV4_RE = re.compile(r"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?!\Z)|\Z)){4}")
_STATE_ADDR_RE = re.compile(r"[0-9a-fA-F:.]{3,45}")


def list_lines(path: str) -> Iterator[str]:
    """The entries of a list file, one at a time: these files can hold 100000 lines."""
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            text = line.strip()
            if text and not text.startswith("#"):
                yield text


def listed_addresses(addresses: Iterable[IPAddress], entries: Iterable[str]) -> set[IPAddress]:
    """Which of these addresses lie in one of the listed networks.

    Only the addresses are kept in memory, never the list. Entries carry no spaces around them.
    """
    by_version: dict[int, dict[int, IPAddress]] = {4: {}, 6: {}}
    for addr in addresses:
        by_version[addr.version][int(addr)] = addr
    values = {version: sorted(known) for version, known in by_version.items()}
    by_text = {str(addr): addr for addr in by_version[4].values()}
    found: set[IPAddress] = set()
    for raw in entries:
        if raw in by_text:
            found.add(by_text[raw])
            continue
        if "/" not in raw and ":" not in raw:
            continue  # one IPv4 address that nobody talks to
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError:
            continue
        known = values[net.version]
        first = int(net.network_address)
        last = first + net.num_addresses - 1
        i = bisect_left(known, first)
        while i < len(known) and known[i] <= last:
            found.add(by_version[net.version][known[i]])
            i += 1
    return found


def widest(nets: Iterable[IPNetwork]) -> Iterator[IPNetwork]:
    """The networks that lie in no other one of them."""
    last = None
    for net in sorted(nets, key=lambda n: (n.version, int(n.network_address), n.prefixlen)):
        if last is None or last.version != net.version or not net.subnet_of(last):
            last = net
            yield net


class NftBackend:
    """nftables sets in a table of Karamazov's own (OpenWrt firewall4).

    The table "inet karamazov" hooks in before firewall4 (priority -100), so its drops win and a
    firewall4 reload never flushes it. The enforcer still tracks expiry itself, as with pf.
    """

    name = "nft"
    overlapping_bans = False
    # conntrack may be missing, or report "0 entries deleted" as an error; the ban itself holds.
    kill_best_effort = True

    def __init__(self, table: str = NFT_TABLE, nft_bin: str = "nft", conntrack_bin: str = "conntrack") -> None:
        if not _PF_IDENT_RE.match(table):
            raise ValueError(f"Invalid nft table: {table!r}")
        self.table = table
        self.nft_bin = nft_bin
        self.conntrack_bin = conntrack_bin

    def _set_for(self, kind: str, net: IPNetwork) -> str:
        v4, v6 = NFT_SETS[kind]
        return v4 if net.version == 4 else v6

    def add_cmds(self, target: str) -> list[list[str]]:
        net = ipaddress.ip_network(target, strict=False)
        return [[self.nft_bin, f"add element inet {self.table} {self._set_for('ban', net)} {{ {net} }}"]]

    def delete_cmds(self, target: str) -> list[list[str]]:
        net = ipaddress.ip_network(target, strict=False)
        elem = f"inet {self.table} {self._set_for('ban', net)} {{ {net} }}"
        # Add-then-delete in one transaction never fails on an element that is already gone,
        # so an expired ban cannot get stuck in the enforcer's state.
        return [[self.nft_bin, f"add element {elem}; delete element {elem}"]]

    def kill_cmds(self, net: IPNetwork) -> list[list[str]]:
        family = "ipv4" if net.version == 4 else "ipv6"
        addr = str(net.network_address)
        mask = str(net.netmask)
        cmds = []
        for addr_flag, mask_flag in (("-s", "--mask-src"), ("-d", "--mask-dst")):
            argv = [self.conntrack_bin, "-D", "-f", family, addr_flag, addr]
            if net.num_addresses > 1:
                argv += [mask_flag, mask]
            cmds.append(argv)
        return cmds

    def render_parts(self, kind: str, entries: Iterable[str]) -> Iterator[str]:
        """nft scripts that empty the sets of a kind and load the given entries, to run in order.

        Up to NFT_CHUNKS_PER_PART chunks fit in the first script, which replaces the list in one
        step. A longer list is empty for the moment between the first script and the last.
        """
        v4_set, v6_set = NFT_SETS[kind]
        hosts = NFT_HOST_SETS.get(kind)
        waiting: dict[str, list[str]] = {name: [] for name in (v4_set, v6_set, *(hosts or ()))}
        lines = [f"flush set inet {self.table} {name}" for name in waiting]
        chunks = 0

        def add(name: str) -> None:
            lines.append(f"add element inet {self.table} {name} {{ {', '.join(waiting[name])} }}")
            waiting[name].clear()

        for raw in entries:
            if hosts and _IPV4_RE.fullmatch(raw):
                name, text = hosts[0], raw
            else:
                try:
                    net = ipaddress.ip_network(raw.strip(), strict=False)
                except ValueError:
                    continue
                if hosts and net.prefixlen == net.max_prefixlen:
                    name, text = hosts[net.version == 6], str(net.network_address)
                else:
                    name, text = (v4_set if net.version == 4 else v6_set), str(net)
            waiting[name].append(text)
            if len(waiting[name]) >= NFT_CHUNK:
                add(name)
                chunks += 1
                if chunks % NFT_CHUNKS_PER_PART == 0:
                    yield "\n".join(lines) + "\n"
                    lines.clear()
        for name, nets in waiting.items():
            if nets:
                add(name)
        if lines:
            yield "\n".join(lines) + "\n"

    def replace_cmds(self, kind: str, path: str) -> list[list[str]]:
        return [[self.nft_bin, "-f", path]]

    def list_state_cmds(self) -> list[list[str]]:
        return [[self.conntrack_bin, "-L", "-f", family] for family in ("ipv4", "ipv6")]


def permitted_command(argv: list[str], backend: PfBackend, site_protected_nets: frozenset[IPNetwork]) -> bool:
    """What the root helper runs: exactly the commands that the enforcer makes, and no ban of a protected address."""
    if argv in backend.list_state_cmds():
        return True
    if argv in backend.replace_cmds("feed", FEED_BLOCKLIST_PATH) + backend.replace_cmds("custom", CUSTOM_BLOCKLIST_PATH):
        return True
    crowdsec = len(argv) == 11 and argv[0] == "cscli"
    try:
        net = validate_target_network(argv[4 if crowdsec else -1])
    except (IndexError, ValueError):
        return False
    if argv in backend.delete_cmds(str(net)):
        return True
    if classify_target_block(net, allow_internal=True, site_protected_nets=site_protected_nets | own_networks()) is not None:
        return False
    if crowdsec:
        ttl, reason = argv[6][:-1], argv[10]
        return (re.fullmatch(r"[0-9]{1,7}", ttl) is not None and MIN_TTL_SEC <= int(ttl) <= MAX_TTL_SEC
                and sanitize_reason(reason) == reason and argv == crowdsec_command(net, int(ttl), reason))
    return argv in backend.add_cmds(str(net)) + backend.kill_cmds(net)


def root_works(backend: PfBackend, site_protected_nets: frozenset[IPNetwork], state_path: Path) -> dict[bytes, Any]:
    """The five things that the root helper does for the enforcer, each checked again there."""
    from root_helper import REFUSED, run_streamed  # noqa: PLC0415

    # What the ban table holds. pf has one limit for the entries of all tables, so a table without end would
    # keep the firewall's own ones from loading.
    in_table: set[str] = set()
    count = threading.Lock()

    def command(payload: bytes, send: Callable[[bytes], None]) -> tuple[int, str]:
        argv = payload.decode("ascii").split("\0")
        if not permitted_command(argv, backend, site_protected_nets):
            return REFUSED, "not a command of the enforcer"
        target = argv[-1]
        if argv in backend.add_cmds(target):
            with count:
                if target not in in_table and len(in_table) >= MAX_ACTIVE_BANS + BANS_BEFORE_EVICTION:
                    return REFUSED, "too many addresses"
                in_table.add(target)
        code, error = run_streamed(argv, command_timeout(argv), send)
        if code == 0 and argv in backend.delete_cmds(target):
            with count:
                in_table.discard(target)
        return code, error

    def bans(payload: bytes, send: Callable[[bytes], None]) -> tuple[int, str]:
        targets = payload.decode("ascii").split()
        if len(targets) > MAX_ACTIVE_BANS:
            return REFUSED, "too many addresses"
        clean, own = set(), own_networks()
        for target in targets:
            net = validate_target_network(target)
            if classify_target_block(net, allow_internal=True, site_protected_nets=site_protected_nets) is not None:
                return REFUSED, f"{net} is protected"
            if any(net.version == mine.version and net.overlaps(mine) for mine in own):
                continue  # given to this machine a moment ago; the other bans still count
            clean.add(str(net))  # what was checked, and not what was sent, is what pfctl reads
        with list_file(clean, state_path.parent) as path, count:
            argv = backend.replace_cmds("ban", path)[0]
            code, error = run_streamed(argv, command_timeout(argv), send)
            if code == 0:
                in_table.clear()
                in_table.update(clean)
            return code, error

    def save(payload: bytes, _send: Callable[[bytes], None]) -> tuple[int, str]:
        _atomic_write_text(state_path, payload.decode("ascii"), 0o600)
        return 0, ""

    def stored(payload: bytes, send: Callable[[bytes], None]) -> tuple[int, str]:
        sha256, *names = payload.decode("ascii").split("\0")
        send(json.dumps(drop_stored(sha256, names)).encode())
        return 0, ""

    def unfinished(_payload: bytes, send: Callable[[bytes], None]) -> tuple[int, str]:
        send(json.dumps(drop_unfinished()).encode())
        return 0, ""

    return {b"c": (1024, command), b"b": (MAX_ACTIVE_BANS * 50, bans), b"s": (MAX_STATE_BYTES, save),
            b"f": (2048, stored), b"u": (0, unfinished)}


@contextlib.contextmanager
def list_file(targets: Iterable[str], folder: Path) -> Iterator[str]:
    """A list of addresses in a file of root's, for as long as pfctl or nft reads it."""
    folder.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".restore.", dir=str(folder))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("".join(f"{t}\n" for t in targets))
        yield tmp
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def read_state_file(path: Path) -> bytes:
    """The saved bans as bytes, or nothing. Root reads them; they are taken apart after it gave up root."""
    try:
        # Other services can add files to the folder, so neither follow a link nor wait for a pipe.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(MAX_STATE_BYTES + 1) if stat.S_ISREG(os.fstat(fd).st_mode) else b""
    except FileNotFoundError:
        return b""
    except OSError as exc:
        LOGGER.error("Unreadable enforcer state %s (%s); starting empty", path, exc)
        return b""
    if len(raw) > MAX_STATE_BYTES:
        LOGGER.error("Enforcer state %s is too large; starting empty", path)
        return b""
    return raw


def detect_backend() -> str:
    """pf on FreeBSD/OPNsense, nft where pfctl is absent and nft exists (OpenWrt)."""
    forced = (os.environ.get("KARAMAZOV_FIREWALL") or "").strip().lower()
    if forced in ("pf", "nft"):
        return forced
    import shutil  # noqa: PLC0415

    if shutil.which("pfctl"):
        return "pf"
    if shutil.which("nft"):
        return "nft"
    return "pf"


def shared_group() -> int | None:
    """The group of the services, which may use the socket."""
    if grp is None:
        return None
    try:
        return grp.getgrnam(os.environ.get("KARAMAZOV_GROUP") or "_karamazov").gr_gid
    except KeyError:
        return None


def bind_socket(path: Path) -> socket.socket:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(path):
        try:
            path.unlink()
        except OSError:  # a folder of that name, which would keep the enforcer from starting
            path.rename(path.with_name(f".{path.name}.{time.time_ns()}"))
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        # Made with 0660 from the start: the group of the services may connect, others never.
        before = os.umask(0o117)
        try:
            srv.bind(str(path))
        finally:
            os.umask(before)
        try:
            gid = shared_group()
            if gid is None:
                raise PermissionError("no group for the services")
            os.chown(path, -1, gid)
        except OSError:
            os.chmod(path, 0o600)
    except BaseException:
        srv.close()
        raise
    return srv


class KaramazovEnforcer:
    """Privilege-separated firewall state and table enforcer."""

    _root: Any = None  # the pipe to the root helper, once this process has given up root

    def __init__(
        self,
        protected_nets_path: str | os.PathLike[str] = DEFAULT_PROTECTED_NETS_PATH,
        cmd_runner: CmdRunner | None = None,
        time_fn: Callable[[], float] = time.time,
        max_active_bans: int = MAX_ACTIVE_BANS,
        pf_anchor: str = KARAMAZOV_PF_ANCHOR,
        ban_table: str = KARAMAZOV_BAN_TABLE,
        state_path: str | os.PathLike[str] | None = None,
        backend: PfBackend | NftBackend | None = None,
        zones_path: str | os.PathLike[str] | None = None,
    ) -> None:
        if max_active_bans < 1:
            raise ValueError("max_active_bans must be >= 1")
        self._backend = backend if backend is not None else PfBackend(pf_anchor, ban_table)
        self._site_protected_nets: frozenset[IPNetwork] = load_protected_nets(protected_nets_path)
        self._own_nets = load_own_nets(zones_path) if zones_path is not None else frozenset()
        self._zones_path = zones_path
        self._protected_nets: frozenset[IPNetwork] = (
            IMMUTABLE_BASE_PROTECTED_NETS | PUBLIC_RESOLVER_NETS | self._site_protected_nets
        )
        self._cmd_runner: CmdRunner = cmd_runner or default_cmd_runner
        self._time_fn = time_fn
        self.max_active_bans = max_active_bans
        self.pf_anchor = pf_anchor
        self.ban_table = ban_table
        self._lock = threading.Lock()
        self._active_bans: dict[str, dict[str, Any]] = {}
        self._restored: set[str] = set()  # from before the last start
        self._clock_offset: float | None = None
        self._offenders: dict[str, dict[str, float]] = {}
        self.state_path: Path | None = Path(state_path) if state_path is not None else None
        self._dirty = False
        self._last_save = 0.0
        self._saved: bytes | None = None
        self._next_own_check = 0.0

    def split(self, user: Any, shared_gid: int, listener: socket.socket) -> None:
        """Leave the firewall commands to a small helper that stays root, and give up root here."""
        import root_helper  # noqa: PLC0415

        assert isinstance(self._backend, PfBackend) and self.state_path is not None
        self._saved = read_state_file(self.state_path)
        works = root_works(self._backend, self._site_protected_nets, self.state_path)
        self._root = root_helper.start(works, also_close=(listener,))
        self._cmd_runner = self._ask_root
        root_helper.give_up_root(user, shared_gid)

    def _ask_root(self, argv: list[str]) -> subprocess.CompletedProcess[str]:
        code, out, error = self._root.ask(b"c", "\0".join(argv).encode("ascii"), command_timeout(argv) > COMMAND_TIMEOUT_SEC)
        return subprocess.CompletedProcess(argv, code, out.decode("utf-8", "replace"), error)

    @property
    def backend_name(self) -> str:
        return self._backend.name

    @property
    def _fail_status(self) -> str:
        return "pfctl_failed" if self._backend.name == "pf" else "nft_failed"

    def _run_all(self, cmds: list[list[str]]) -> tuple[bool, str]:
        for argv in cmds:
            ok, err = self._run_cmd(argv)
            if not ok:
                return False, err
        return True, ""

    # The nftables sets refuse a network and an address inside it at the same time. Then only the wider one is in
    # the set, and what lies inside comes back when the wider one goes. _active_bans always has all of them.

    def _wider_ban(self, net: IPNetwork) -> str:
        """The banned network around this one, or ""."""
        around = (str(net.supernet(new_prefix=length)) for length in range(24 if net.version == 4 else 64, net.prefixlen))
        return next((n for n in around if n in self._active_bans), "")

    def _bans_inside(self, net: IPNetwork) -> list[str]:
        """The widest of the bans inside a network."""
        if net.num_addresses == 1:
            return []
        inside = [n for n in map(ipaddress.ip_network, self._active_bans)
                  if n.version == net.version and n != net and n.subnet_of(net)]
        return [str(n) for n in widest(inside)]

    def _add_target(self, target: str) -> tuple[bool, str]:
        net = ipaddress.ip_network(target)
        if self._backend.overlapping_bans:
            return self._run_all(self._backend.add_cmds(target))
        if self._wider_ban(net):
            return True, ""
        # Banned already: it is in the set, and what lies inside is not.
        inside = [] if target in self._active_bans else self._bans_inside(net)
        for other in inside:
            ok, err = self._run_all(self._backend.delete_cmds(other))
            if not ok:
                break
        else:
            ok, err = self._run_all(self._backend.add_cmds(target))
        if not ok:
            for other in inside:
                self._run_all(self._backend.add_cmds(other))
        return ok, err

    def _delete_target(self, target: str) -> tuple[bool, str]:
        net = ipaddress.ip_network(target)
        if self._backend.overlapping_bans:
            return self._run_all(self._backend.delete_cmds(target))
        if self._wider_ban(net):
            return True, ""
        ok, err = self._run_all(self._backend.delete_cmds(target))
        for other in self._bans_inside(net) if ok else ():
            back, why = self._run_all(self._backend.add_cmds(other))
            if not back:
                LOGGER.error("Could not put back the ban of %s: %s", other, why)
        return ok, err

    def _kill_states(self, net: IPNetwork) -> tuple[bool, str]:
        for argv in self._backend.kill_cmds(net):
            ok, err = self._run_cmd(argv)
            if not ok:
                if self._backend.kill_best_effort:
                    LOGGER.info("State kill for %s skipped: %s", net, err)
                    continue
                return False, err
        return True, ""

    def _load_nft_script(self, kind: str, script: str) -> tuple[bool, str]:
        fd, tmp = tempfile.mkstemp(prefix=".nft.", suffix=".nft")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(script)
            return self._run_all(self._backend.replace_cmds(kind, tmp))
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def _replace_from_file(self, kind: str, path: str) -> tuple[bool, str]:
        if isinstance(self._backend, NftBackend):
            entries: Iterable[str] = list_lines(path) if os.path.exists(path) else ()
            errors: list[str] = []
            try:
                for script in self._backend.render_parts(kind, entries):
                    # After a part that nft refuses, the others still count: more of the list is
                    # better than less.
                    ok, err = self._load_nft_script(kind, script)
                    if not ok:
                        errors.append(err)
            except (OSError, UnicodeDecodeError) as exc:
                errors.append(str(exc))
            return not errors, "; ".join(errors)[:500]
        return self._run_all(self._backend.replace_cmds(kind, path))

    @property
    def protected_nets(self) -> frozenset[IPNetwork]:
        """Immutable snapshot of base and site protected networks."""
        return self._protected_nets

    def _never_ban(self) -> frozenset[IPNetwork]:
        """The site's protected networks and the addresses this machine holds at the moment."""
        return self._site_protected_nets | own_networks()

    def lift_own(self) -> list[str]:
        """End the bans of an address that has become the machine's own since: the provider gave it out again."""
        now = time.monotonic()
        if not self._active_bans or now < self._next_own_check:
            return []
        self._next_own_check = now + OWN_CHECK_INTERVAL_SEC
        own = [str(net.supernet(new_prefix=length)) for net in own_networks()
               for length in range(24 if net.version == 4 else 64, net.prefixlen + 1)]
        lifted = [target for target in own if target in self._active_bans and self.unban(target)["ok"]]
        if lifted:
            LOGGER.warning("No longer banned, because it is now an address of this machine: %s", ", ".join(lifted))
        return lifted

    def is_protected_target(self, net: IPNetwork, allow_internal: bool = False) -> bool:
        """Check whether target is blocked by protected or default internal policy."""
        return is_protected_target(
            net,
            allow_internal=allow_internal,
            site_protected_nets=self._never_ban(), own_nets=self._own_nets,
        )

    def _run_cmd(self, argv: list[str]) -> tuple[bool, str]:
        try:
            proc = self._cmd_runner(argv)
        except Exception as exc:  # noqa: BLE001
            LOGGER.error("Command failed (%s): %s", argv[0] if argv else "", exc)
            return False, str(exc)

        rc = getattr(proc, "returncode", 0)
        if rc != 0:
            stderr = getattr(proc, "stderr", "") or ""
            return False, f"exit {rc}: {stderr.strip()}"
        return True, ""

    def _sweep_expired_locked(self, now: float) -> list[str]:
        expired: list[str] = []
        for target in [t for t, meta in self._active_bans.items() if meta["expires_at"] <= now]:
            ok_del, _ = self._delete_target(target)
            if ok_del:
                self._active_bans.pop(target, None)
                self._dirty = True
                expired.append(target)
        return expired

    def _evict_if_full_locked(self, now: float, root: bool) -> tuple[bool, str]:
        self._sweep_expired_locked(now)

        while len(self._active_bans) >= self.max_active_bans:
            # Only root may lift a ban of root's, so a service cannot push one out with many of its own.
            oldest_target = min((t for t, meta in self._active_bans.items() if root or not meta["by_root"]),
                                key=lambda t: self._active_bans[t]["expires_at"], default=None)
            if oldest_target is None:
                return False, "all of them were made by root"
            ok_del, err_del = self._delete_target(oldest_target)
            if not ok_del:
                return False, err_del
            self._active_bans.pop(oldest_target, None)
            self._dirty = True
        return True, ""

    def _rollback_pf_ban(self, target_str: str) -> None:
        ok_rb, err_rb = self._delete_target(target_str)
        if not ok_rb:
            LOGGER.error("Failed to roll back pf ban for %s: %s", target_str, err_rb)

    def ban(
        self,
        raw_target: Any,
        ttl: Any = DEFAULT_TTL_SEC,
        reason: Any = DEFAULT_REASON,
        allow_internal: bool = False,
        crowdsec_sync: bool = False,
        now: float | None = None,
        escalate: bool = False,
        root: bool = True,
    ) -> dict[str, Any]:
        """Validate target and add to pf karamazov_ban table + kill existing states.

        With escalate, a target that comes back after an earlier ban (within OFFENCE_WINDOW_SEC)
        gets a longer one. A repeat request while the target is still banned is not a new offence;
        it only extends the ban if the new end is later.
        """
        try:
            net = validate_target_network(raw_target)
        except ValueError as exc:
            return {"ok": False, "status": "invalid_target", "error": str(exc)}

        block_reason = classify_target_block(
            net,
            allow_internal=bool(allow_internal),
            site_protected_nets=self._never_ban(), own_nets=self._own_nets,
        )
        if block_reason is not None:
            LOGGER.warning("Rejected ban target %s (%s)", net, block_reason)
            return {"ok": False, "status": block_reason, "target": str(net)}

        try:
            clamped_ttl = clamp_ttl(ttl)
        except ValueError as exc:
            return {"ok": False, "status": "invalid_ttl", "error": str(exc)}

        clean_reason = sanitize_reason(reason)
        target_str = str(net)
        ts = self._time_fn() if now is None else float(now)

        with self._lock:
            self._sweep_expired_locked(ts)

            already_banned = target_str in self._active_bans
            repeat = self._level_locked(target_str, ts) if escalate else 0
            if escalate and not already_banned:
                repeat = self._next_level_locked(target_str, ts)
                clamped_ttl = min(MAX_TTL_SEC, clamped_ttl * (ESCALATION_FACTOR ** repeat))

            # A failure below undoes this call only: an earlier ban of the same address stays.
            ok_add, err_add = self._add_target(target_str)
            if not ok_add:
                return {"ok": False, "status": "command_failed", "error": err_add}

            ok_kill, err_kill = self._kill_states(net)
            if not ok_kill:
                if not already_banned:
                    self._rollback_pf_ban(target_str)
                return {"ok": False, "status": "command_failed", "error": err_kill}

            crowdsec = {}
            if crowdsec_sync:  # telling others is an extra: the ban here holds without it
                ok_cs, err_cs = self._run_cmd(crowdsec_command(net, clamped_ttl, clean_reason))
                if not ok_cs:
                    LOGGER.warning("CrowdSec was not told about %s: %s", target_str, err_cs)
                crowdsec = {"crowdsec": "told" if ok_cs else "failed"}

            if target_str not in self._active_bans and len(self._active_bans) >= self.max_active_bans:
                ok_evict, err_evict = self._evict_if_full_locked(ts, root)
                if not ok_evict:
                    if not already_banned:
                        self._rollback_pf_ban(target_str)
                    return {"ok": False, "status": "ban_table_full", "error": err_evict}
                if not self._backend.overlapping_bans:  # the one that went may have been the wider one
                    self._add_target(target_str)

            expires_at = ts + clamped_ttl
            previous = self._active_bans.get(target_str)
            if previous is not None and previous["expires_at"] > expires_at:
                expires_at = previous["expires_at"]
                clamped_ttl = int(expires_at - ts)
            else:
                # Its end was reckoned from the clock of now, so it moves with it like that of any new ban.
                self._restored.discard(target_str)
            self._active_bans[target_str] = {
                "target": target_str,
                "ttl": clamped_ttl,
                "reason": clean_reason,
                "banned_at": ts,
                "expires_at": expires_at,
                "allow_internal": bool(allow_internal),
                "repeat": repeat,
                "by_root": root or previous is not None and previous["by_root"],
            }
            if escalate:
                self._record_offence_locked(target_str, repeat, expires_at)
            self._dirty = True

        return {
            "ok": True,
            "status": "banned",
            "target": target_str,
            "ttl": clamped_ttl,
            "reason": clean_reason,
            "expires_at": expires_at,
            "repeat": repeat,
            **crowdsec,
        }

    def _level_locked(self, target: str, now: float) -> int:
        rec = self._offenders.get(target)
        if rec is None or now - rec["last_end"] > OFFENCE_WINDOW_SEC:
            return 0
        return int(rec["level"])

    def _next_level_locked(self, target: str, now: float) -> int:
        rec = self._offenders.get(target)
        if rec is None or now - rec["last_end"] > OFFENCE_WINDOW_SEC:
            return 0
        return min(int(rec["level"]) + 1, MAX_ESCALATION_STEPS)

    def _record_offence_locked(self, target: str, level: int, ban_end: float) -> None:
        self._offenders.pop(target, None)
        self._offenders[target] = {"level": float(level), "last_end": float(ban_end)}
        while len(self._offenders) > MAX_OFFENDER_TARGETS:
            # Insertion order: the first key is the target recorded longest ago.
            self._offenders.pop(next(iter(self._offenders)))

    # ---- persistence -------------------------------------------------------------------

    def _state_payload_locked(self, now: float) -> dict[str, Any]:
        cutoff = now - OFFENCE_WINDOW_SEC
        return {
            "schema": STATE_SCHEMA,
            "saved_at": now,
            "bans": [dict(meta) for meta in self._active_bans.values()],
            "offenders": {t: dict(r) for t, r in self._offenders.items() if r["last_end"] > cutoff},
        }

    def flush_state(self, force: bool = False, now: float | None = None) -> bool:
        """Write the state file if it changed (at most every STATE_SAVE_INTERVAL_SEC unless forced)."""
        if self.state_path is None:
            return False
        ts = self._time_fn() if now is None else float(now)
        with self._lock:
            if not self._dirty or (not force and ts - self._last_save < STATE_SAVE_INTERVAL_SEC):
                return False
            payload = self._state_payload_locked(ts)
            self._dirty = False
            self._last_save = ts
        try:
            text = json.dumps(payload, separators=(",", ":"))
            if self._root is None:
                _atomic_write_text(self.state_path, text, 0o600)
            else:
                code, _, error = self._root.ask(b"s", text.encode("ascii"), True)
                if code:
                    raise OSError(error)
        except OSError as exc:
            LOGGER.error("Could not save enforcer state to %s: %s", self.state_path, exc)
            with self._lock:
                self._dirty = True
            return False
        return True

    def _load_state(self) -> dict[str, Any]:
        if self.state_path is None:
            return {}
        raw, self._saved = self._saved, None
        if raw is None:
            raw = read_state_file(self.state_path)
        try:
            data = json.loads(raw) if raw else {}
        except (ValueError, RecursionError) as exc:
            LOGGER.error("Unreadable enforcer state %s (%s); starting empty", self.state_path, exc)
            return {}
        if not isinstance(data, dict) or data.get("schema") != STATE_SCHEMA:
            return {}
        return data

    def restore(self, now: float | None = None) -> dict[str, Any]:
        """Re-apply saved bans after a restart and make the pf table match them exactly.

        Every saved ban is validated again, so an address that has since been added to the
        protected networks is not re-banned. Entries in the pf table that the enforcer does not
        track (left from a crash) are removed by the atomic table replace.
        """
        if self.state_path is None:
            return {"ok": True, "status": "persistence_off"}
        ts = self._time_fn() if now is None else float(now)
        data = self._load_state()
        kept: dict[str, dict[str, Any]] = {}
        dropped_protected, never = 0, self._never_ban()
        for meta in data.get("bans", []) if isinstance(data.get("bans"), list) else []:
            if not isinstance(meta, dict):
                continue
            try:
                net = validate_target_network(meta.get("target"))
                expires_at = float(meta.get("expires_at", 0))
                banned_at = float(meta["banned_at"]) if isinstance(meta.get("banned_at"), (int, float)) else ts
            except (ValueError, TypeError, OverflowError):
                continue
            if not math.isfinite(expires_at) or expires_at <= ts or expires_at > ts + MAX_TTL_SEC:
                continue
            allow_internal = bool(meta.get("allow_internal", False))
            if classify_target_block(net, allow_internal=allow_internal,
                                     site_protected_nets=never, own_nets=self._own_nets) is not None:
                dropped_protected += 1
                continue
            if len(kept) >= self.max_active_bans:
                break
            target = str(net)
            kept[target] = {
                "target": target,
                "ttl": int(expires_at - ts),
                "reason": sanitize_reason(meta.get("reason", DEFAULT_REASON)),
                "banned_at": banned_at if math.isfinite(banned_at) else ts,
                "expires_at": expires_at,
                "allow_internal": allow_internal,
                "repeat": max(0, min(MAX_ESCALATION_STEPS, meta["repeat"])) if isinstance(meta.get("repeat"), int) else 0,
                # Up to 2.7.0 only the reason told who made it.
                "by_root": meta.get("by_root", meta.get("reason") == "manual_ui") is True,
            }

        offenders: dict[str, dict[str, float]] = {}
        raw_off = data.get("offenders") if isinstance(data.get("offenders"), dict) else {}
        for target, rec in raw_off.items():
            try:
                clean = str(validate_target_network(target))
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            level, last_end = rec.get("level"), rec.get("last_end")
            if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (level, last_end)):
                continue
            if not (0 <= level <= MAX_ESCALATION_STEPS) or not (ts - OFFENCE_WINDOW_SEC < last_end <= ts + MAX_TTL_SEC):
                continue
            offenders[clean] = {"level": float(int(level)), "last_end": float(last_end)}
            if len(offenders) >= MAX_OFFENDER_TARGETS:
                break

        # Replace the whole table in one pfctl call: re-adds saved bans after a reboot and
        # drops anything the enforcer no longer tracks.
        entries: Iterable[str] = kept
        if not self._backend.overlapping_bans:
            entries = [str(n) for n in widest(map(ipaddress.ip_network, kept))]
        if self._root is None:
            with list_file(entries, self.state_path.parent) as path:
                ok, err = self._replace_from_file("ban", path)
        else:
            code, _, err = self._root.ask(b"b", "\n".join(entries).encode("ascii"), True)
            ok = code == 0
        if not ok:
            LOGGER.error("Could not restore the ban table: %s", err)
            return {"ok": False, "status": self._fail_status, "error": err}

        with self._lock:
            self._active_bans = kept
            self._restored = {*kept, *offenders}
            self._offenders = dict(sorted(offenders.items(), key=lambda kv: kv[1]["last_end"]))
            self._dirty = True
        self.flush_state(force=True, now=ts)
        LOGGER.info("Restored %d bans (%d dropped as now protected)", len(kept), dropped_protected)
        return {"ok": True, "status": "restored", "bans": len(kept), "dropped_protected": dropped_protected,
                "offenders": len(offenders)}

    def unban(self, raw_target: Any) -> dict[str, Any]:
        """Validate target and delete it from pf karamazov_ban table."""
        try:
            net = validate_target_network(raw_target)
        except ValueError as exc:
            return {"ok": False, "status": "invalid_target", "error": str(exc)}

        target_str = str(net)
        with self._lock:
            ok_del, err_del = self._delete_target(target_str)
            if not ok_del:
                return {"ok": False, "status": "command_failed", "error": err_del}
            self._active_bans.pop(target_str, None)
            # A manual unban is a judgement that the address is fine: forget its history too.
            self._offenders.pop(target_str, None)
            self._dirty = True
            around = self._wider_ban(net)

        return {"ok": True, "status": "unbanned", "target": target_str, **({"still_blocked_by": around} if around else {})}

    def kill_state(self, raw_target: Any) -> dict[str, Any]:
        """Validate target and kill active pf states if not in protected nets."""
        try:
            net = validate_target_network(raw_target)
        except ValueError as exc:
            return {"ok": False, "status": "invalid_target", "error": str(exc)}

        block_reason = classify_target_block(
            net,
            allow_internal=True,
            site_protected_nets=self._never_ban(),
        )
        if block_reason is not None:
            LOGGER.warning("Rejected kill_state target %s (%s)", net, block_reason)
            return {"ok": False, "status": block_reason, "target": str(net)}

        with self._lock:
            ok_kill, err_kill = self._kill_states(net)
            if not ok_kill:
                return {"ok": False, "status": "command_failed", "error": err_kill}

        return {"ok": True, "status": "state_killed", "target": str(net)}

    def follow_clock(self, monotonic: float | None = None) -> None:
        """Move the ends of bans along when the clock is set, so that each lasts as long as it was meant to.

        A ban from before a restart is left alone when the clock goes forward: a router without a battery starts
        with an old time, and the end that was saved is right again once it has asked for the present one.
        """
        offset = self._time_fn() - (time.monotonic() if monotonic is None else monotonic)
        before, self._clock_offset = self._clock_offset, offset
        if before is None or abs(offset - before) < CLOCK_JUMP_SEC:
            return
        jump = offset - before
        LOGGER.warning("The clock was set by %.0f s; the bans keep their length", jump)
        with self._lock:
            for target, meta in self._active_bans.items():
                if jump < 0 or target not in self._restored:
                    meta["expires_at"] += jump
                    meta["banned_at"] += jump
            for target, record in self._offenders.items():
                if jump < 0 or target not in self._restored:
                    record["last_end"] += jump
            self._restored = set()
            self._last_save = 0.0
            self._dirty = True

    def expire_bans(self, now: float | None = None) -> list[str]:
        """Expire all active bans whose TTL elapsed at or before `now`."""
        ts = self._time_fn() if now is None else float(now)
        with self._lock:
            return self._sweep_expired_locked(ts)

    def list_bans(self) -> list[dict[str, Any]]:
        """Return a snapshot list of currently tracked active bans."""
        with self._lock:
            return [dict(meta) for meta in self._active_bans.values()]

    def _reload_table(self, kind: str, path: str, status: str) -> dict[str, Any]:
        ok, err = self._replace_from_file(kind, path)
        if not ok:
            return {"ok": False, "status": self._fail_status, "error": err}
        # In Monitor the lists block nothing, so they close nothing either.
        cut = self._cut_listed(path) if _setting_is(self._zones_path, "mode", "enforce") else 0
        return {"ok": True, "status": status, "connections_cut": cut}

    def _cut_listed(self, path: str) -> int:
        """Close the open connections of addresses on a list that was just loaded.

        pf lets an open connection pass without looking at its tables again, and a connection that
        flow offloading took over on OpenWrt passes no nftables chain. Without this, a connection to
        an address that enters a list would go on until one side closes it.
        """
        if not os.path.isfile(path):
            return 0
        open_to: dict[str, IPAddress | None] = {}
        for argv in self._backend.list_state_cmds():
            try:
                out = getattr(self._cmd_runner(argv), "stdout", "") or ""
            except Exception as exc:  # noqa: BLE001
                LOGGER.info("Open connections not listed (%s): %s", argv[0], exc)
                continue
            for match in _STATE_ADDR_RE.finditer(out):
                # pf writes an IPv4 port as address:port.
                token = match.group()
                text = token.split(":")[0] if "." in token else token
                if text in open_to:
                    continue
                try:
                    open_to[text] = ipaddress.ip_address(text)
                except ValueError:
                    open_to[text] = None
        try:
            listed = listed_addresses((a for a in open_to.values() if a is not None), list_lines(path))
        except (OSError, UnicodeDecodeError):
            return 0
        cut = 0
        for addr in sorted(listed, key=lambda a: (a.version, int(a))):
            net = ipaddress.ip_network(str(addr))
            if self.is_protected_target(net):
                continue
            if cut >= MAX_SWEEP_KILLS:
                LOGGER.warning("More than %d listed addresses have open connections; the rest was left", cut)
                break
            self._kill_states(net)
            cut += 1
        if cut:
            LOGGER.info("Closed the open connections of %d newly listed address(es)", cut)
        return cut

    def reload_feed_table(self) -> dict[str, Any]:
        """Refresh <karamazov_feed_ban> from the swapped feed blocklist (persist-file tables load only once)."""
        return self._reload_table("feed", FEED_BLOCKLIST_PATH, "feed_table_reloaded")

    def reload_custom_table(self) -> dict[str, Any]:
        """Refresh <karamazov_custom_ban> from the admin's checked custom blocklist."""
        return self._reload_table("custom", CUSTOM_BLOCKLIST_PATH, "custom_table_reloaded")

    def handle_command(self, cmd: Any, now: float | None = None, root: bool = True) -> dict[str, Any]:
        """Dispatch a parsed IPC command dictionary. root: whether root sent it, not one of the services."""
        if not isinstance(cmd, dict):
            return {"ok": False, "status": "invalid_command", "error": "Command must be an object"}

        action = cmd.get("action")
        if not isinstance(action, str) or action not in ALLOWED_ACTIONS:
            return {"ok": False, "status": "unsupported_action"}
        if not root and action not in SERVICE_ACTIONS:
            LOGGER.warning("A service asked for %s, which only root may", action)
            return {"ok": False, "status": "not_permitted"}

        if action == "ban":
            return self.ban(
                raw_target=cmd.get("ip"),
                ttl=cmd.get("ttl", DEFAULT_TTL_SEC),
                reason=cmd.get("reason", DEFAULT_REASON),
                allow_internal=bool(cmd.get("allow_internal", False)) and (root or may_ban_inside(self._zones_path)),
                crowdsec_sync=bool(cmd.get("crowdsec_sync", False)),
                now=now,
                escalate=cmd.get("escalate") is True,
                root=root,
            )
        if action == "unban":
            return self.unban(cmd.get("ip"))
        if action == "kill_state":
            return self.kill_state(cmd.get("ip"))
        if action == "reload_feed_table":
            return self.reload_feed_table()
        if action == "reload_custom_table":
            return self.reload_custom_table()
        if action == "drop_stored":
            sha256, names = cmd.get("sha256"), cmd.get("names")
            if self._root is None or not stored_names_ok(sha256, names):
                return drop_stored(sha256, names)
            return self._drop(b"f", "\0".join((sha256, *names)).encode("ascii"))
        if action == "drop_unfinished":
            return drop_unfinished() if self._root is None else self._drop(b"u", b"")
        if action == "ping":
            # Read-only liveness check for the setup page: proves the daemon is serving requests.
            with self._lock:
                active = len(self._active_bans)
            return {"ok": True, "status": "pong", "active_bans": active}
        if action == "list":
            bans = self.list_bans()
            return {"ok": True, "status": "ok", "count": len(bans), "bans": bans}

        expired = self.expire_bans(now=now)
        return {"ok": True, "status": "expired", "count": len(expired), "expired": expired}

    def _drop(self, kind: bytes, payload: bytes) -> dict[str, Any]:
        code, out, error = self._root.ask(kind, payload)
        return json.loads(out) if code == 0 else {"ok": False, "status": "store_error", "error": error}

    def handle_line(self, raw_line: bytes | str, now: float | None = None, root: bool = True) -> dict[str, Any]:
        """Parse and dispatch a single newline-delimited JSON IPC message."""
        if isinstance(raw_line, str):
            raw_bytes = raw_line.encode("utf-8", errors="replace")
        else:
            raw_bytes = raw_line

        if len(raw_bytes) > MAX_IPC_LINE_BYTES:
            return {"ok": False, "status": "payload_too_large"}

        try:
            text = raw_bytes.decode("utf-8", errors="strict").strip()
        except UnicodeDecodeError:
            return {"ok": False, "status": "invalid_encoding"}
        if not text:
            return {"ok": False, "status": "empty_payload"}

        try:
            parsed = json.loads(text)
        except (ValueError, RecursionError):
            return {"ok": False, "status": "invalid_json"}

        return self.handle_command(parsed, now=now, root=root)

    def _serve_client(
        self,
        conn: socket.socket,
        root: bool,
        conn_deadline_sec: float = MAX_CONN_DEADLINE_SEC,
        max_requests: int = MAX_REQUESTS_PER_CONN,
    ) -> None:
        try:
            with conn:
                deadline = time.monotonic() + conn_deadline_sec
                requests_handled = 0
                buf = b""
                while requests_handled < max_requests:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        break
                    conn.settimeout(min(5.0, remaining))
                    try:
                        chunk = conn.recv(4096)
                    except TimeoutError:
                        break

                    if not chunk:
                        if buf:
                            if len(buf) > MAX_IPC_LINE_BYTES:
                                resp = {"ok": False, "status": "payload_too_large"}
                            else:
                                resp = self.handle_line(buf, root=root)
                            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        break

                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if len(line) > MAX_IPC_LINE_BYTES:
                            resp = {"ok": False, "status": "payload_too_large"}
                            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                            return
                        resp = self.handle_line(line, root=root)
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        requests_handled += 1
                        if requests_handled >= max_requests:
                            return

                    if len(buf) > MAX_IPC_LINE_BYTES:
                        resp = {"ok": False, "status": "payload_too_large"}
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        return
        except OSError as exc:
            LOGGER.warning("Unix socket client error: %s", exc)

    def _serve_client_released(self, conn: socket.socket, root: bool, sem: threading.BoundedSemaphore) -> None:
        try:
            self._serve_client(conn, root)
        finally:
            sem.release()

    def serve_unix_socket(
        self,
        sock_path: str | os.PathLike[str] = DEFAULT_SOCKET_PATH,
        stop_event: threading.Event | None = None,
        listener: socket.socket | None = None,
    ) -> None:
        """Serve newline-delimited JSON IPC requests on a Unix domain socket."""
        path = Path(sock_path)
        srv = listener if listener is not None else bind_socket(path)
        anyone = threading.BoundedSemaphore(MAX_IPC_WORKERS - ROOT_IPC_WORKERS)
        only_root = threading.BoundedSemaphore(ROOT_IPC_WORKERS)
        try:
            srv.listen(32)
            srv.settimeout(0.5)
            with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_IPC_WORKERS) as pool:
                while stop_event is None or not stop_event.is_set():
                    self.follow_clock()
                    self.expire_bans()
                    self.lift_own()
                    self.flush_state()
                    try:
                        conn, _ = srv.accept()
                    except TimeoutError:
                        continue
                    except OSError as exc:
                        # The caller is gone already, or there is no room for another file just now.
                        if exc.errno not in PASSING_ERRORS:
                            raise
                        LOGGER.warning("A request was not accepted: %s", exc)
                        time.sleep(0.1)
                        continue
                    root = peer_is_root(conn)
                    sem = next((s for s in ((anyone, only_root) if root else (anyone,)) if s.acquire(blocking=False)), None)
                    if sem is None:
                        try:
                            conn.close()
                        except OSError:
                            pass
                        continue
                    try:
                        pool.submit(self._serve_client_released, conn, root, sem)
                    except RuntimeError:
                        sem.release()
                        conn.close()
                self.flush_state(force=True)  # before the wait for the last callers, which may take too long for the one who stops this
        finally:
            srv.close()
            try:
                path.unlink()
            except OSError:  # it belongs to root when this process does not; the next start replaces it
                pass
            self.flush_state(force=True)


def main(argv: list[str] | None = None) -> None:
    import argparse  # noqa: PLC0415

    parser = argparse.ArgumentParser(description="Karamazov enforcer")
    parser.add_argument("--backend", choices=("auto", "pf", "nft"), default="auto")
    parser.add_argument("--protected-nets", default=str(DEFAULT_PROTECTED_NETS_PATH))
    parser.add_argument("--zones", default=str(DEFAULT_ZONES_PATH))
    parser.add_argument("--state", default=str(DEFAULT_STATE_PATH))
    parser.add_argument("--socket", default=str(DEFAULT_SOCKET_PATH))
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    kind = detect_backend() if args.backend == "auto" else args.backend
    backend = NftBackend() if kind == "nft" else PfBackend()
    enforcer = KaramazovEnforcer(protected_nets_path=args.protected_nets, state_path=args.state, backend=backend,
                                 zones_path=args.zones)
    LOGGER.info("Firewall backend: %s", enforcer.backend_name)
    listener = None
    if kind == "pf":  # on OpenWrt ujail leaves the enforcer two capabilities instead
        import root_helper  # noqa: PLC0415

        user, gid = root_helper.account(), shared_group()
        if user is not None and gid is not None:
            listener = bind_socket(Path(args.socket))
            enforcer.split(user, gid, listener)
            LOGGER.info("Running as %s; a helper keeps the firewall commands", user.pw_name)
        else:
            LOGGER.warning("No account %s: the whole enforcer runs as root", root_helper.USER)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())  # after the split: the helper ends with this process
    enforcer.restore()
    if kind == "nft":
        # pf loads its persist-file tables with the ruleset; nftables sets start empty.
        for res in (enforcer.reload_feed_table(), enforcer.reload_custom_table()):
            if not res.get("ok"):
                LOGGER.warning("Initial list load failed: %s", res)
    enforcer.serve_unix_socket(sock_path=args.socket, listener=listener, stop_event=stop)


if __name__ == "__main__":
    main()
