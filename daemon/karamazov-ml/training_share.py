#!/usr/bin/env python3
"""Training data that a user agreed to share: what is collected, what is sent and how it is taken back.

Off until the user switches it on. The device model hands over the 25 numbers of each finished window. A day keeps
64 of the most surprising windows and 64 drawn at random. Three days after its end, when the user had time to mark
false alarms, the day becomes one report in a fixed binary layout. There is no text in it, so an address, a name or
a time cannot get in. The engine writes the report; a job of its own sends it, so protection never waits for it.

A report leaves only for SERVER, over HTTPS. Nothing in the answer is read except its status code.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
import fcntl
import heapq
import http.client
import json
import logging
import os
from pathlib import Path
import random
import secrets
import ssl
import struct
import threading
import time
from typing import Any, Callable, Iterable, Iterator
import urllib.error
import urllib.request

from live_model import _atomic_write_text, open_plain

LOGGER = logging.getLogger("karamazov-ml")

SERVER = "https://training.sirkits.tech:8443/v1"  # The receiver. Empty: this version sends nothing.
VERSION = "2.7.1"

STATE_FILE = "training-rows.json"
REPORT_FILE = "training-report.json"
IDENTITY_FILE = "training-identity.json"
DELETED_FILE = "training-deleted"  # new text in it at each deletion; the engine forgets its rows then
LOCK_FILE = "training-lock"        # one job at a time that sends or changes the identity
STATE_VERSION = 1
MAX_FILE_BYTES = 4 * 1024 * 1024

DAY = 86400.0
WAIT_DAYS = 3
TOP_ROWS = RANDOM_ROWS = 64
MAX_FOUND = 512   # findings of a day that can label a row
MAX_RULES = 64
FOUND_LATE = 900  # a finding about a window can come this long after its end
RENEW_SEC = 182 * DAY
MAX_OLD = 20      # earlier numbers, kept so that their data can be deleted too; the server keeps a year
MAX_UNSURE = 3    # the same, when no message with this number was ever confirmed
TRIES = 2
DEADLINE = 25     # seconds for one message, from the name lookup to the answer
AHEAD = 1 << 16   # a router that went back to an older backup is behind the counter that the server knows
CLOCK_FROM = 1_798_000_000  # December 2026. A router without a battery starts in an older year.

# Both lists only ever grow at the end: a number in a report must mean the same in every version. 0 is "other".
RULES = ("", "c2_beacon", "lateral_recon", "exfil_asymmetry", "automated_recon", "ml_adaptive_device", "ml_zeroday_flow",
         "threat_intel_domain", "nrd_nod", "dga_dns_tunnel", "rogue_doh_dot", "ja4_anomaly", "ech_tls_downgrade",
         "port_proto_mismatch", "deception_canary", "av_verdict", "ids_alert", "dpi_verdict")
BEHAVIOURS = (
    "", "beacon", "calls_dead_address", "connect_back", "dns_names", "dns_volume", "flood", "guessed_login", "host_sweep",
    "knock_back", "lasting_contact", "lateral_movement", "login_sweep", "lookup_wake", "mail_burst", "malicious_file",
    "moving_beacon", "network_change", "new_admin", "new_name_server", "outside_logins", "outside_scan", "ping_answers",
    "ping_first", "port_scan", "probe", "repeated_login", "risky_traffic", "service_calls", "service_upload",
    "settled_contact", "signature", "slow_logins", "spread_upload", "upload", "zone_crossing",
    # of the device model
    "connections", "spread", "port_sweep", "unanswered", "transfer", "rare_port", "steady_contact",
    # new ones go last, so that the numbers of the others stay
    "slow_outside_logins", "shared_outside_logins")
LABELS = ("none", "rule fired", "marked as a false alarm", "confirmed as an attack")
NONE, FIRED, FALSE_ALARM, ATTACK = range(4)
PLATFORMS = ("other", "OpenWrt", "OPNsense")

FORMAT = 1
MAGIC = b"KZT1"
REPORT, DELETE, JOIN = 1, 2, 3
ENVELOPE = struct.Struct(">4sB16s32sI")           # magic, kind, router number, secret, counter
HEAD = struct.Struct(">B3sBBBBBBB")               # format, version, platform, memory, devices, days, group, rows, rules
ROW = struct.Struct(">BBBH25s25s")                # flags, rule, behaviour, weight, as measured, against its own past
COUNT = struct.Struct(">BBHHHHH")                 # rule, behaviour, fired, told, marked false, confirmed, blocked
LONG_WINDOW, SURPRISING = 1, 2                    # flags; the label is in the two bits above them
STEP = 8                                          # both forms are kept in steps of 1/8
LOWEST = -8                                       # the second form starts here


def _bytes(values: Iterable[float], lowest: int = 0) -> bytes:
    return bytes(max(0, min(255, round((v - lowest) * STEP))) for v in values)


def _index(names: tuple[str, ...], name: Any) -> int:
    return names.index(name) if name in names else 0


def _class(value: float) -> int:
    """How many binary digits the number has, so that only a rough size is told."""
    return min(255, max(0, int(value)).bit_length())


def _read(path: Path) -> Any:
    with open_plain(path) as fh:
        raw = fh.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("file too large")
    return json.loads(raw)


def _write(path: Path, data: Any) -> None:
    _atomic_write_text(path, json.dumps(data, separators=(",", ":"), allow_nan=False))


def discard(folder: Path) -> None:
    """Forget what was collected and not sent."""
    for name in (STATE_FILE, REPORT_FILE):
        (Path(folder) / name).unlink(missing_ok=True)


def _deleted(folder: Path) -> bytes:
    """Changes with every deletion."""
    try:
        with open_plain(folder / DELETED_FILE) as fh:
            return bytes(fh.read(64))
    except FileNotFoundError:
        return b""


@contextmanager
def _one_job(folder: Path) -> Iterator[None]:
    """Sending, deleting and joining wait for each other. The engine never takes this lock, so it never waits."""
    folder.mkdir(parents=True, exist_ok=True)
    fd = os.open(folder / LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


# ---------------------------------------------------------------- collecting, inside the engine

class Collector:
    """Rows and findings of the last days. Devices are known by the salted hash of the device model, and only here."""

    def __init__(self, folder: Path, model: Any, rng: random.Random | None = None) -> None:
        self.folder, self.model = Path(folder), model
        self.rng = rng or random.SystemRandom()
        self.days: list[dict[str, Any]] = []
        self.deleted = _deleted(self.folder)
        try:
            state = _read(self.folder / STATE_FILE)
            if state["version"] == STATE_VERSION:
                self.days = [_check_day(d) for d in state["days"]][-WAIT_DAYS - 2:]
        except FileNotFoundError:
            pass
        except Exception as exc:  # noqa: BLE001 - a damaged file costs these rows only
            LOGGER.warning("Collected training rows unusable (%s); starting over", type(exc).__name__)
        if self.days and self.days[-1]["start"] > model.t:  # the device model started over, with new hashes
            self.days = []
        model.on_window = self.window

    def _today(self) -> dict[str, Any]:
        t = self.model.t
        if not self.days or t - self.days[-1]["start"] >= DAY:
            self.days.append({"start": t, "top": [], "rest": [], "passed": 0, "found": [], "counts": {}})
            del self.days[:-WAIT_DAYS - 2]
        return self.days[-1]

    def window(self, device: str, start: float, end: float, long: bool, x: list[float], z: list[float], score: float) -> None:
        day = self._today()
        # The random number decides between equal scores; the row itself is never compared.
        row = [round(score, 3), self.rng.random(), device, start, end, int(long), _bytes(x).hex(), _bytes(z, LOWEST).hex()]
        if len(day["top"]) < TOP_ROWS:
            heapq.heappush(day["top"], row)
            return
        out = heapq.heappushpop(day["top"], row)  # the least surprising one goes into the draw
        day["passed"] += 1
        if len(day["rest"]) < RANDOM_ROWS:
            day["rest"].append(out)
        else:
            place = self.rng.randrange(day["passed"])
            if place < RANDOM_ROWS:
                day["rest"][place] = out

    def finding(self, device_ip: str, detector: str, behaviour: str, key: tuple[str, ...], told: bool, blocked: bool) -> None:
        day = self._today()
        rule, kind = _index(RULES, detector), _index(BEHAVIOURS, behaviour)
        name = f"{rule}.{kind}"
        if name in day["counts"] or len(day["counts"]) < MAX_RULES:
            count = day["counts"].setdefault(name, [0, 0, 0])
            for i, yes in enumerate((True, told, blocked)):
                count[i] += yes
        if len(day["found"]) < MAX_FOUND:
            day["found"].append([self.model.t, self.model._id(device_ip), rule, kind, self._key(key), NONE])

    def _key(self, key: Iterable[Any]) -> str:
        return self.model._id("|".join(map(str, key)))

    def tick(self, marked: Iterable[tuple[str, ...]], attacks: Iterable[tuple[str, ...]], taken_back: Iterable[tuple[str, ...]]) -> None:
        """Take in the marks of the administrator, and make a report of the day that has waited long enough."""
        self._heed_deletion()
        if any(d["found"] for d in self.days):
            false, real, back = ({self._key(k) for k in keys} for keys in (marked, attacks, taken_back))
            for found in (f for d in self.days for f in d["found"]):
                key, old = found[4], found[5]
                # The findings of a router are in memory and end with a restart, so a confirmed one stays confirmed.
                found[5] = (ATTACK if key in real or old == ATTACK and key not in back and key not in false else
                            FALSE_ALARM if key in false else NONE)
        if self.days and self.model.t >= self.days[0]["start"] + (1 + WAIT_DAYS) * DAY:
            body = pack(self.days[0], self.model, self.rng)
            del self.days[0]
            if body:
                _write(self.folder / REPORT_FILE, {"body": body.hex(), "tries": 0})
            self.save()

    def _heed_deletion(self) -> None:
        """Drop the rows when the user deleted them since the last look, also those that no file ever held."""
        now = _deleted(self.folder)
        if now != self.deleted:
            self.days, self.deleted = [], now
            discard(self.folder)

    def save(self) -> None:
        self._heed_deletion()
        _write(self.folder / STATE_FILE, {"version": STATE_VERSION, "t": self.model.t, "devices": len(self.model.hosts), "days": self.days})
        self._heed_deletion()  # it may have come while this was written


def _check_day(d: dict[str, Any]) -> dict[str, Any]:
    for row in d["top"] + d["rest"]:
        score, _, device, start, end, long, x, z = row
        if not isinstance(device, str) or long not in (0, 1) or len(bytes.fromhex(x)) != 25 or len(bytes.fromhex(z)) != 25:
            raise ValueError("bad row")
        float(score), float(start), float(end)
    for t, device, rule, kind, key, label in d["found"]:
        if not (float(t) >= 0 and isinstance(device, str) and 0 <= rule < 256 and 0 <= kind < 256 and isinstance(key, str) and label in range(4)):
            raise ValueError("bad finding")
    counts = {str(k): [int(v) for v in values] for k, values in d["counts"].items()}
    if len(d["top"]) > TOP_ROWS or len(d["rest"]) > RANDOM_ROWS or any(len(v) != 3 for v in counts.values()):
        raise ValueError("bad day")
    return {"start": float(d["start"]), "top": d["top"], "rest": d["rest"], "passed": int(d["passed"]),
            "found": d["found"][:MAX_FOUND], "counts": counts}


# ---------------------------------------------------------------- the report

def _memory_class() -> int:
    try:
        return _class(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2 ** 27)  # 1 is 128 to 256 MB
    except (OSError, ValueError):
        return 0


def _platform() -> int:
    return 1 if Path("/etc/openwrt_release").exists() else 2 if Path("/usr/local/opnsense").is_dir() else 0


def pack(day: dict[str, Any], model: Any, rng: random.Random, group: int = 0) -> bytes:
    """One day as the bytes that are sent, or nothing when there was no row. The test group is filled in by the sender."""
    by_device: dict[str, list[Any]] = {}
    for f in day["found"]:
        by_device.setdefault(f[1], []).append(f)
    weight = max(1, min(65535, round(day["passed"] / max(1, len(day["rest"])))))
    rows = []
    for flags, each, chosen in ((SURPRISING, 1, day["top"]), (0, weight, day["rest"])):
        for _, _, device, start, end, long, x, z in chosen:
            about = max((f for f in by_device.get(device, ()) if start <= f[0] <= end + FOUND_LATE),
                        key=lambda f: max(f[5], FIRED), default=None)
            if about:
                label = max(about[5], FIRED)
            else:  # a rule tells once about an attack that goes on, so nobody knows what else this device did on that day
                about = next((f for f in by_device.get(device, ()) if f[5] != FALSE_ALARM), None)
                label = FIRED if about else NONE
            rule, kind = (about[2], about[3]) if about else (0, 0)
            rows.append(ROW.pack(flags | (LONG_WINDOW if long else 0) | label << 2, rule, kind, each, bytes.fromhex(x), bytes.fromhex(z)))
    if not rows:
        return b""
    rng.shuffle(rows)  # the order would tell which row came first
    counts = []
    for name, (fired, told, blocked) in sorted(day["counts"].items())[:MAX_RULES]:
        rule, kind = map(int, name.split("."))
        same = {(f[4], f[5]) for f in day["found"] if (f[2], f[3]) == (rule, kind)}
        marks = [sum(label == wanted for _, label in same) for wanted in (FALSE_ALARM, ATTACK)]
        counts.append(COUNT.pack(rule, kind, *(min(65535, n) for n in (fired, told, *marks, blocked))))
    head = HEAD.pack(FORMAT, bytes(int(p) for p in VERSION.split(".")), _platform(), _memory_class(), _class(len(model.hosts)),
                     _class(model.t / DAY), group, len(rows), len(counts))
    return head + b"".join(rows) + b"".join(counts)


def describe(body: bytes) -> dict[str, Any]:
    """The report in words, read from the very bytes that are sent."""
    from adaptive_model import FEATURES, WINDOWS  # noqa: PLC0415

    form, version, platform, memory, devices, days, group, rows, counts = HEAD.unpack_from(body)
    if form != FORMAT or len(body) != HEAD.size + rows * ROW.size + counts * COUNT.size:
        raise ValueError("not a report")

    def most(size: int) -> int:
        return 2 ** size - 1

    names = [n for n, _ in FEATURES]
    out: dict[str, Any] = {
        "bytes": ENVELOPE.size + len(body), "version": ".".join(map(str, version)),
        "platform": PLATFORMS[platform] if platform < len(PLATFORMS) else "other",
        "memory_mb_below": 128 * 2 ** memory, "devices_at_most": most(devices), "days_learned_at_most": most(days), "test_group": group,
        "rows": [], "rules": []}
    for i in range(rows):
        flags, rule, kind, weight, x, z = ROW.unpack_from(body, HEAD.size + i * ROW.size)
        out["rows"].append({
            "window_minutes": WINDOWS[flags & LONG_WINDOW] // 60, "chosen": "surprising" if flags & SURPRISING else "at random",
            "label": LABELS[flags >> 2 & 3], "rule": RULES[rule] or "-", "behaviour": BEHAVIOURS[kind] or "-", "stands_for": weight,
            "measured": dict(zip(names, (v / STEP for v in x))), "against_own_past": dict(zip(names, (v / STEP + LOWEST for v in z)))})
    for i in range(counts):
        rule, kind, *numbers = COUNT.unpack_from(body, HEAD.size + rows * ROW.size + i * COUNT.size)
        out["rules"].append({"rule": RULES[rule] or "other", "behaviour": BEHAVIOURS[kind] or "other",
                             **dict(zip(("fired", "told", "marked_false", "confirmed", "blocked"), numbers))})
    return out


# ---------------------------------------------------------------- sending, as a job of its own

def _new_number() -> dict[str, Any]:
    """known: the server may have it. stored: the server confirmed a message with it."""
    return {"id": secrets.token_hex(16), "secret": secrets.token_hex(32), "counter": 0, "made": time.time(), "invited": False, "known": False,
            "stored": False, "refused": False}


def _identity(folder: Path) -> dict[str, Any]:
    path = folder / IDENTITY_FILE
    try:
        me = _read(path)
        if len(bytes.fromhex(me["id"])) != 16 or len(bytes.fromhex(me["secret"])) != 32 or me["group"] not in range(10):
            raise ValueError("bad identity")
        int(me["counter"]), float(me["made"]), float(me["next"]), me["invited"], me["known"]
        # 2.7.0 did not note whether the server confirmed a number, so it may have.
        me = {"refused": False, "stored": me["known"], **me}
        me["old"] = [{"stored": True, **{k: o[k] for k in ("id", "secret", "counter", "stored") if k in o}} for o in me["old"]]
        return me
    except FileNotFoundError:
        pass
    except (OSError, ValueError, KeyError, TypeError) as exc:
        LOGGER.warning("Router number for training data unusable (%s); a new one is made", type(exc).__name__)
    me = {**_new_number(), "group": secrets.randbelow(10), "old": [], "next": time.time() + random.SystemRandom().uniform(0, DAY)}
    _write(path, me)
    return me


def _change_number(me: dict[str, Any]) -> None:
    """Go on with a new number. The earlier one is kept, because its data can still be deleted."""
    if me["known"]:
        old = [*me["old"], {k: me[k] for k in ("id", "secret", "counter", "stored")}]
        # One that no answer ever came for must not push out one that has data on the server.
        unsure = [o for o in old if not o["stored"]][:-MAX_UNSURE]
        me["old"] = [o for o in old if o not in unsure][-MAX_OLD:]
    me.update(_new_number())


def _due_for_change(me: dict[str, Any], now: float) -> bool:
    return not me["invited"] and now - me["made"] >= RENEW_SEC


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kw: Any) -> None:
        return None


def post(url: str, data: bytes) -> int:
    """The status code of the server, 0 when there was none in time."""
    if not url.startswith("https://"):
        raise ValueError("only https")
    # The timeout of a connection begins anew with every byte, and a name lookup has none. So this waits for a thread,
    # and a server that never comes to an end is left behind.
    code = [0]
    worker = threading.Thread(target=lambda: code.append(_exchange(url, data)), daemon=True)
    worker.start()
    worker.join(DEADLINE)
    return code[-1]


def _exchange(url: str, data: bytes) -> int:
    context = ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(), urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/octet-stream", "User-Agent": "karamazov"})
    try:
        with opener.open(request, timeout=DEADLINE) as answer:
            return int(answer.status)
    except urllib.error.HTTPError as exc:
        exc.close()
        return int(exc.code)
    except (OSError, ValueError, http.client.HTTPException):
        return 0


Post = Callable[[str, bytes], int]


def _message(kind: int, me: dict[str, Any], body: bytes = b"") -> bytes:
    return ENVELOPE.pack(MAGIC, kind, bytes.fromhex(me["id"]), bytes.fromhex(me["secret"]), me["counter"]) + body


def _ask(folder: Path, me: dict[str, Any], kind: int, server: str, post_: Post, body: bytes = b"") -> int:
    """Every message has a higher counter than the one before, also when no answer came."""
    me["counter"] += 1
    me["known"] = True  # the server may have it from now on
    _write(folder / IDENTITY_FILE, me)
    code = post_(server + "/message", _message(kind, me, body))
    if code == 204:
        me["stored"], me["refused"] = True, False
        _write(folder / IDENTITY_FILE, me)
    return code


def _with_group(body: bytes, group: int) -> bytes:
    fields = list(HEAD.unpack_from(body))
    fields[6] = group
    return HEAD.pack(*fields) + body[HEAD.size:]


def send(folder: Path, server: str | None = None, post_: Post = post, now: float | None = None) -> dict[str, Any]:
    """Send the waiting report when its time has come. Cron calls this every hour."""
    server, now, folder = SERVER if server is None else server, time.time() if now is None else now, Path(folder)
    if not server:
        return {"ok": True, "status": "no_server"}
    if now < CLOCK_FROM:  # no certificate is valid then, and the number would look half a year old afterwards
        return {"ok": True, "status": "clock_not_set"}
    with _one_job(folder):
        return _send(folder, server, post_, now)


def _send(folder: Path, server: str, post_: Post, now: float) -> dict[str, Any]:
    path, deleted = folder / REPORT_FILE, _deleted(folder)
    try:
        report = _read(path)
        body, tries = bytes.fromhex(report["body"]), int(report["tries"])
        describe(body)
    except FileNotFoundError:
        return {"ok": True, "status": "nothing_to_send"}
    except (OSError, ValueError, KeyError, TypeError, IndexError, struct.error):
        path.unlink(missing_ok=True)
        return {"ok": False, "status": "damaged_report"}
    me = _identity(folder)
    if now < me["next"] <= now + 2 * DAY:  # further away than that, the clock was wrong
        return {"ok": True, "status": "not_yet"}
    if _due_for_change(me, now):
        _change_number(me)
    me["made"] = min(me["made"], now)  # made while the clock was ahead
    me["next"] = now + random.SystemRandom().uniform(20 / 24, 28 / 24) * DAY
    if _deleted(folder) != deleted:
        return {"ok": True, "status": "nothing_to_send"}
    code = _ask(folder, me, REPORT, server, post_, _with_group(body, me["group"]))
    if code == 403:
        # Behind the server after a backup was restored, or the server deleted this number and the answer was lost.
        if me["refused"]:
            _change_number(me)
        else:
            me["counter"], me["refused"] = me["counter"] + AHEAD, True
        _write(folder / IDENTITY_FILE, me)
    if _deleted(folder) != deleted:  # meanwhile; the deletion waits for this job and asks the server next
        path.unlink(missing_ok=True)
    elif code != 204 and tries + 1 < TRIES:
        _write(path, {"body": report["body"], "tries": tries + 1})
    else:
        path.unlink(missing_ok=True)
    return {"ok": code == 204, "status": "sent" if code == 204 else "refused" if code else "not_reached"}


def preview(folder: Path, server: str | None = None) -> dict[str, Any]:
    """The next report. Until a day has waited, what the oldest day would give now."""
    folder, server = Path(folder), SERVER if server is None else server
    out: dict[str, Any] = {"ok": True, "server": server, "ready": False, "report": None}

    def shown(body: bytes) -> dict[str, Any]:
        """With the number that goes in front of the report. The secret behind it is not shown."""
        number = "a new one is made for this report" if _due_for_change(me, time.time()) else me["id"]
        return {"router_number": number, **describe(_with_group(body, me["group"]))}

    try:
        if (folder / IDENTITY_FILE).exists():
            me = _identity(folder)
        else:
            with _one_job(folder):
                me = _identity(folder)
        out.update(report=shown(bytes.fromhex(_read(folder / REPORT_FILE)["body"])), ready=True)
        return out
    except FileNotFoundError:
        pass
    except (OSError, ValueError, KeyError, TypeError, IndexError, struct.error) as exc:
        return {"ok": False, "error": f"The report cannot be read ({type(exc).__name__})"}
    try:
        state = _read(folder / STATE_FILE)
        day = _check_day(state["days"][0])

        class Then:  # what pack() asks of the device model
            t, hosts = float(state["t"]), range(int(state["devices"]))

        body = pack(day, Then, random.Random(1))
        out["report"] = shown(body) if body else None
        out["days_left"] = max(0, round((day["start"] + (1 + WAIT_DAYS) * DAY - Then.t) / DAY, 1))
    except (FileNotFoundError, IndexError):
        pass
    except (OSError, ValueError, KeyError, TypeError, struct.error) as exc:
        return {"ok": False, "error": f"What was collected cannot be read ({type(exc).__name__})"}
    return out


def delete(folder: Path, server: str | None = None, post_: Post = post) -> dict[str, Any]:
    """Forget everything here and ask the server to delete what this router sent. A new number starts at once."""
    folder, server = Path(folder), SERVER if server is None else server
    _write(folder / DELETED_FILE, secrets.token_hex(8))  # first, so that a job that sends right now keeps nothing
    discard(folder)
    if not (folder / IDENTITY_FILE).exists():
        return {"ok": True, "status": "deleted"}
    with _one_job(folder):
        discard(folder)
        me = _identity(folder)
        # Also when no answer comes below: the server may have deleted the number, and takes nothing with it any more.
        _change_number(me)
        _write(folder / IDENTITY_FILE, me)
        for old in me["old"][:]:
            code = _delete_there(folder, me, old, server, post_) if server else 0
            if code == 204:
                me["old"].remove(old)
                _write(folder / IDENTITY_FILE, me)
            elif not code:
                break  # it will not answer the next one either, and someone waits in front of the page
        if me["old"]:
            return {"ok": False, "status": "not_deleted_there",
                    "error": "Deleted on this router. The server did not confirm the deletion there, so please try again later."}
    return {"ok": True, "status": "deleted"}


def _delete_there(folder: Path, me: dict[str, Any], old: dict[str, Any], server: str, post_: Post) -> int:
    code = 0
    for step in (1, AHEAD):  # up to 2.7.0 the server refused a deletion with a counter that it had seen
        old["counter"] += step
        _write(folder / IDENTITY_FILE, me)
        code = post_(server + "/message", _message(DELETE, old))
        if code != 403:
            break
    return code


def join(folder: Path, code: str, server: str | None = None, post_: Post = post) -> dict[str, Any]:
    """Use an invitation, which tells the maintainer that this router belongs to someone they know."""
    folder, server = Path(folder), SERVER if server is None else server
    try:
        raw = base64.b32decode(code.strip().replace("-", "").upper() + "======")
    except ValueError:
        raw = b""
    if len(raw) != 16:
        return {"ok": False, "error": "This is not an invitation code"}
    if not server:
        return {"ok": False, "status": "no_server", "error": "This version has no server for training data"}
    with _one_job(folder):
        me = _identity(folder)
        answer = _ask(folder, me, JOIN, server, post_, raw)
        if answer != 204:
            return {"ok": False, "status": "refused" if answer else "not_reached",
                    "error": "The server refused the code" if answer else "The server did not answer. Please use the same code again"}
        me["invited"] = True
        _write(folder / IDENTITY_FILE, me)
    return {"ok": True, "status": "joined"}


def run(command: str, folder: Path, code: str = "") -> dict[str, Any]:
    """For the command line and the web pages of both platforms."""
    try:
        return {"preview": preview, "send": send, "delete": delete}[command](folder) if command != "join" else join(folder, code)
    except OSError as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc.strerror or 'failed'}"}
