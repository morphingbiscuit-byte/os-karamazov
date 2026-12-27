#!/usr/bin/env python3
"""Tell the user about serious findings: one short message to a web address that they chose.

Off until an address is set, because it leaves the network. A run of every five minutes sends at most one message,
about findings that were not told yet. Two forms: plain text, which ntfy shows on a phone, and
{"text": ...}, which chat programs such as Slack, Mattermost and Discord (address with /slack at the end) accept.

By default the message names only the kind and score of each finding, not the addresses in it: a topic of a public
ntfy server can be read by everybody who knows or guesses its name.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import tempfile
import time
from typing import Any, Callable, Optional
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_DB_PATH = Path("/var/db/karamazov/karamazov.db")
DEFAULT_CONFIG_PATH = Path("/usr/local/etc/karamazov/karamazov.json")
STATE_NAME = "notified.json"
FORMATS = ("text", "json")
MAX_URL = 500
# The settings pages have the same rule (Karamazov.xml, settings.js; tests compare them): no user name, printable ASCII,
# none of the signs that mean something in the files around it.
URL_RULE = r"https://([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?([/?#][^\x00-\x20\x22<>\\\x7f-\U0010ffff]*)?"
MAX_LINES = 5
MAX_REMEMBERED = 1000
TIMEOUT_SEC = 10
FIRST_LOOK_SEC = 600     # without a memory of the last run: what is this new
OVERLAP_SEC = 900        # a finding can be stored a little after the time it carries
LONGEST_GAP_SEC = 86400  # after a longer silence older findings are left to the web page

# The same names as in the web pages (tests compare them).
LABELS = {
    "c2_beacon": "Regular contact with one server",
    "lateral_recon": "Scanning or login attempts",
    "exfil_asymmetry": "Unusually large upload",
    "automated_recon": "Automated probing of a web server",
    "ml_adaptive_device": "Unusual for this device",
    "ml_zeroday_flow": "Unusual connection",
    "threat_intel_domain": "On a threat list",
    "nrd_nod": "New or rare domain",
    "dga_dns_tunnel": "Random-looking names or DNS tunnel",
    "rogue_doh_dot": "Encrypted DNS past your resolver",
    "ja4_anomaly": "Unusual TLS fingerprint",
    "ech_tls_downgrade": "Weak or odd TLS",
    "port_proto_mismatch": "Unexpected protocol on a port",
    "deception_canary": "Decoy port touched",
    "av_verdict": "Malware in a file",
    "ids_alert": "Known attack pattern",
    "dpi_verdict": "Application rule",
}


def check_url(raw: Any) -> str:
    """The address if it can be used, or ValueError with the reason in plain words."""
    url = str(raw or "").strip()
    if not url:
        raise ValueError("No address is set.")
    if len(url) > MAX_URL or not re.fullmatch(r"[\x21-\x7e]+", url):
        raise ValueError("The address is too long or has characters that do not belong in one.")
    try:
        parts = urllib.parse.urlsplit(url)
        _ = parts.port
    except ValueError:
        raise ValueError("The address cannot be read.") from None
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise ValueError("The address must start with https://")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Leave the user name and password out of the address.")
    if not re.fullmatch(URL_RULE, url):
        raise ValueError("The address has characters that do not belong in one.")
    return url


def settings_from(raw: Any) -> dict[str, Any]:
    """Settings with safe values for whatever is missing or wrong."""
    raw = raw if isinstance(raw, dict) else {}
    try:
        score = max(1, min(100, int(raw.get("minScore", 70))))
    except (TypeError, ValueError):
        score = 70
    form = raw.get("format")
    return {"url": str(raw.get("url") or "").strip(), "format": form if form in FORMATS else "text",
            "min_score": score, "details": raw.get("details") is True}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could lead the message to a place that the user did not choose."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def post(url: str, form: str, text: str, ca_bundle: Optional[str] = None) -> None:
    """One POST. The answer is not read. Raises OSError or ValueError."""
    check_url(url)
    with contextlib.suppress(ImportError):
        from update_feeds import ensure_idna  # noqa: PLC0415 - only a run that sends needs it

        ensure_idna()
    if form == "json":
        body, kind = json.dumps({"text": text}).encode("ascii"), "application/json"
    else:
        body, kind = text.encode("utf-8", "replace"), "text/plain; charset=utf-8"
    req = urllib.request.Request(url, data=body, method="POST", headers={  # noqa: S310 - https only, checked above
        "Content-Type": kind, "User-Agent": "karamazov-notifier", "Title": "Karamazov"})
    context = ssl.create_default_context(cafile=ca_bundle or None)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _NoRedirect())
    with opener.open(req, timeout=TIMEOUT_SEC):
        pass


def _why(exc: BaseException) -> str:
    """The reason of a failed POST, without the address: it can hold a secret."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"The server answered with error {exc.code}."
    reason = getattr(exc, "reason", None)
    if isinstance(reason, ssl.SSLError) or isinstance(exc, ssl.SSLError):
        return "The certificate of the server was not accepted."
    if isinstance(exc, ValueError) and not isinstance(exc, UnicodeError):
        return str(exc)[:200]
    return "The server could not be reached."


def new_findings(db_path: Path, since: float, min_score: int) -> list[dict[str, Any]]:
    """Findings at or above the score that were seen since then, worst first. No hints, no false alarms."""
    if not db_path.is_file():
        return []
    conn = sqlite3.connect(f"{db_path.absolute().as_uri()}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        # A finding that is seen again keeps its row and its first time (index on ts), for a day at most.
        rows = conn.execute(
            "SELECT id, ts, detector, score, src_ip, dst_ip, dst_port, sni, summary, action, enforced FROM findings "
            "WHERE ts >= ? AND MAX(ts, last_ts) >= ? AND score >= ? AND action != 'silenced' AND false_alarm = 0 "
            """AND evidence_json NOT LIKE '%"hint":true%' ORDER BY score DESC, id DESC LIMIT ?;""",
            (since - LONGEST_GAP_SEC, since, min_score, MAX_REMEMBERED)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def _clean(value: Any, limit: int) -> str:
    """Names and addresses come from the network: one line, printable, not too long."""
    text = "".join(c if c.isprintable() else " " for c in str(value or ""))
    return " ".join(text.split())[:limit]


def _done(finding: dict[str, Any]) -> str:
    action = str(finding["action"])
    if action.startswith("monitor_would_ban"):
        return "would have been blocked"
    # enforced 0: the firewall refused it.
    return "blocked" if ("ban" in action or action == "drop_rst") and finding.get("enforced") != 0 else "not blocked"


def message(findings: list[dict[str, Any]], details: bool) -> str:
    n = len(findings)
    lines = [f"{n} new finding{'' if n == 1 else 's'} on your network"]
    for f in findings[:MAX_LINES]:
        line = f"- {LABELS.get(str(f['detector']), _clean(f['detector'], 40))} (score {int(f['score'])}, {_done(f)})"
        if details:
            target = _clean(f["dst_ip"], 45) + (f" port {int(f['dst_port'])}" if f["dst_port"] else "")
            line += f": {_clean(f['src_ip'], 45)} to {target}. {_clean(f['summary'], 200)}"
        lines.append(line)
    if n > MAX_LINES:
        lines.append(f"and {n - MAX_LINES} more")
    if not details:
        lines.append("Open the Karamazov page of your router for the addresses.")
    return "\n".join(lines)


def _load_state(path: Path) -> dict[str, Any]:
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        return {"time": float(state["time"]), "told": [[int(i), float(t)] for i, t in state["told"]][-MAX_REMEMBERED:]}
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return {}


def _write_beside(path: Path, state: dict[str, Any]) -> Path:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return Path(tmp)


def run(raw: Any, db_path: Path = DEFAULT_DB_PATH, state_path: Optional[Path] = None, ca_bundle: Optional[str] = None,
        send: Callable[..., None] = post, now: Optional[float] = None) -> dict[str, Any]:
    """Send one message about what was not told yet. What could not be sent is tried again at the next run."""
    cfg = settings_from(raw)
    if not cfg["url"]:
        return {"ok": True, "status": "off", "sent": 0}
    now = time.time() if now is None else now
    path = state_path or db_path.with_name(STATE_NAME)
    state = _load_state(path)
    # A clock that was set back must not keep it quiet.
    last = state["time"] if state and state["time"] <= now + 60 else now - FIRST_LOOK_SEC + OVERLAP_SEC
    since = max(last - OVERLAP_SEC, now - LONGEST_GAP_SEC)
    try:
        # With the time too: the numbers start again when the database is made anew.
        told = [(i, t) for i, t in state.get("told", [])]
        known = set(told)
        fresh = [f for f in new_findings(db_path, since, cfg["min_score"]) if (int(f["id"]), float(f["ts"])) not in known]
    except sqlite3.Error as exc:
        return {"ok": False, "status": "database", "error": _clean(exc, 200), "sent": 0}
    told += [(int(f["id"]), float(f["ts"])) for f in fresh]
    # Written before the message goes out: with a full disk the same message would be sent again at every run.
    try:
        tmp = _write_beside(path, {"time": now, "told": told[-MAX_REMEMBERED:]})
    except OSError as exc:
        return {"ok": False, "status": "state", "error": _clean(exc.strerror or exc, 200), "sent": 0}
    try:
        if fresh:
            send(cfg["url"], cfg["format"], message(fresh, cfg["details"]), ca_bundle)
        os.replace(tmp, path)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return {"ok": False, "status": "not_sent", "error": _why(exc), "sent": 0}
    finally:
        tmp.unlink(missing_ok=True)
    return {"ok": True, "status": "sent" if fresh else "nothing_new", "sent": len(fresh)}


def test(raw: Any, ca_bundle: Optional[str] = None, send: Callable[..., None] = post) -> dict[str, Any]:
    cfg = settings_from(raw)
    try:
        check_url(cfg["url"])
        send(cfg["url"], cfg["format"], "This is a test message from Karamazov. Notifications work.", ca_bundle)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return {"ok": False, "status": "not_sent", "error": _why(exc)}
    return {"ok": True, "status": "sent"}


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Send serious findings to the address in the settings")
    parser.add_argument("command", choices=("run", "test"))
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH))
    args = parser.parse_args(argv)
    try:
        data = json.loads(Path(args.config).read_text(encoding="utf-8"))
        raw = data.get("notify") if isinstance(data, dict) else None
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "status": "settings", "error": _clean(exc, 200)}))
        return 1

    from drop_root import drop_root  # noqa: PLC0415

    drop_root()
    res = run(raw, Path(args.db)) if args.command == "run" else test(raw)
    print(json.dumps(res))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
