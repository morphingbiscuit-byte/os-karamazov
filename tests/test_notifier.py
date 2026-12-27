#!/usr/bin/env python3
"""Notifications: what is sent, when, and that nothing leaves the firewall that the user did not choose."""

from __future__ import annotations

import http.server
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
for _p in (SCRIPTS, REPO_ROOT / "daemon" / "karamazov-heuristics", REPO_ROOT / "daemon" / "karamazov-ml"):
    sys.path.insert(0, str(_p))

import notifier  # noqa: E402
from engine import TelemetryDB  # noqa: E402
from incidents import SOURCES  # noqa: E402

NOW = 1_800_000_000.0
ON = {"url": "https://example.com/topic", "minScore": 70}


class TestNotifier(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "karamazov.db"
        TelemetryDB(self.db).close()  # the real schema
        self.sent: list[tuple] = []

    def add(self, ts: float = NOW - 10, score: int = 80, detector: str = "c2_beacon", action: str = "alert", **more: object) -> int:
        row = {"ts": ts, "detector": detector, "mitre_id": "", "score": score, "src_ip": "192.168.1.20", "dst_ip": "198.51.100.7",
               "dst_port": 443, "proto": "tcp", "vlan_zone": "LAN", "sni": "", "ja4": "", "summary": "bad\nthing", "action": action,
               "evidence_json": "{}", **more}
        conn = sqlite3.connect(self.db)
        with conn:
            cur = conn.execute(f"INSERT INTO findings ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", list(row.values()))
        conn.close()
        return int(cur.lastrowid or 0)

    def run_at(self, now: float = NOW, fail: bool = False, **settings: object) -> dict:
        def send(*args: object) -> None:
            if fail:
                raise urllib.error.HTTPError("https://example.com/topic", 403, "no", None, None)  # type: ignore[arg-type]
            self.sent.append(args)

        return notifier.run({**ON, **settings}, self.db, send=send, now=now)

    def test_each_serious_finding_is_told_once(self) -> None:
        self.add()
        self.add(score=60)
        self.add(action="silenced")
        self.add(false_alarm=1)
        self.add(evidence_json='{"hint":true}')
        self.add(ts=NOW - 5000)  # before the first look
        self.assertEqual(self.run_at()["sent"], 1)
        self.assertEqual(self.run_at(NOW + 300)["status"], "nothing_new")
        self.add(ts=NOW + 200)
        self.add(ts=NOW + 100, detector="ids_alert", score=95)
        self.assertEqual(self.run_at(NOW + 300)["sent"], 2)
        self.assertEqual(len(self.sent), 2)
        self.assertLess(self.sent[1][2].index("Known attack pattern"), self.sent[1][2].index("Regular contact"))

    def test_a_finding_that_becomes_serious_later_is_told(self) -> None:
        row = self.add(ts=NOW - 5000, score=50)
        self.assertEqual(self.run_at()["sent"], 0)
        conn = sqlite3.connect(self.db)
        with conn:
            conn.execute("UPDATE findings SET score = 90, last_ts = ? WHERE id = ?", (NOW + 100, row))
        conn.close()
        self.assertEqual(self.run_at(NOW + 300)["sent"], 1)

    def test_what_could_not_be_sent_is_tried_again(self) -> None:
        self.add()
        res = self.run_at(fail=True)
        self.assertEqual((res["ok"], res["error"]), (False, "The server answered with error 403."))
        self.assertEqual(self.run_at(NOW + 300)["sent"], 1)

    def test_nothing_is_sent_when_it_cannot_be_remembered(self) -> None:
        self.add()
        with patch.object(notifier.json, "dump", side_effect=OSError(28, "No space left on device")):
            self.assertEqual(self.run_at()["status"], "state")
        self.assertEqual(self.sent, [])
        self.assertEqual(self.run_at()["sent"], 1)
        self.assertEqual([p.name for p in self.db.parent.iterdir() if p.name.startswith(".")], [])

    def test_clock_set_back_and_new_database(self) -> None:
        self.add()
        self.run_at()
        self.db.unlink()
        TelemetryDB(self.db).close()
        self.add(ts=NOW - 5)  # the same number as the one that was told
        self.assertEqual(self.run_at(NOW + 1)["sent"], 1)
        self.add(ts=NOW - 100_010)
        self.assertEqual(self.run_at(NOW - 100_000)["sent"], 1)

    def test_addresses_only_when_asked(self) -> None:
        self.add(action="kill_ban_short", enforced=1)
        self.run_at()
        text = self.sent[0][2]
        self.assertIn("1 new finding on your network\n- Regular contact with one server (score 80, blocked)", text)
        for private in ("192.168", "198.51", "thing"):
            self.assertNotIn(private, text)
        self.add(action="kill_ban_short", enforced=0)
        self.run_at(details=True)
        self.assertIn("(score 80, not blocked): 192.168.1.20 to 198.51.100.7 port 443. bad thing", self.sent[1][2])

    def test_a_flood_of_findings_is_one_short_message(self) -> None:
        for _ in range(40):
            self.add(summary="x" * 5000)
        self.assertEqual(self.run_at(details=True)["sent"], 40)
        self.assertEqual(len(self.sent), 1)
        self.assertIn("and 35 more", self.sent[0][2])
        self.assertLess(len(self.sent[0][2]), 2500)

    def test_off_without_an_address(self) -> None:
        self.add()
        self.assertEqual(self.run_at(url="")["status"], "off")
        self.assertEqual((self.sent, notifier.test({})["error"]), ([], "No address is set."))

    def test_addresses_that_are_refused(self) -> None:
        for bad in ("http://example.com/x", "ftp://example.com", "https://", "https://user:pw@example.com/", "https://a b/",
                    "https://example.com/\r\nX: y", "https://example.com:x/", "file:///etc/passwd", "https://e.com/" + "a" * 600):
            with self.assertRaises(ValueError, msg=bad):
                notifier.check_url(bad)
        self.assertEqual(notifier.check_url(" https://ntfy.sh/topic "), "https://ntfy.sh/topic")

    def test_the_settings_pages_accept_what_can_be_used_and_nothing_else(self) -> None:
        xml = (REPO_ROOT / "opnsense-plugin/src/opnsense/mvc/app/models/OPNsense/Karamazov/Karamazov.xml").read_text(encoding="utf-8")
        mask = re.search(r"<url type=\"TextField\">.*?<Mask>/(.+?)/D</Mask>", xml[xml.index("<notify>"):], re.S)[1]
        page = (REPO_ROOT / "openwrt/luci-app-karamazov/htdocs/luci-static/resources/view/karamazov/settings.js").read_text(encoding="utf-8")
        luci = re.search(r"/(\^\S+\$)/\.test", page[page.index("'notify_url'"):])[1]
        for url in ("https://ntfy.sh/topic", "https://hooks.example:8443/a/b?c=d&e=%20#f", "https://[2001:db8::1]/x", "https://a.example?x",
                    "https://ntfy.sh/" + "a" * 484, "https://ntfy.sh/a@b",
                    "https://me:pw@ntfy.sh/x", "https://me@ntfy.sh/x", "https://ntfy.sh/k\u00fcche", "https://ntfy.sh/" + "a" * 485,
                    "https://ntfy.sh/a b", 'https://ntfy.sh/"', "https://ntfy.sh/a\\b", "https://", "http://ntfy.sh/x", "https:///x"):
            try:
                usable = bool(notifier.check_url(url))
            except ValueError:
                usable = False
            for rule in (mask, luci):
                self.assertEqual(bool(re.search(rule, url)), usable, (url, rule))
        self.assertTrue(re.search(mask, ""))  # off

    def test_post_and_no_redirect(self) -> None:
        seen: list[tuple] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                seen.append((self.path, self.headers["Content-Type"], self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(302 if self.path == "/away" else 200)
                self.send_header("Location", "/other")
                self.end_headers()

            do_GET = do_POST

            def log_message(self, *_a: object) -> None:
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        with patch.object(notifier, "check_url"), patch.dict("os.environ", {"no_proxy": "127.0.0.1"}):
            notifier.post(base + "/t", "text", "é")
            notifier.post(base + "/t", "json", "é")
            with self.assertRaises(urllib.error.HTTPError):
                notifier.post(base + "/away", "text", "x")
        self.assertEqual([s[0] for s in seen], ["/t", "/t", "/away"])
        self.assertEqual(seen[0][1:], ("text/plain; charset=utf-8", "é".encode()))
        self.assertEqual(json.loads(seen[1][2]), {"text": "é"})

    def test_an_error_never_shows_the_address(self) -> None:
        self.assertNotIn("topic", notifier._why(urllib.error.URLError("no route to https://example.com/topic")))

    def test_every_check_has_the_same_name_everywhere(self) -> None:
        self.assertEqual(set(notifier.LABELS), set(SOURCES))
        for page in (REPO_ROOT / "opnsense-plugin/src/opnsense/www/js/karamazov/karamazov-ui.js",
                     REPO_ROOT / "openwrt/luci-app-karamazov/htdocs/luci-static/resources/view/karamazov/overview.js"):
            text = page.read_text(encoding="utf-8")
            block = re.split(r"var (?:DETECTOR_LABELS|CHECKS) = \{", text)[1].split("};", 1)[0]
            self.assertEqual(dict(re.findall(r"""^\s*(\w+): (?:_\()?["'](.+?)["']\)?,?$""", block, re.M)), notifier.LABELS, page)


if __name__ == "__main__":
    unittest.main()
