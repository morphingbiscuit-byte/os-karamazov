"""Threat feeds are downloaded, unpacked and compiled in a process without root.

As root, the tests use the account `nobody`. Otherwise giving up root is replaced by nothing, and the
rest (pipe, limits, failures) is tested with real processes all the same.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import pwd
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"))

import isolate  # noqa: E402
import update_feeds  # noqa: E402

ROOT = os.geteuid() == 0
RULE = 'alert tcp any any -> any any (msg:"x"; sid:1;)'


class Isolated(unittest.TestCase):
    def setUp(self) -> None:
        entry = pwd.getpwnam("nobody") if ROOT else pwd.getpwuid(os.geteuid())
        patches = [mock.patch.object(isolate, "isolation_user", return_value=entry)]
        if not ROOT:
            patches.append(mock.patch.object(isolate, "_give_up_root"))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def run_it(self, work, **kwargs) -> bytes:
        return isolate.run_isolated(work, **{"max_bytes": 1 << 20, "timeout_sec": 20.0, **kwargs})


class TestRunIsolated(Isolated):
    def test_a_result_comes_back_from_another_process(self) -> None:
        big = os.urandom(3 << 20)
        self.assertEqual(self.run_it(lambda _r: big, max_bytes=len(big)), big)
        self.assertEqual(self.run_it(lambda _r: b""), b"")
        self.assertNotEqual(int(self.run_it(lambda _r: str(os.getpid()).encode())), os.getpid())

    def test_the_child_has_no_root_no_open_files_and_no_keys(self) -> None:
        with tempfile.TemporaryFile() as fh, mock.patch.dict(os.environ, {"SOME_API_KEY": "secret"}):
            os.set_inheritable(fh.fileno(), True)

            def work(_ready) -> bytes:
                files = []
                for fd in range(4, 256):
                    try:
                        os.fstat(fd)
                        files.append(fd)
                    except OSError:
                        pass
                return json.dumps([os.getuid(), os.getgid(), os.getgroups(), files, "SOME_API_KEY" in os.environ]).encode()

            uid, gid, groups, files, key = json.loads(self.run_it(work))
        self.assertEqual((files, key), ([], False))
        if ROOT:
            self.assertNotIn(0, (uid, gid, *groups))

    def test_preparation_runs_first_and_stays_in_the_child(self) -> None:
        seen: list[str] = []
        out = self.run_it(lambda ready: ready.encode(), prepare=lambda: seen.append("x") or "ready")
        self.assertEqual((out, seen), (b"ready", []))

    def test_failures_are_reported_as_plain_text(self) -> None:
        def fail(_ready) -> bytes:
            raise ValueError("bad\x1b[31m\nfeed" + "x" * 9000)

        with self.assertRaises(isolate.IsolatedError) as ctx:
            self.run_it(fail)
        self.assertTrue(str(ctx.exception).startswith("bad [31m feedx"))
        self.assertLessEqual(len(str(ctx.exception)), isolate.MAX_ERROR_BYTES)
        for work in (lambda _r: os._exit(0), lambda _r: os.kill(os.getpid(), signal.SIGKILL), lambda _r: sys.exit(3)):
            with self.assertRaises(isolate.IsolatedError):
                self.run_it(work)

    def test_a_forged_or_cut_answer_is_no_result(self) -> None:
        for sent in (b"", b"+", b"+" + (5).to_bytes(8, "big") + b"1234", b"+" + (3).to_bytes(8, "big") + b"1234",
                     b"?" + (1).to_bytes(8, "big") + b"1"):
            with self.subTest(sent=sent), self.assertRaises(isolate.IsolatedError):
                self.run_it(lambda _r, sent=sent: os.write(3, sent) and os._exit(0) or os._exit(0))

    def test_too_much_or_too_slow_ends_the_child_and_what_it_started(self) -> None:
        with self.assertRaisesRegex(isolate.IsolatedError, "exceeds"):
            self.run_it(lambda _r: bytes(5000), max_bytes=4000)

        def slow(_ready) -> bytes:
            subprocess.run(["sleep", "30"], check=False)
            return b""

        began = time.monotonic()
        with self.assertRaisesRegex(isolate.IsolatedError, "no result"):
            self.run_it(slow, timeout_sec=0.7)
        self.assertLess(time.monotonic() - began, 5)

    def test_without_root_or_account_it_runs_here(self) -> None:
        with mock.patch.object(isolate, "isolation_user", return_value=None):
            self.assertEqual(int(self.run_it(lambda _r: str(os.getpid()).encode())), os.getpid())
            with self.assertRaisesRegex(isolate.IsolatedError, "exceeds"):
                self.run_it(lambda _r: bytes(5000), max_bytes=4000)


class TestAccount(unittest.TestCase):
    def test_choice(self) -> None:
        known = {"_karamazov": mock.Mock(pw_uid=5, pw_gid=5)}
        with mock.patch("os.geteuid", return_value=0), mock.patch("pwd.getpwnam", side_effect=lambda n: known[n]):
            self.assertIs(isolate.isolation_user(), known["_karamazov"])
            known["_karamazov_feed"] = mock.Mock(pw_uid=6, pw_gid=6)
            self.assertIs(isolate.isolation_user(), known["_karamazov_feed"])
            known["_karamazov_feed"].pw_uid = 0
            with self.assertRaises(PermissionError):
                isolate.isolation_user()
            known.clear()
            self.assertIsNone(isolate.isolation_user())
        with mock.patch("os.geteuid", return_value=1000):
            self.assertIsNone(isolate.isolation_user())


class TestFeedUpdateApart(Isolated):
    """A whole update. Downloads are served from memory, but in the child, as real ones are."""

    def setUp(self) -> None:
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.keys = self.dir / "keys"
        self.keys.mkdir(mode=0o700)
        (self.keys / "test_auth_key").write_text("abcdef123456", encoding="utf-8")
        (self.keys / "test_auth_key").chmod(0o600)
        patch = mock.patch.object(update_feeds, "API_KEY_DIR", self.keys)
        patch.start()
        self.addCleanup(patch.stop)

    def update(self, feeds: list[dict], bodies: dict[str, bytes]) -> tuple:
        manifest = self.dir / "manifest.json"
        manifest.write_text(json.dumps({"feeds": [{"enabled": True, **f} for f in feeds]}), encoding="utf-8")
        parent = os.getpid()

        def download(_self, url: str, _max: int, headers=None) -> bytes:
            if os.getpid() == parent:
                raise AssertionError("downloaded in the main process")
            if ROOT and os.getuid() == 0:
                raise AssertionError("downloaded as root")
            if url not in bodies:
                raise update_feeds.FeedDownloadError(f"HTTP 404 for {url}")
            return bodies[url]

        updater = update_feeds.FeedUpdater(
            manifest_path=manifest, feeds_dir=self.dir / "feeds", clamav_dir=self.dir / "clam", staging_root=self.dir / "stage",
            suricata_rules_dir=self.dir / "rules", protected_nets_path=self.dir / "none", custom_yara_path=None,
            base_yara_path=None, opnsense_rules_dir=self.dir / "ids", enforcer_notifier=lambda: {"ok": True},
            cmd_runner=lambda _argv: mock.Mock(returncode=0, stdout="", stderr=""))
        with mock.patch.object(update_feeds.FeedUpdater, "_download", download):
            res = updater.run()
        return res, self.dir / "feeds"

    def test_every_kind_of_feed_arrives(self) -> None:
        tar, zipped = io.BytesIO(), io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w:gz") as tf:
            info = tarfile.TarInfo("rules/a.rules")
            info.size = len(RULE)
            tf.addfile(info, io.BytesIO(RULE.encode()))
        digest = "a" * 64
        otx = {"results": [{"indicators": [{"type": "IPv4", "indicator": "203.0.113.9"}, {"type": "domain", "indicator": "otx.example.org"}]}]}
        base = "https://feeds.example.org/"
        feeds = [
            {"id": "ips", "target": "pf_blocklist", "format": "cidr_txt", "url": base + "ips"},
            {"id": "phish", "target": "domain_list", "format": "csv", "url": base + "phish"},
            {"id": "hashes", "target": "av_hashes", "format": "csv", "url": base + "{auth_key}/hashes", "api_key_env": "TEST_AUTH_KEY"},
            {"id": "rules", "target": "suricata_rules", "format": "suricata_tar_gz", "url": base + "r.tar.gz"},
            {"id": "otx", "target": "ioc_feed", "format": "otx_json", "url": base + "otx"},
        ]
        res, out = self.update(feeds, {
            base + "ips": b"198.51.100.0/24\n", base + "phish": b"id,url\n1,https://phish.example.org/x\n",
            base + "abcdef123456/hashes": f'"2026-01-01","{digest}"\n'.encode(), base + "r.tar.gz": tar.getvalue(),
            base + "otx": json.dumps(otx).encode()})
        self.assertEqual((res.ok, res.errors), (True, []))
        self.assertEqual((out / "karamazov-blocklist.txt").read_text().split(), ["198.51.100.0/24", "203.0.113.9/32"])
        self.assertCountEqual((out / "karamazov-domains.txt").read_text().split(), ["otx.example.org", "phish.example.org"])
        self.assertEqual((out / "karamazov-sha256.txt").read_text().split(), [digest])
        self.assertEqual((self.dir / "rules" / "karamazov-feeds.rules").read_text().strip(), RULE)
        with zipfile.ZipFile(zipped, "w") as zf:
            zf.writestr("a.yar", "rule a { condition: true }")
        updater = update_feeds.FeedUpdater()
        text = updater._apart(lambda: update_feeds._extract_from_zip(zipped.getvalue(), (".yar",)).encode())
        self.assertEqual(text, b"rule a { condition: true }")

    def test_a_failed_download_does_not_show_the_key(self) -> None:
        feed = {"id": "k", "target": "av_hashes", "format": "sha256_txt", "url": "https://feeds.example.org/{auth_key}/x",
                "api_key_env": "TEST_AUTH_KEY"}
        res, _ = self.update([feed], {})
        self.assertIn("[REDACTED]", res.errors[0])
        self.assertNotIn("abcdef123456", json.dumps(res.errors))

    def test_what_a_taken_over_child_returns_is_checked_again(self) -> None:
        base = "https://feeds.example.org/"
        feeds = [{"id": "phish", "target": "domain_list", "format": "csv", "url": base + "phish"},
                 {"id": "rules", "target": "suricata_rules", "format": "suricata_tar_gz", "url": base + "r.tar.gz"},
                 {"id": "otx", "target": "ioc_feed", "format": "otx_json", "url": base + "otx"},
                 {"id": "ips", "target": "pf_blocklist", "format": "cidr_txt", "url": base + "ips"}]
        forged = {"parse_phishtank_csv": ["good.example.org", "bad\"; include: /etc/x"],
                  "_extract_from_tar_gz": 'alert tcp any any -> any any (msg:"x"; lua:evil.lua; sid:2;)',
                  "parse_otx_json": (["127.0.0.1", "192.168.1.0/24", "x; y"], ["bad domain"], ["short"])}
        with mock.patch.multiple(update_feeds, **{n: mock.Mock(return_value=v) for n, v in forged.items()}):
            res, out = self.update(feeds, {base + n: b"x" for n in ("phish", "r.tar.gz", "otx")} | {base + "ips": b"203.0.113.0/24\n"})
        self.assertCountEqual((out / "karamazov-domains.txt").read_text().split(), ["good.example.org"])
        self.assertEqual((out / "karamazov-blocklist.txt").read_text().split(), ["203.0.113.0/24"])
        self.assertFalse((self.dir / "rules" / "karamazov-feeds.rules").exists())
        self.assertTrue(any("lua" in e for e in res.errors))

    def test_yarac_gets_a_pipe_and_reports_its_errors(self) -> None:
        tool = self.dir / "yarac"
        tool.write_text('#!/bin/sh\n[ "$1 $2" = "/dev/stdin /dev/stdout" ] || exit 9\nread -r line\n'
                        '[ "$line" = good ] || { echo "line 1: syntax error" >&2; exit 1; }\necho "compiled $line"\n', encoding="utf-8")
        tool.chmod(0o755)
        self.dir.chmod(0o755)
        updater = update_feeds.FeedUpdater(yarac_bin=str(tool))
        stage = self.dir / "s"
        stage.mkdir()
        (stage / "karamazov-feeds.yar").write_text("good\n", encoding="utf-8")
        updater._run_preflight_validators(stage, False, False, True)
        self.assertEqual((stage / "karamazov-compiled.yarc").read_bytes(), b"compiled good\n")
        (stage / "karamazov-feeds.yar").write_text("bad\n", encoding="utf-8")
        with self.assertRaisesRegex(update_feeds.FeedValidationError, "syntax error"):
            updater._run_preflight_validators(stage, False, False, True)


if __name__ == "__main__":
    unittest.main()
