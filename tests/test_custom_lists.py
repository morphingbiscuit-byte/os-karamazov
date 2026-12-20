"""The admin's own lists, rules and feeds: every line is checked and protected networks always win."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
ENFORCER = REPO_ROOT / "daemon" / "karamazov-enforcer"
for p in (SCRIPTS, ENFORCER):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import custom_lists  # noqa: E402
import karamazov_enforcer  # noqa: E402
import update_feeds  # noqa: E402

GOOD_RULE = 'alert tls any any -> any any (msg:"local test"; tls.sni; content:"bad.example"; sid:1000001; rev:1;)'


class TestIpList(unittest.TestCase):
    def test_accepts_addresses_and_cidrs_with_comments(self) -> None:
        rep = custom_lists.parse_ip_list("203.0.113.7  # scanner\n198.51.100.0/24\n2001:db8:beef::/48\n203.0.113.7\n")
        self.assertEqual(rep.accepted, ["203.0.113.7/32", "198.51.100.0/24", "2001:db8:beef::/48"])
        self.assertEqual(rep.skipped_count, 0)

    def test_protected_and_special_ranges_are_never_blocked(self) -> None:
        protected = [ipaddress.ip_network("198.51.100.0/24")]
        rep = custom_lists.parse_ip_list("198.51.100.9\n127.0.0.1\n0.0.0.0/1\n10.1.2.3\nnot-an-ip\n", protected)
        self.assertEqual(rep.accepted, [])
        self.assertEqual(rep.skipped_count, 5)
        joined = " ".join(rep.skipped)
        for reason in ("protected network", "special-use", "too broad", "private range", "not an IP"):
            self.assertIn(reason, joined)

    def test_private_ranges_need_internal_isolation(self) -> None:
        self.assertEqual(custom_lists.parse_ip_list("10.1.2.3", allow_internal=True).accepted, ["10.1.2.3/32"])


class TestOtherLists(unittest.TestCase):
    def test_domains_cover_urls_and_wildcards(self) -> None:
        rep = custom_lists.parse_domain_list("Bad.Example\n*.evil.example\nhttps://phish.example/login\nnot a domain\n")
        self.assertEqual(rep.accepted, ["bad.example", "evil.example", "phish.example"])
        self.assertEqual(rep.skipped_count, 1)

    def test_hashes(self) -> None:
        h = "A" * 64
        rep = custom_lists.parse_sha256_list(f"{h}  invoice.exe\n{h.lower()}\nabc\n")
        self.assertEqual(rep.accepted, ["a" * 64])
        self.assertEqual(rep.skipped_count, 1)

    def test_rules_need_local_sid_range_and_no_unsafe_keywords(self) -> None:
        rules = "\n".join(
            [
                GOOD_RULE,
                GOOD_RULE,  # duplicate sid
                GOOD_RULE.replace("1000001", "2000001"),  # outside local range
                'alert http any any -> any any (msg:"x"; lua:evil.lua; sid:1000002;)',
                "drop ip any any",  # not a rule
                "# comment",
            ]
        )
        rep = custom_lists.parse_local_rules(rules)
        self.assertEqual(rep.accepted, [GOOD_RULE])
        self.assertEqual(rep.skipped_count, 4)


class TestBuild(unittest.TestCase):
    def test_publishes_only_clean_entries_and_reports_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "ip.txt").write_text("203.0.113.7\n192.0.2.1\n", encoding="utf-8")
            (src / "domains.txt").write_text("bad.example\n", encoding="utf-8")
            (src / "local.rules").write_text(GOOD_RULE + "\n", encoding="utf-8")
            prot = root / "protected.conf"
            prot.write_text("192.0.2.0/24\n", encoding="utf-8")
            kwargs = dict(src_dir=src, out_dir=root / "out", rules_out=root / "local.rules", protected_nets_path=prot)

            res = custom_lists.build_custom_lists(**kwargs)
            self.assertEqual(sorted(res["changed"]), ["domains", "ip", "rules", "sha256"])
            self.assertEqual((root / "out" / "blocklist.txt").read_text(), "203.0.113.7/32\n")
            self.assertEqual(res["lists"]["ip"]["skipped"], 1)
            self.assertIn(GOOD_RULE, (root / "local.rules").read_text())
            self.assertEqual((root / "out" / "sha256.txt").read_text(), "")

            self.assertEqual(custom_lists.build_custom_lists(**kwargs)["changed"], [])

            check = custom_lists.build_custom_lists(**{**kwargs, "out_dir": root / "none"}, write=False)
            self.assertEqual(check["changed"], [])
            self.assertFalse((root / "none").exists())


class TestCustomFeeds(unittest.TestCase):
    def test_entries_are_sanitised(self) -> None:
        feeds = update_feeds.custom_feeds_to_manifest(
            [
                {"name": "MyIPs", "url": "https://lists.example/ips.txt", "type": "ip"},
                {"name": "myips", "url": "https://lists.example/dup.txt", "type": "ip"},
                {"name": "plain", "url": "http://lists.example/x", "type": "ip"},
                {"name": "steal", "url": "https://evil.example/{auth_key}", "type": "domain"},
                {"name": "bad name", "url": "https://lists.example/x", "type": "ip"},
                {"name": "kind", "url": "https://lists.example/x", "type": "shell"},
                {"name": "rules", "url": "https://lists.example/r.rules", "type": "suricata"},
            ]
        )
        self.assertEqual([(f["id"], f["target"]) for f in feeds], [("custom_myips", "pf_blocklist"), ("custom_rules", "suricata_rules")])
        self.assertTrue(all(f["max_bytes"] == update_feeds.CUSTOM_FEED_MAX_BYTES for f in feeds))

    def test_read_from_karamazov_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "karamazov.json"
            cfg.write_text(json.dumps({"feeds": {"custom": [{"name": "a", "url": "https://x.example/a", "type": "sha256"}]}}))
            self.assertEqual(update_feeds.load_custom_feeds(cfg)[0]["target"], "av_hashes")
            self.assertEqual(update_feeds.load_custom_feeds(Path(tmp) / "missing.json"), [])

    def test_custom_feed_goes_through_the_normal_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"feeds": []}))
            fetched: list[str] = []

            def fetcher(url: str, *_a: object, **_kw: object) -> bytes:
                fetched.append(url)
                return b"203.0.113.0/24\n10.0.0.1\n"

            updater = update_feeds.FeedUpdater(
                manifest_path=manifest,
                feeds_dir=root / "feeds",
                clamav_dir=root / "clamav",
                staging_root=root / "stage",
                suricata_rules_dir=root / "rules",
                protected_nets_path=root / "none.conf",
                custom_yara_path=None,
                base_yara_path=None,
                fetcher=fetcher,
                dns_resolver=lambda host, *a: ["93.184.216.34"],
                cmd_runner=lambda argv, *a, **k: mock.Mock(returncode=0, stdout="", stderr=""),
                enforcer_notifier=lambda: {"ok": True},
            )
            custom = update_feeds.custom_feeds_to_manifest([{"name": "mine", "url": "https://lists.example/ips.txt", "type": "ip"}])
            res = updater.run(custom_feeds=custom)
            self.assertTrue(res.ok, res.errors)
            self.assertEqual(fetched, ["https://lists.example/ips.txt"])
            self.assertEqual((root / "feeds" / "karamazov-blocklist.txt").read_text(), "203.0.113.0/24\n")
            self.assertEqual(res.metadata["feeds"]["custom_mine"]["status"], "updated")


class TestEnforcerCustomTable(unittest.TestCase):
    def test_reload_custom_table_uses_fixed_path(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str]) -> mock.Mock:
            calls.append(argv)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmp:
            prot = Path(tmp) / "p.conf"
            prot.write_text("")
            enf = karamazov_enforcer.KaramazovEnforcer(protected_nets_path=prot, cmd_runner=runner)
            res = enf.handle_command({"action": "reload_custom_table", "path": "/etc/passwd"})
        self.assertTrue(res["ok"], res)
        self.assertEqual(calls[-1][-1], karamazov_enforcer.CUSTOM_BLOCKLIST_PATH)
        self.assertIn("karamazov_custom_ban", calls[-1])


if __name__ == "__main__":
    unittest.main()
