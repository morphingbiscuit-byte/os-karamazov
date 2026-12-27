import ast
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
RULES_SURI_PATH = REPO_ROOT / "daemon" / "rules" / "suricata" / "karamazov-custom.rules"
RULES_YARA_PATH = REPO_ROOT / "daemon" / "rules" / "yara" / "karamazov-malware.yar"
MANIFEST_PATH = SCRIPTS_DIR / "feeds_manifest.json"
UPDATE_FEEDS_PATH = SCRIPTS_DIR / "update_feeds.py"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


class TestFeedManifestAndStaticRules(unittest.TestCase):
    def test_manifest_has_https_feeds_20_default_11_optional(self) -> None:
        self.assertTrue(MANIFEST_PATH.is_file(), f"Missing manifest: {MANIFEST_PATH}")
        raw_text = MANIFEST_PATH.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", raw_text)

        data = json.loads(raw_text)
        # Hand-written totals drift from the list (the description once said 23 feeds, 5 opt-in);
        # the description must not state counts at all.
        self.assertIsNone(re.search(r"\d", data.get("description", "")), data.get("description"))
        self.assertIsInstance(data, dict)
        feeds = data.get("feeds")
        self.assertIsInstance(feeds, list)
        self.assertEqual(len(feeds), 31)

        default_enabled = [f for f in feeds if f.get("enabled") is True]
        opt_in = [f for f in feeds if f.get("enabled") is False and f.get("opt_in") is True]
        self.assertEqual(len(default_enabled), 20)
        self.assertEqual(len(opt_in), 11)

        seen_ids: set[str] = set()
        valid_categories = {
            "ip_blocklist",
            "suricata_rules",
            "yara_rules",
            "hash_feed",
            "domain_blocklist",
            "clamav_sig",
            "ioc_feed",
        }
        valid_targets = {
            "pf_blocklist",
            "suricata_rules",
            "yara_compiled",
            "av_hashes",
            "domain_list",
            "clamav_db",
            "ioc_feed",
        }

        for feed in feeds:
            fid = feed["id"]
            self.assertRegex(fid, r"^[a-z0-9_]{3,48}\Z")
            self.assertNotIn(fid, seen_ids)
            seen_ids.add(fid)

            self.assertTrue(feed["name"])
            self.assertIn(feed["category"], valid_categories)
            self.assertIn(feed["target"], valid_targets)
            self.assertGreater(int(feed["max_bytes"]), 0)

            url = feed["url"]
            self.assertTrue(url.startswith("https://"), f"Non-HTTPS feed URL: {url}")

        for feed in default_enabled:
            self.assertFalse(feed.get("opt_in", False))
            self.assertFalse(feed.get("requires_api_key", False))

        # Every feed says under what terms it may be used, shown next to it in the UI.
        for feed in feeds:
            self.assertTrue(str(feed.get("license", "")).strip(), feed["id"])
            self.assertIn("homepage", feed, feed["id"])
            self.assertTrue(feed["homepage"] == "" or feed["homepage"].startswith("https://"), feed["id"])

    def test_suricata_custom_rules_syntax_sids_and_coverage(self) -> None:
        self.assertTrue(RULES_SURI_PATH.is_file(), f"Missing rules file: {RULES_SURI_PATH}")
        text = RULES_SURI_PATH.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", text)

        rule_lines = [
            ln.strip()
            for ln in text.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(rule_lines), 20)

        sid_re = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
        rev_re = re.compile(r"\brev\s*:\s*(\d+)\s*;")
        header_re = re.compile(
            r"^(alert|drop|reject|pass)\s+(tcp|udp|icmp|ip|http|tls|dns|quic|smb|tcp-pkt)\s+"
        )

        sids: list[int] = []
        for idx, rule in enumerate(rule_lines, start=1):
            self.assertRegex(rule, header_re, f"Invalid Suricata rule header on rule {idx}: {rule}")
            self.assertIn("(", rule, f"Missing '(' in rule {idx}")
            self.assertTrue(rule.endswith(")"), f"Rule {idx} must end with ')': {rule}")

            # Balanced parentheses outside quoted strings
            in_quotes = False
            escaped = False
            depth = 0
            for ch in rule:
                if escaped:
                    escaped = False
                    continue
                if ch == "\\" and in_quotes:
                    escaped = True
                    continue
                if ch == '"':
                    in_quotes = not in_quotes
                    continue
                if not in_quotes:
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        self.assertGreaterEqual(depth, 0, f"Unbalanced ')' in rule {idx}")
            self.assertFalse(in_quotes, f"Unclosed quote in rule {idx}")
            self.assertEqual(depth, 0, f"Unbalanced parens in rule {idx}")

            sid_m = sid_re.search(rule)
            self.assertIsNotNone(sid_m, f"Missing sid in rule {idx}")
            sid = int(sid_m.group(1))
            self.assertGreaterEqual(sid, 9100001)
            self.assertLessEqual(sid, 9199999)
            sids.append(sid)

            self.assertIsNotNone(rev_re.search(rule), f"Missing rev in rule {idx}")

        self.assertEqual(len(sids), len(set(sids)), "Duplicate Suricata SIDs detected")

        # Verify required protocol & exploit coverage
        for expected_token in (
            "ja4.hash",
            "tls.sni",
            "dns.query",
            "smb.share",
            "filestore",
            "${jndi:",
            "169.254.169.254",
            "<!ENTITY",
            "union",
            "|90 90 90 90",
            "/bin/sh",
            "/dev/tcp/",
        ):
            self.assertIn(expected_token.lower(), text.lower(), f"Missing Suricata coverage: {expected_token}")
        self.assertIn("sid:9100032;", text)

    def test_yara_malware_rules_magic_anchors_atoms_and_no_greedy_regex(self) -> None:
        self.assertTrue(RULES_YARA_PATH.is_file(), f"Missing YARA file: {RULES_YARA_PATH}")
        text = RULES_YARA_PATH.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", text)

        # Forbid unbounded greedy .* or .+ regexes anywhere in YARA rules
        self.assertNotRegex(text, r"/[^/\n]*\.\*[^/\n]*/")
        self.assertNotRegex(text, r"/[^/\n]*\.\+[^/\n]*/")

        # Parse individual rule blocks
        rule_header_re = re.compile(r"^rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{", re.MULTILINE)
        matches = list(rule_header_re.finditer(text))
        self.assertGreaterEqual(len(matches), 10)

        magic_markers = (
            "uint16(0)",
            "uint32(0)",
            "at 0",
            "in (0..",
            "filesize <",
        )
        str_lit_re = re.compile(r'^\s*\$[A-Za-z0-9_]+\s*=\s*"((?:[^"\\]|\\.)*)"')
        hex_lit_re = re.compile(r"^\s*\$[A-Za-z0-9_]+\s*=\s*\{([^}]+)\}")

        for idx, m in enumerate(matches):
            rule_name = m.group(1)
            start = m.start()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
            block = text[start:end]

            self.assertIn("meta:", block, f"{rule_name} missing meta:")
            self.assertIn("strings:", block, f"{rule_name} missing strings:")
            self.assertIn("condition:", block, f"{rule_name} missing condition:")

            cond_part = block.split("condition:", 1)[1]
            self.assertTrue(
                any(marker in cond_part for marker in magic_markers),
                f"{rule_name} lacks file-magic or structural anchor in condition",
            )

            # Check every literal/hex string atom is >= 4 bytes
            strings_part = block.split("strings:", 1)[1].split("condition:", 1)[0]
            for line in strings_part.splitlines():
                sm = str_lit_re.match(line)
                if sm:
                    unescaped = bytes(sm.group(1), "utf-8").decode("unicode_escape")
                    self.assertGreaterEqual(
                        len(unescaped),
                        4,
                        f"String atom < 4 bytes in {rule_name}: {line.strip()}",
                    )
                hm = hex_lit_re.match(line)
                if hm:
                    tokens = [t for t in hm.group(1).strip().split() if t != "??"]
                    self.assertGreaterEqual(
                        len(tokens),
                        4,
                        f"Hex atom < 4 bytes in {rule_name}: {line.strip()}",
                    )

        # Ensure key malware categories are covered
        for rule_substr in ("EICAR", "PE", "Office", "LNK", "ELF", "PDF", "Webshell"):
            self.assertIn(rule_substr.lower(), text.lower(), f"Missing YARA rule category: {rule_substr}")


class TestUpdateFeedsSafetyAndRollback(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.feeds_dir = self.root / "feeds"
        self.staging_root = self.root / "staging"
        self.rules_dir = self.root / "suricata_rules"
        self.protected_conf = self.root / "protected-nets.conf"
        self.protected_conf.write_text(
            "192.0.2.0/30 # ADMIN_NET\n"
            "198.51.100.53 # DNS_RESOLVER_IP\n"
            "198.51.100.10 # SYSLOG_SERVER_IP\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _mini_manifest(self) -> Path:
        manifest = {
            "version": 1,
            "feeds": [
                {
                    "id": "test_ip_list",
                    "name": "Test IP Blocklist",
                    "category": "ip_blocklist",
                    "target": "pf_blocklist",
                    "format": "cidr_txt",
                    "url": "https://feeds.example.org/blocklist.txt",
                    "enabled": True,
                    "opt_in": False,
                    "requires_api_key": False,
                    "max_bytes": 1048576,
                },
                {
                    "id": "test_suri_rules",
                    "name": "Test Suricata Rules",
                    "category": "suricata_rules",
                    "target": "suricata_rules",
                    "format": "suricata_rules",
                    "url": "https://feeds.example.org/custom.rules",
                    "enabled": True,
                    "opt_in": False,
                    "requires_api_key": False,
                    "max_bytes": 1048576,
                },
                {
                    "id": "test_yara_rules",
                    "name": "Test YARA Rules",
                    "category": "yara_rules",
                    "target": "yara_compiled",
                    "format": "yara",
                    "url": "https://feeds.example.org/malware.yar",
                    "enabled": True,
                    "opt_in": False,
                    "requires_api_key": False,
                    "max_bytes": 1048576,
                },
                {
                    "id": "test_hashes",
                    "name": "Test SHA256 Hashes",
                    "category": "hash_feed",
                    "target": "av_hashes",
                    "format": "sha256_txt",
                    "url": "https://feeds.example.org/hashes.txt",
                    "enabled": True,
                    "opt_in": False,
                    "requires_api_key": False,
                    "max_bytes": 1048576,
                },
                {
                    "id": "test_opt_in",
                    "name": "Optional Opt-In Feed",
                    "category": "ioc_feed",
                    "target": "ioc_feed",
                    "format": "json",
                    "url": "https://feeds.example.org/optin.json",
                    "enabled": False,
                    "opt_in": True,
                    "requires_api_key": True,
                    "max_bytes": 1048576,
                },
            ],
        }
        p = self.root / "manifest.json"
        p.write_text(json.dumps(manifest), encoding="utf-8")
        return p

    def test_no_shell_true_in_update_feeds_ast(self) -> None:
        self.assertTrue(UPDATE_FEEDS_PATH.is_file(), f"Missing {UPDATE_FEEDS_PATH}")
        src = UPDATE_FEEDS_PATH.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", src)
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        self.fail("shell=True is strictly forbidden in update_feeds.py")

    def test_atomic_stage_verify_swap_and_reload(self) -> None:
        import update_feeds  # noqa: E402

        manifest_path = self._mini_manifest()
        sample_hash = "a" * 64
        payloads = {
            "https://feeds.example.org/blocklist.txt": (
                b"# comment\n203.0.113.44\n198.51.100.200/32\n"
            ),
            "https://feeds.example.org/custom.rules": (
                b'alert http any any -> any any (msg:"Feed Test"; http.uri; content:"/evil"; sid:9200001; rev:1;)\n'
            ),
            "https://feeds.example.org/malware.yar": (
                b'rule Test_Yara_Feed {\n'
                b'  meta: author = "test"\n'
                b'  strings: $a = "MALWARE_TEST_ATOM"\n'
                b'  condition: uint16(0) == 0x5A4D and $a\n'
                b'}\n'
            ),
            "https://feeds.example.org/hashes.txt": (
                f"{sample_hash}\n".encode("utf-8")
            ),
        }
        cmd_calls: list[list[str]] = []
        stage_perms: list[int] = []
        pf_preflight_contents: list[str] = []

        def fake_fetcher(url: str, max_bytes: int, **_kwargs: object) -> bytes:
            self.assertIn(url, payloads)
            data = payloads[url]
            self.assertLessEqual(len(data), max_bytes)
            return data

        def fake_runner(argv: list[str]) -> object:
            cmd_calls.append(list(argv))
            # Check staging dir permissions during validation
            for item in self.staging_root.iterdir():
                if item.is_dir() and os.name != "nt":
                    stage_perms.append(stat.S_IMODE(item.stat().st_mode))
            if argv[0] == "pfctl" and argv[1] == "-nf":
                pf_conf_path = Path(argv[2])
                self.assertTrue(pf_conf_path.is_relative_to(self.staging_root))
                if not pf_preflight_contents:
                    self.assertFalse((self.feeds_dir / "karamazov-blocklist.txt").exists())
                pf_preflight_contents.append(pf_conf_path.read_text(encoding="utf-8"))
            if argv[0] == "yarac":
                Path(argv[-1]).write_bytes(b"YARC_COMPILED_MOCK")
            return type("Proc", (), {"returncode": 0, "stdout": "OK", "stderr": ""})()

        updater = update_feeds.FeedUpdater(
            manifest_path=manifest_path,
            feeds_dir=self.feeds_dir,
            staging_root=self.staging_root,
            clamav_dir=self.root / "clamav",
            suricata_rules_dir=self.rules_dir,
            protected_nets_path=self.protected_conf,
            fetcher=fake_fetcher,
            cmd_runner=fake_runner,
            dns_resolver=lambda host: ["203.0.113.10"],
        )

        res = updater.run(reload_suricata=True)
        self.assertTrue(res.ok, f"Expected update success, got errors: {res.errors}")
        self.assertEqual(res.updated_feeds, 4)
        self.assertEqual(len(pf_preflight_contents), 1)
        self.assertIn(str(self.staging_root), pf_preflight_contents[0])
        self.assertNotIn(str(self.feeds_dir), pf_preflight_contents[0])

        # Verify validators ran before swap and reload ran after
        cmd_heads = [c[0] for c in cmd_calls]
        self.assertIn("pfctl", cmd_heads)
        self.assertIn("suricata", cmd_heads)
        self.assertIn("yarac", cmd_heads)
        self.assertEqual(cmd_calls[-1][0], "configctl")

        if os.name != "nt" and stage_perms:
            self.assertTrue(all(m == 0o700 for m in stage_perms))

        # Active outputs exist
        self.assertIn("203.0.113.44/32", (self.feeds_dir / "karamazov-blocklist.txt").read_text(encoding="utf-8"))
        self.assertTrue((self.feeds_dir / "karamazov-pf-blocklist.conf").is_file())
        self.assertEqual((self.feeds_dir / "karamazov-compiled.yarc").read_bytes(), b"YARC_COMPILED_MOCK")
        self.assertIn(sample_hash, (self.feeds_dir / "karamazov-sha256.txt").read_text(encoding="utf-8"))
        self.assertIn("sid:9200001", (self.rules_dir / "karamazov-feeds.rules").read_text(encoding="utf-8"))
        meta = json.loads((self.feeds_dir / "feeds_metadata.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["active_feed_count"], 4)

        # Second update creates previous/ backup
        res2 = updater.run(reload_suricata=False)
        self.assertTrue(res2.ok)
        self.assertTrue((self.feeds_dir / "previous" / "karamazov-blocklist.txt").is_file())
        self.assertTrue((self.feeds_dir / "previous" / "karamazov-compiled.yarc").is_file())

    def test_auth_key_in_url_path_is_substituted_and_never_reported(self) -> None:
        import update_feeds  # noqa: E402

        secret = "k3y" + "0123456789abcdef"
        manifest_path = self.root / "keyed.json"
        manifest_path.write_text(json.dumps({"feeds": [
            {"id": "keyed_hashes", "target": "av_hashes", "format": "csv", "enabled": True,
             "requires_api_key": True, "api_key_env": "KARAMAZOV_TEST_ABUSECH_KEY",
             "url": "https://feeds.example.org/v2/files/exports/{auth_key}/recent.csv"},
            {"id": "plain_ips", "target": "pf_blocklist", "format": "cidr_txt", "enabled": True,
             "url": "https://feeds.example.org/blocklist.txt"},
        ]}), encoding="utf-8")
        seen: list[str] = []
        csv_body = (
            '# "first_seen_utc","sha256_hash","md5_hash"\n'
            '"2026-12-18 10:00:00","' + "d" * 64 + '","' + "e" * 32 + '"\n'
        ).encode("utf-8")

        def fetcher(url: str, max_bytes: int, **_kw: object) -> bytes:
            seen.append(url)
            if "/exports/" in url:
                if "fail" in os.environ.get("KARAMAZOV_TEST_MODE", ""):
                    raise update_feeds.FeedDownloadError(f"HTTPS download failed for {url}: HTTP Error 401")
                return csv_body
            return b"203.0.113.88\n"

        def updater() -> object:
            return update_feeds.FeedUpdater(
                manifest_path=manifest_path, feeds_dir=self.feeds_dir, staging_root=self.staging_root,
                suricata_rules_dir=self.rules_dir, protected_nets_path=self.protected_conf, fetcher=fetcher,
                cmd_runner=lambda argv: type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})(),
                dns_resolver=lambda host: ["203.0.113.10"], enforcer_notifier=lambda: {"ok": True},
            )

        with patch.dict(os.environ, {"KARAMAZOV_TEST_ABUSECH_KEY": secret}):
            res = updater().run(reload_suricata=False)
            self.assertTrue(res.ok, res.errors)
            self.assertIn(f"https://feeds.example.org/v2/files/exports/{secret}/recent.csv", seen)
            self.assertIn("d" * 64, (self.feeds_dir / "karamazov-sha256.txt").read_text(encoding="utf-8"))
            self.assertNotIn("e" * 32, (self.feeds_dir / "karamazov-sha256.txt").read_text(encoding="utf-8"))
            with patch.dict(os.environ, {"KARAMAZOV_TEST_MODE": "fail"}):
                res_fail = updater().run(reload_suricata=False)
            self.assertIn("keyed_hashes", res_fail.failed_feeds)
            self.assertFalse(any(secret in e for e in res_fail.errors), res_fail.errors)

        # Without a key the keyed feed is skipped, the rest still syncs, and no request is sent.
        seen.clear()
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("KARAMAZOV_TEST_ABUSECH_KEY", None)
            res_nokey = updater().run(reload_suricata=False)
        self.assertTrue(res_nokey.ok, res_nokey.errors)
        self.assertIn("keyed_hashes", res_nokey.failed_feeds)
        self.assertFalse(any("{auth_key}" in u or "/exports/" in u for u in seen))

    def test_rule_feed_already_loaded_by_opnsense_ids_is_skipped(self) -> None:
        import update_feeds  # noqa: E402

        ids_dir = self.root / "opnsense.rules"
        ids_dir.mkdir()
        (ids_dir / "emerging-malware.rules").write_text('alert ip any any -> any any (msg:"x"; sid:2000001; rev:1;)\n', encoding="utf-8")
        manifest_path = self.root / "ids.json"
        manifest_path.write_text(json.dumps({"feeds": [
            {"id": "et_dup", "target": "suricata_rules", "format": "suricata_rules", "enabled": True,
             "opnsense_ruleset_glob": "emerging-*.rules", "url": "https://feeds.example.org/et.rules"},
            {"id": "plain_ips", "target": "pf_blocklist", "format": "cidr_txt", "enabled": True,
             "url": "https://feeds.example.org/blocklist.txt"},
        ]}), encoding="utf-8")
        seen: list[str] = []

        def fetcher(url: str, max_bytes: int, **_kw: object) -> bytes:
            seen.append(url)
            return b"203.0.113.90\n"

        res = update_feeds.FeedUpdater(
            manifest_path=manifest_path, feeds_dir=self.feeds_dir, staging_root=self.staging_root,
            suricata_rules_dir=self.rules_dir, protected_nets_path=self.protected_conf, fetcher=fetcher,
            cmd_runner=lambda argv: type("P", (), {"returncode": 0, "stdout": "", "stderr": ""})(),
            dns_resolver=lambda host: ["203.0.113.10"], enforcer_notifier=lambda: {"ok": True},
            opnsense_rules_dir=ids_dir,
        ).run(reload_suricata=False)
        self.assertTrue(res.ok, res.errors)
        self.assertEqual(seen, ["https://feeds.example.org/blocklist.txt"])
        self.assertEqual(res.failed_feeds, [])
        self.assertEqual(res.metadata["feeds"]["et_dup"]["status"], "provided_by_opnsense_ids")

    def test_shipped_manifest_has_no_known_dead_default_feeds(self) -> None:
        manifest = json.loads((SCRIPTS_DIR / "feeds_manifest.json").read_text(encoding="utf-8"))
        feeds = {f["id"]: f for f in manifest["feeds"]}
        for fid, feed in feeds.items():
            if not feed.get("enabled"):
                continue
            url = feed["url"]
            # database.clamav.net refuses non-freshclam clients; abuse.ch exports need an Auth-Key since 2026-10-21.
            self.assertNotIn("database.clamav.net", url, fid)
            for legacy in ("urlhaus.abuse.ch/downloads/", "threatfox.abuse.ch/downloads/", "bazaar.abuse.ch/export/"):
                self.assertNotIn(legacy, url, fid)
            self.assertFalse(feed.get("requires_api_key"), f"{fid}: keyed feeds must be opt-in, not default")
        self.assertIn("/suricata-8.0/", feeds["et_open_suricata"]["url"])
        # 2026-12-20 liveness audit: FireHOL dropped its CINS and Binary Defense mirrors, HaGeZi moved
        # its NRD lists to hagezi/nrd, and FireHOL level2 duplicated feeds already shipped.
        all_urls = " ".join(f["url"] for f in manifest["feeds"])
        for gone in ("ci_badguys.ipset", "bds_atif.ipset", "dns-blocklists/main/wildcard/nrd", "firehol_level2"):
            self.assertNotIn(gone, all_urls)
        self.assertNotIn("firehol_level2", feeds)
        self.assertEqual(feeds["binary_defense_banlist"]["url"], "https://binarydefense.com/banlist.txt")
        self.assertTrue(feeds["abusech_feodo_ip"].get("allow_empty"), "Feodo is empty since Operation Endgame")

    def test_one_unreachable_feed_does_not_block_the_others(self) -> None:
        import update_feeds  # noqa: E402

        manifest_path = self._mini_manifest()
        good = {
            "https://feeds.example.org/blocklist.txt": b"203.0.113.77\n",
            "https://feeds.example.org/custom.rules": (
                b'alert http any any -> any any (msg:"New"; sid:9200003; rev:1;)\n'
            ),
            "https://feeds.example.org/hashes.txt": ("c" * 64 + "\n").encode("utf-8"),
        }

        notified: list[int] = []

        def fetcher(url: str, max_bytes: int, **_kw: object) -> bytes:
            if url not in good:
                # e.g. database.clamav.net answers 403 to anything that is not freshclam
                raise update_feeds.FeedDownloadError(f"HTTPS download failed for {url}: HTTP Error 403: Forbidden")
            return good[url]

        def runner(argv: list[str]) -> object:
            if argv[0] == "yarac":
                Path(argv[-1]).write_bytes(b"YARC")
            return type("Proc", (), {"returncode": 0, "stdout": "OK", "stderr": ""})()

        updater = update_feeds.FeedUpdater(
            manifest_path=manifest_path,
            feeds_dir=self.feeds_dir,
            staging_root=self.staging_root,
            suricata_rules_dir=self.rules_dir,
            protected_nets_path=self.protected_conf,
            fetcher=fetcher,
            cmd_runner=runner,
            enforcer_notifier=lambda: notified.append(1) or {"ok": True},
            dns_resolver=lambda host: ["203.0.113.10"],
        )
        res = updater.run(reload_suricata=False)
        self.assertTrue(res.ok, res.errors)
        self.assertEqual(len(res.failed_feeds), 1, res.failed_feeds)
        self.assertEqual(notified, [1], "enforcer must refresh <karamazov_feed_ban> after a blocklist swap")
        self.assertTrue(res.metadata["feed_table_reload"]["ok"])
        self.assertTrue(any("403" in e for e in res.errors), res.errors)
        self.assertIn("203.0.113.77/32", (self.feeds_dir / "karamazov-blocklist.txt").read_text(encoding="utf-8"))

        # When every feed fails, nothing is swapped and the run reports failure.
        all_fail = update_feeds.FeedUpdater(
            manifest_path=manifest_path,
            feeds_dir=self.feeds_dir,
            staging_root=self.staging_root,
            suricata_rules_dir=self.rules_dir,
            protected_nets_path=self.protected_conf,
            fetcher=lambda url, max_bytes, **_kw: (_ for _ in ()).throw(update_feeds.FeedDownloadError("down")),
            cmd_runner=runner,
            dns_resolver=lambda host: ["203.0.113.10"],
        )
        res_all = all_fail.run(reload_suricata=False)
        self.assertFalse(res_all.ok)
        self.assertIn("203.0.113.77/32", (self.feeds_dir / "karamazov-blocklist.txt").read_text(encoding="utf-8"))

    def test_a_list_that_fails_its_check_stays_and_the_others_are_replaced(self) -> None:
        import update_feeds  # noqa: E402

        manifest_path = self._mini_manifest()
        self.feeds_dir.mkdir(parents=True, exist_ok=True)
        self.rules_dir.mkdir(parents=True, exist_ok=True)

        good_blocklist = "203.0.113.99/32\n"
        good_yarc = b"GOOD_ACTIVE_YARC"
        good_rules = 'alert ip any any -> any any (msg:"GOOD"; sid:9200099; rev:1;)\n'

        def put_good() -> None:
            (self.feeds_dir / "karamazov-blocklist.txt").write_text(good_blocklist, encoding="utf-8")
            (self.feeds_dir / "karamazov-compiled.yarc").write_bytes(good_yarc)
            (self.rules_dir / "karamazov-feeds.rules").write_text(good_rules, encoding="utf-8")

        payloads = {
            "https://feeds.example.org/blocklist.txt": b"203.0.113.55\n",
            "https://feeds.example.org/custom.rules": (
                b'alert http any any -> any any (msg:"New"; sid:9200002; rev:1;)\n'
            ),
            "https://feeds.example.org/malware.yar": (
                b'rule New_Rule {\n'
                b'  meta: author = "t"\n'
                b'  strings: $a = "TEST_ATOM"\n'
                b'  condition: uint16(0) == 0x5A4D and $a\n'
                b'}\n'
            ),
            "https://feeds.example.org/hashes.txt": ("b" * 64 + "\n").encode("utf-8"),
        }

        for fail_tool in ("suricata", "yarac", "pfctl", "slow suricata"):
            put_good()
            calls: list[list[str]] = []

            def failing_runner(argv: list[str], target: str = fail_tool) -> object:
                calls.append(list(argv))
                if target == f"slow {argv[0]}":
                    raise subprocess.TimeoutExpired(argv, 300)
                if argv[0] == target:
                    return type("Proc", (), {"returncode": 1, "stdout": "", "stderr": f"{target} syntax error"})()
                if argv[0] == "yarac":
                    Path(argv[-1]).write_bytes(b"NEW_YARC")
                return type("Proc", (), {"returncode": 0, "stdout": "OK", "stderr": ""})()

            updater = update_feeds.FeedUpdater(
                manifest_path=manifest_path,
                feeds_dir=self.feeds_dir,
                staging_root=self.staging_root,
                suricata_rules_dir=self.rules_dir,
                protected_nets_path=self.protected_conf,
                fetcher=lambda url, max_bytes, **_kw: payloads[url],
                cmd_runner=failing_runner,
                dns_resolver=lambda host: ["203.0.113.10"],
            )
            res = updater.run(reload_suricata=True)
            self.assertTrue(res.ok, res.errors)
            self.assertEqual(len(res.errors), 1, res.errors)
            kept = {"blocklist": (self.feeds_dir / "karamazov-blocklist.txt").read_text(encoding="utf-8") == good_blocklist,
                    "yarc": (self.feeds_dir / "karamazov-compiled.yarc").read_bytes() == good_yarc,
                    "rules": (self.rules_dir / "karamazov-feeds.rules").read_text(encoding="utf-8") == good_rules}
            failed = {"suricata": "rules", "slow suricata": "rules", "yarac": "yarc", "pfctl": "blocklist"}[fail_tool]
            self.assertEqual({k for k, v in kept.items() if v}, {failed}, fail_tool)
            self.assertEqual(any(c[0] == "configctl" for c in calls), failed != "rules", "Suricata reloads only for new rules")
            self.assertEqual(res.metadata["feeds"][{"rules": "test_suri_rules", "yarc": "test_yara_rules",
                                                    "blocklist": "test_ip_list"}[failed]]["status"], "failed")
        put_good()

        # Mid-swap OSError triggers automatic rollback to previous working files
        def ok_runner(argv: list[str]) -> object:
            if argv[0] == "yarac":
                Path(argv[-1]).write_bytes(b"NEW_YARC_SHOULD_ROLLBACK")
            return type("Proc", (), {"returncode": 0, "stdout": "OK", "stderr": ""})()

        updater_ok = update_feeds.FeedUpdater(
            manifest_path=manifest_path,
            feeds_dir=self.feeds_dir,
            staging_root=self.staging_root,
            suricata_rules_dir=self.rules_dir,
            protected_nets_path=self.protected_conf,
            fetcher=lambda url, max_bytes, **_kw: payloads[url],
            cmd_runner=ok_runner,
            dns_resolver=lambda host: ["203.0.113.10"],
        )
        real_replace = os.replace
        replace_count = 0

        def flaky_replace(src: object, dst: object) -> None:
            nonlocal replace_count
            if Path(str(dst)) == self.feeds_dir / "karamazov-compiled.yarc" and not replace_count:
                replace_count += 1
                raise OSError("Simulated disk full mid-swap")
            real_replace(src, dst)

        with patch("update_feeds.os.replace", side_effect=flaky_replace):
            res_swap = updater_ok.run(reload_suricata=True)
        self.assertFalse(res_swap.ok)
        self.assertEqual((self.feeds_dir / "karamazov-blocklist.txt").read_text(encoding="utf-8"), good_blocklist)
        self.assertEqual((self.feeds_dir / "karamazov-compiled.yarc").read_bytes(), good_yarc)
        self.assertEqual((self.rules_dir / "karamazov-feeds.rules").read_text(encoding="utf-8"), good_rules)

    def test_ssrf_https_only_protected_cidr_stripping_and_integrity_checks(self) -> None:
        import update_feeds  # noqa: E402

        # 1. Non-HTTPS schemes and private/SSRF targets rejected
        bad_urls = [
            "http://feeds.example.org/list.txt",
            "file:///etc/passwd",
            "ftp://feeds.example.org/list.txt",
            "https://127.0.0.1/list.txt",
            "https://[::1]/list.txt",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.5/feed.txt",
            "https://192.168.1.1/feed.txt",
            "https://localhost/feed.txt",
            "https://user:pass@feeds.example.org/feed.txt",
        ]
        for bad in bad_urls:
            with self.assertRaises(update_feeds.FeedSecurityError, msg=f"Should reject {bad}"):
                update_feeds.validate_feed_url(bad, dns_resolver=lambda _h: ["203.0.113.10"])

        # DNS resolution pointing to loopback/metadata/RFC1918 rejected
        for ssrf_ip in ("127.0.0.1", "169.254.169.254", "172.16.0.1", "::1", "::ffff:127.0.0.1"):
            with self.assertRaises(update_feeds.FeedSecurityError):
                update_feeds.validate_feed_url(
                    "https://evil-rebind.example.org/feed.txt",
                    dns_resolver=lambda _h, ip=ssrf_ip: [ip],
                )

        # Redirect validator rejects downgrade or SSRF target
        with self.assertRaises(update_feeds.FeedSecurityError):
            update_feeds.validate_feed_url(
                "http://feeds.example.org/downgraded.txt",
                dns_resolver=lambda _h: ["203.0.113.10"],
            )
        with self.assertRaises(update_feeds.FeedSecurityError):
            update_feeds.validate_feed_url(
                "https://internal.example.org/secret",
                dns_resolver=lambda _h: ["169.254.169.254"],
            )

        # 2. Protected & RFC1918/loopback CIDRs stripped from IP feeds
        protected = update_feeds.load_protected_nets(self.protected_conf)
        raw_ip_feed = (
            "# Header comment\n"
            "203.0.113.44\n"
            "127.0.0.1\n"
            "169.254.169.254\n"
            "10.0.0.0/24\n"
            "172.16.20.5\n"
            "192.168.1.0/24\n"
            "192.0.2.1\n"          # overlaps protected 192.0.2.0/30
            "192.0.2.0/24\n"       # supernet overlapping protected 192.0.2.0/30
            "198.51.100.53\n"      # protected DNS_RESOLVER_IP
            "2001:db8:bad::1\n"
        )
        cidrs, stripped = update_feeds.parse_and_filter_ip_blocklist(raw_ip_feed, protected)
        self.assertEqual(cidrs, ["203.0.113.44/32", "2001:db8:bad::1/128"])
        self.assertEqual(stripped, 8)

        # Spamhaus '; SBL...' comments and DShield TSV format
        spamhaus_raw = "203.0.113.0/24 ; SBL123456\n192.0.2.0/30 ; SBL999\n"
        sh_cidrs, sh_stripped = update_feeds.parse_and_filter_ip_blocklist(spamhaus_raw, protected)
        self.assertEqual(sh_cidrs, ["203.0.113.0/24"])
        self.assertEqual(sh_stripped, 1)

        dshield_raw = "203.0.113.0\t203.0.113.255\t24\t100\n"
        ds_cidrs, ds_stripped = update_feeds.parse_and_filter_ip_blocklist(
            dshield_raw, protected, fmt="dshield_tsv"
        )
        self.assertEqual(ds_cidrs, ["203.0.113.0/24"])
        self.assertEqual(ds_stripped, 0)

        # Rejects HTML error page & injection garbage
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds.parse_and_filter_ip_blocklist("<!DOCTYPE html><html>502</html>", protected)
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds.parse_and_filter_ip_blocklist("203.0.113.4; rm -rf /\n", protected)
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds.parse_and_filter_ip_blocklist("203.0.113.4 | cat /etc/passwd\n", protected)

        # 3. Oversized download, SHA-256 mismatch, and signature failure rejected
        manifest = {
            "version": 1,
            "feeds": [
                {
                    "id": "oversize_feed",
                    "name": "Oversize",
                    "category": "ip_blocklist",
                    "target": "pf_blocklist",
                    "format": "cidr_txt",
                    "url": "https://feeds.example.org/big.txt",
                    "enabled": True,
                    "opt_in": False,
                    "requires_api_key": False,
                    "max_bytes": 32,
                }
            ],
        }
        m_path = self.root / "oversize_manifest.json"
        m_path.write_text(json.dumps(manifest), encoding="utf-8")
        updater_big = update_feeds.FeedUpdater(
            manifest_path=m_path,
            feeds_dir=self.feeds_dir,
            staging_root=self.staging_root,
            suricata_rules_dir=self.rules_dir,
            protected_nets_path=self.protected_conf,
            fetcher=lambda _u, max_bytes, **_kw: (_ for _ in ()).throw(
                update_feeds.FeedDownloadError("exceeds max_bytes")
            ),
            dns_resolver=lambda _h: ["203.0.113.10"],
        )
        self.assertFalse(updater_big.run().ok)

    def test_archive_extraction_fetcher_bounds_and_explicit_rollback(self) -> None:
        import io
        import tarfile
        import urllib.request
        import zipfile
        import update_feeds  # noqa: E402

        # 1. Tar.gz Suricata rules + ZIP YARA bundle extraction
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
            rule_bytes = b'alert ip any any -> any any (msg:"Tar Rule"; sid:9200101; rev:1;)\n'
            info = tarfile.TarInfo("rules/karamazov.rules")
            info.size = len(rule_bytes)
            tf.addfile(info, io.BytesIO(rule_bytes))

        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr(
                "core/test.yar",
                'rule Zip_Yara {\n  meta: author="t"\n  strings: $a="ZIP_YARA_ATOM"\n  condition: uint16(0)==0x5A4D and $a\n}\n',
            )

        manifest = {
            "version": 1,
            "feeds": [
                {
                    "id": "tar_rules",
                    "name": "Tar Rules",
                    "category": "suricata_rules",
                    "target": "suricata_rules",
                    "format": "suricata_tar_gz",
                    "url": "https://feeds.example.org/rules.tar.gz",
                    "enabled": True,
                    "opt_in": False,
                    "requires_api_key": False,
                    "max_bytes": 1048576,
                },
                {
                    "id": "zip_yara",
                    "name": "Zip YARA",
                    "category": "yara_rules",
                    "target": "yara_compiled",
                    "format": "yara_bundle",
                    "url": "https://feeds.example.org/yara.zip",
                    "enabled": True,
                    "opt_in": False,
                    "requires_api_key": False,
                    "max_bytes": 1048576,
                },
            ],
        }
        m_path = self.root / "archive_manifest.json"
        m_path.write_text(json.dumps(manifest), encoding="utf-8")

        def ok_runner(argv: list[str]) -> object:
            if argv[0] == "yarac":
                Path(argv[-1]).write_bytes(b"COMPILED_ZIP_YARA")
            return type("Proc", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        updater = update_feeds.FeedUpdater(
            manifest_path=m_path,
            feeds_dir=self.feeds_dir,
            staging_root=self.staging_root,
            suricata_rules_dir=self.rules_dir,
            protected_nets_path=self.protected_conf,
            fetcher=lambda u, _m, **_kw: tar_buf.getvalue() if u.endswith(".tar.gz") else zip_buf.getvalue(),
            cmd_runner=ok_runner,
            dns_resolver=lambda _h: ["203.0.113.10"],
        )
        res = updater.run()
        self.assertTrue(res.ok, f"Archive run failed: {res.errors}")
        self.assertIn("sid:9200101", (self.rules_dir / "karamazov-feeds.rules").read_text(encoding="utf-8"))
        self.assertEqual((self.feeds_dir / "karamazov-compiled.yarc").read_bytes(), b"COMPILED_ZIP_YARA")

        # 2. Explicit rollback_feeds restores previous/ snapshot
        prev_dir = self.feeds_dir / "previous"
        prev_dir.mkdir(parents=True, exist_ok=True)
        (prev_dir / "karamazov-compiled.yarc").write_bytes(b"PRIOR_YARC")
        (prev_dir / "karamazov-feeds.rules").write_text(
            'alert ip any any -> any any (msg:"Prior"; sid:9200000; rev:1;)\n',
            encoding="utf-8",
        )
        restored = updater.rollback_feeds()
        self.assertIn("karamazov-compiled.yarc", restored)
        self.assertEqual((self.feeds_dir / "karamazov-compiled.yarc").read_bytes(), b"PRIOR_YARC")
        self.assertIn("sid:9200000", (self.rules_dir / "karamazov-feeds.rules").read_text(encoding="utf-8"))

        # 3. _SSRFGuardedRedirectHandler blocks redirect depth > MAX_REDIRECTS & non-HTTPS
        handler = update_feeds._SSRFGuardedRedirectHandler(
            dns_resolver=lambda _h: ["203.0.113.10"],
            max_redirects=2,
        )
        dummy_req = urllib.request.Request("https://feeds.example.org/a")
        handler.redirect_request(dummy_req, None, 302, "Found", {}, "https://feeds.example.org/b")
        handler.redirect_request(dummy_req, None, 302, "Found", {}, "https://feeds.example.org/c")
        with self.assertRaises(update_feeds.FeedSecurityError):
            handler.redirect_request(dummy_req, None, 302, "Found", {}, "https://feeds.example.org/d")

        # 4. Broken Suricata syntax rejected before calling suricata -T
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds.validate_suricata_rule_syntax('alert ip any any -> any any (msg:"Broken"; sid:1')

        # 5. default_https_fetcher enforces streaming max_bytes limit
        class _FakeResp:
            headers = {"Content-Length": "10"}

            def __init__(self) -> None:
                self._chunks = [b"A" * 30, b"B" * 30, b""]

            def read1(self, _n: int) -> bytes:
                return self._chunks.pop(0)

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

        class _FakeOpener:
            def open(self, _req: object, timeout: float = 0.0) -> _FakeResp:
                return _FakeResp()

        with patch("update_feeds.urllib.request.build_opener", return_value=_FakeOpener()):
            with self.assertRaises(update_feeds.FeedDownloadError):
                update_feeds.default_https_fetcher(
                    "https://feeds.example.org/big.txt",
                    max_bytes=20,
                    dns_resolver=lambda _h: ["203.0.113.10"],
                )

        # 6. allow_local_test=True permits mocked local HTTPS URLs
        parsed = update_feeds.validate_feed_url("https://127.0.0.1:8443/feed.txt", allow_local_test=True)
        self.assertEqual(parsed.hostname, "127.0.0.1")

    def test_feed_rules_cannot_open_files_or_switch_detection_off(self) -> None:
        import update_feeds

        rule = 'rule p { strings: $a = "include \\"x\\"" $include = "abcd" condition: any of them }\n'
        self.assertEqual(update_feeds.validate_yara_source_syntax(rule), rule)
        for inc in ('include "/etc/passwd"\n', 'include/* x */"/etc/passwd"\n', 'include // x\n"/etc/passwd"\n'):
            for text in (inc + rule, rule + inc):
                with self.assertRaises(update_feeds.FeedValidationError):
                    update_feeds.validate_yara_source_syntax(text)

        alert = 'alert tcp any any -> any any (msg:"a"; sid:1;)'
        skip = 'pass ip any any -> any any (msg:"b"; sid:2;)'
        with self.assertLogs(update_feeds.LOGGER, "WARNING"):
            self.assertEqual(update_feeds.drop_pass_rules([alert, skip], "test"), [alert])
        with self.assertLogs(update_feeds.LOGGER, "WARNING"), self.assertRaises(update_feeds.FeedValidationError):
            update_feeds.drop_pass_rules([skip], "test")
        # the owner's own rules may contain pass
        self.assertEqual(update_feeds.validate_suricata_rule_syntax(skip), [skip])

    def test_review_fixes_ssrf_toctou_archives_clamav_optin_yara_and_reload_rollback(self) -> None:
        import io
        import ssl
        import tarfile
        import urllib.request
        import zipfile
        import update_feeds  # noqa: E402

        # 1. IPv6 scope IDs (%25eth0, %eth0), 0.0.0.0/8, 64:ff9b::/96, 2002::/16 rejected
        for bad_ssrf in (
            "https://[fe80::1%25eth0]/feed.txt",
            "https://[fe80::1%eth0]/feed.txt",
            "https://0.1.2.3/feed.txt",
            "https://[64:ff9b::127.0.0.1]/feed.txt",
            "https://[2002:7f00:0001::]/feed.txt",
        ):
            with self.assertRaises(update_feeds.FeedSecurityError, msg=f"Should reject {bad_ssrf}"):
                update_feeds.validate_feed_url(bad_ssrf, dns_resolver=lambda _h: ["203.0.113.10"])

        # 2. Cross-host redirect strips Authorization / Key / X-Apikey / Cookie headers
        pinned: dict[str, str] = {"feeds.example.org": "203.0.113.10"}
        redir_handler = update_feeds._SSRFGuardedRedirectHandler(
            dns_resolver=lambda _h: ["203.0.113.20"],
            pinned_ips=pinned,
        )
        auth_req = urllib.request.Request(
            "https://feeds.example.org/list",
            headers={
                "Authorization": "Bearer secret-tok",
                "Key": "abuse-key",
                "X-Apikey": "vt-key",
                "Cookie": "sid=abc",
                "User-Agent": "os-karamazov",
            },
        )
        new_req = redir_handler.redirect_request(
            auth_req, None, 302, "Found", {}, "https://cdn.other.example/list"
        )
        self.assertIsNotNone(new_req)
        assert new_req is not None
        lower_hdrs = {k.lower(): v for k, v in new_req.header_items()}
        self.assertNotIn("authorization", lower_hdrs)
        self.assertNotIn("key", lower_hdrs)
        self.assertNotIn("x-apikey", lower_hdrs)
        self.assertNotIn("cookie", lower_hdrs)
        self.assertEqual(pinned.get("cdn.other.example"), ["203.0.113.20"])

        # 3. _PinnedHTTPSConnection connects TCP to pinned IP while preserving SNI server_hostname
        conn_targets: list[tuple[str, int]] = []
        sni_hosts: list[str] = []

        class _FakeRawSock:
            def close(self) -> None:
                pass

        class _FakeCtx:
            def wrap_socket(self, sock: object, server_hostname: str = "") -> object:
                sni_hosts.append(server_hostname)
                return sock

        def fake_create_conn(addr: tuple[str, int], *_args: object, **_kwargs: object) -> _FakeRawSock:
            conn_targets.append(addr)
            return _FakeRawSock()

        pinned_conn = update_feeds._PinnedHTTPSConnection(
            "feeds.example.org",
            port=443,
            pinned_ips={"feeds.example.org": ["203.0.113.55"]},
            context=ssl.create_default_context(),
        )
        pinned_conn._context = _FakeCtx()  # type: ignore[assignment]
        with patch("update_feeds.socket.create_connection", side_effect=fake_create_conn):
            pinned_conn.connect()
        self.assertEqual(conn_targets, [("203.0.113.55", 443)])
        self.assertEqual(sni_hosts, ["feeds.example.org"])

        # 4. Archive traversal, symlinks, and decompression-bomb ratio rejection (no getmembers)
        bad_tar_trav = io.BytesIO()
        with tarfile.open(fileobj=bad_tar_trav, mode="w:gz") as tf:
            b = b'alert ip any any -> any any (msg:"x"; sid:1; rev:1;)\n'
            ti = tarfile.TarInfo("../evil.rules")
            ti.size = len(b)
            tf.addfile(ti, io.BytesIO(b))
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds._extract_from_tar_gz(bad_tar_trav.getvalue(), (".rules",))

        bad_tar_sym = io.BytesIO()
        with tarfile.open(fileobj=bad_tar_sym, mode="w:gz") as tf:
            ti = tarfile.TarInfo("rules/link.rules")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds._extract_from_tar_gz(bad_tar_sym.getvalue(), (".rules",))

        bomb_tar = io.BytesIO()
        with tarfile.open(fileobj=bomb_tar, mode="w:gz") as tf:
            big_rules = b"#" * (1500 * 1024)
            ti = tarfile.TarInfo("rules/bomb.rules")
            ti.size = len(big_rules)
            tf.addfile(ti, io.BytesIO(big_rules))
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds._extract_from_tar_gz(bomb_tar.getvalue(), (".rules",))

        bad_zip_trav = io.BytesIO()
        with zipfile.ZipFile(bad_zip_trav, "w") as zf:
            zf.writestr("../evil.yar", "rule x { condition: false }")
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds._extract_from_zip(bad_zip_trav.getvalue(), (".yar",))

        bad_zip_sym = io.BytesIO()
        with zipfile.ZipFile(bad_zip_sym, "w") as zf:
            zi = zipfile.ZipInfo("evil_link.yar")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, "/etc/passwd")
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds._extract_from_zip(bad_zip_sym.getvalue(), (".yar",))

        bomb_zip = io.BytesIO()
        with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bomb.yar", b"A" * (1500 * 1024))
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds._extract_from_zip(bomb_zip.getvalue(), (".yar",))

        # 5. Suricata forbidden keywords (lua:, dataset:) rejected; quoted "lua:" allowed
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds.validate_suricata_rule_syntax(
                'alert http any any -> any any (msg:"Bad"; lua:evil.lua; sid:9200201; rev:1;)'
            )
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds.validate_suricata_rule_syntax(
                'alert http any any -> any any (msg:"Bad"; dataset:set,foo; sid:9200202; rev:1;)'
            )
        ok_quoted = update_feeds.validate_suricata_rule_syntax(
            'alert http any any -> any any (msg:"Quoted"; http.uri; content:"lua:test"; sid:9200203; rev:1;)'
        )
        self.assertEqual(len(ok_quoted), 1)

        # 6. YARA import hoisting & comment/regex braces tolerance
        yara_a = 'import "pe"\n// comment with { brace\nrule A {\n strings: $a = "ABCD" $r = /ab{1,3}cd/\n condition: pe.is_pe and $a and $r\n}'
        yara_b = 'import "pe"\nimport "hash"\nrule B {\n strings: $b = "{EFGH}"\n condition: uint16(0)==0x5A4D and $b\n}'
        update_feeds.validate_yara_source_syntax(yara_a)
        update_feeds.validate_yara_source_syntax(yara_b)
        hoisted = update_feeds.hoist_yara_imports([yara_a, yara_b])
        self.assertTrue(hoisted.startswith('import "pe"\nimport "hash"\n'))
        self.assertEqual(hoisted.count('import "pe"'), 1)

        # 7. ClamAV, OTX, PhishTank and AbuseIPDB Key header
        clam_dir = self.root / "clamav"
        opt_manifest = {
            "version": 1,
            "feeds": [
                {
                    "id": "clamav_hdb",
                    "name": "ClamAV HDB",
                    "category": "clamav_sig",
                    "target": "clamav_db",
                    "format": "clamav_hdb",
                    "url": "https://feeds.example.org/test.hdb",
                    "enabled": True,
                    "opt_in": False,
                    "requires_api_key": False,
                    "max_bytes": 1048576,
                },
                {
                    "id": "abuseipdb_blacklist",
                    "name": "AbuseIPDB",
                    "category": "ip_blocklist",
                    "target": "pf_blocklist",
                    "format": "cidr_txt",
                    "url": "https://api.abuseipdb.com/api/v2/blacklist",
                    "enabled": False,
                    "opt_in": True,
                    "requires_api_key": True,
                    "api_key_env": "ABUSEIPDB_API_KEY",
                    "auth_header": "Key",
                    "max_bytes": 1048576,
                },
                {
                    "id": "alienvault_otx",
                    "name": "OTX",
                    "category": "ioc_feed",
                    "target": "ioc_feed",
                    "format": "otx_json",
                    "url": "https://otx.alienvault.com/api/v1/pulses/subscribed",
                    "enabled": False,
                    "opt_in": True,
                    "requires_api_key": True,
                    "api_key_env": "OTX_API_KEY",
                    "auth_header": "X-OTX-API-KEY",
                    "max_bytes": 1048576,
                },
                {
                    "id": "phishtank_verified",
                    "name": "PhishTank",
                    "category": "domain_blocklist",
                    "target": "domain_list",
                    "format": "csv",
                    "url": "https://data.phishtank.com/data/online-valid.csv",
                    "enabled": False,
                    "opt_in": True,
                    "requires_api_key": False,
                    "max_bytes": 1048576,
                },
            ],
        }
        opt_m_path = self.root / "opt_manifest.json"
        opt_m_path.write_text(json.dumps(opt_manifest), encoding="utf-8")

        sha_sample_1 = "c" * 64
        seen_headers: dict[str, dict[str, str]] = {}
        opt_payloads = {
            "https://feeds.example.org/test.hdb": f"{'e'*32}:1024:Karamazov.Test.Trojan\n".encode("utf-8"),
            "https://api.abuseipdb.com/api/v2/blacklist": b"203.0.113.88\n",
            "https://otx.alienvault.com/api/v1/pulses/subscribed": json.dumps({
                "results": [{
                    "indicators": [
                        {"type": "IPv4", "indicator": "198.51.100.88"},
                        {"type": "domain", "indicator": "otx-c2.example"},
                        {"type": "FileHash-SHA256", "indicator": sha_sample_1},
                    ]
                }]
            }).encode("utf-8"),
            "https://data.phishtank.com/data/online-valid.csv": (
                "phish_id,url,phish_detail_url\n"
                "101,https://login-phish.example/auth,https://phishtank.example/101\n"
            ).encode("utf-8"),
        }

        def opt_fetcher(url: str, _m: int, headers: dict[str, str] | None = None) -> bytes:
            seen_headers[url] = dict(headers or {})
            return opt_payloads[url]

        # One key from the environment, the other from the key file, as an administrator stores it.
        keys = self.root / "keys"
        keys.mkdir()
        (keys / "otx_api_key").write_text("key-for-otx\n", encoding="utf-8")
        with patch.dict(os.environ, {"ABUSEIPDB_API_KEY": "key-for-abuse"}), \
                patch.object(update_feeds, "API_KEY_DIR", keys):
            opt_updater = update_feeds.FeedUpdater(
                manifest_path=opt_m_path,
                feeds_dir=self.feeds_dir,
                clamav_dir=clam_dir,
                staging_root=self.staging_root,
                suricata_rules_dir=self.rules_dir,
                protected_nets_path=self.protected_conf,
                fetcher=opt_fetcher,
                cmd_runner=lambda _a: type("Proc", (), {"returncode": 0, "stdout": "", "stderr": ""})(),
                dns_resolver=lambda _h: ["203.0.113.10"],
            )
            opt_res = opt_updater.run(include_opt_in=True)

        self.assertTrue(opt_res.ok, f"Opt-in update failed: {opt_res.errors}")
        self.assertEqual(opt_res.updated_feeds, 4)
        self.assertEqual(
            seen_headers["https://api.abuseipdb.com/api/v2/blacklist"],
            {"Key": "key-for-abuse"},
        )
        self.assertEqual(
            seen_headers["https://otx.alienvault.com/api/v1/pulses/subscribed"],
            {"X-OTX-API-KEY": "key-for-otx"},
        )
        bl_text = (self.feeds_dir / "karamazov-blocklist.txt").read_text(encoding="utf-8")
        self.assertIn("203.0.113.88/32", bl_text)
        self.assertIn("198.51.100.88/32", bl_text)
        dom_text = (self.feeds_dir / "karamazov-domains.txt").read_text(encoding="utf-8")
        self.assertIn("otx-c2.example", dom_text)
        self.assertIn("login-phish.example", dom_text)
        hash_text = (self.feeds_dir / "karamazov-sha256.txt").read_text(encoding="utf-8")
        self.assertIn(sha_sample_1, hash_text)
        self.assertTrue((clam_dir / "karamazov-clamav.hdb").is_file())

        # 8. reload_suricata failure triggers automatic rollback
        suri_manifest = {
            "version": 1,
            "feeds": [
                {
                    "id": "suri_reload_test",
                    "name": "Suri",
                    "category": "suricata_rules",
                    "target": "suricata_rules",
                    "format": "suricata_rules",
                    "url": "https://feeds.example.org/reload.rules",
                    "enabled": True,
                    "opt_in": False,
                    "requires_api_key": False,
                    "max_bytes": 1048576,
                }
            ],
        }
        sm_path = self.root / "suri_reload_manifest.json"
        sm_path.write_text(json.dumps(suri_manifest), encoding="utf-8")
        prior_rule = 'alert ip any any -> any any (msg:"PRIOR_RULE"; sid:9200500; rev:1;)\n'
        (self.rules_dir / "karamazov-feeds.rules").write_text(prior_rule, encoding="utf-8")

        def reload_fail_runner(argv: list[str]) -> object:
            if argv[0] == "configctl":
                return type("Proc", (), {"returncode": 1, "stdout": "", "stderr": "reload error"})()
            return type("Proc", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        rel_updater = update_feeds.FeedUpdater(
            manifest_path=sm_path,
            feeds_dir=self.feeds_dir,
            clamav_dir=clam_dir,
            staging_root=self.staging_root,
            suricata_rules_dir=self.rules_dir,
            protected_nets_path=self.protected_conf,
            fetcher=lambda _u, _m, **_kw: b'alert ip any any -> any any (msg:"NEW_RULE"; sid:9200501; rev:1;)\n',
            cmd_runner=reload_fail_runner,
            dns_resolver=lambda _h: ["203.0.113.10"],
        )
        rel_res = rel_updater.run(reload_suricata=True)
        self.assertFalse(rel_res.ok)
        self.assertTrue(rel_res.rolled_back)
        self.assertEqual((self.rules_dir / "karamazov-feeds.rules").read_text(encoding="utf-8"), prior_rule)


class TestFeedGuards(unittest.TestCase):
    """Last good copies, sudden-shrink rejection, and entries no feed may block."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.feeds_dir = self.root / "feeds"
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps({"version": 1, "feeds": [
            {"id": "ips", "target": "pf_blocklist", "format": "cidr_txt", "enabled": True,
             "url": "https://feeds.example.org/ips.txt", "max_bytes": 1048576, "update_interval_hours": 12},
            {"id": "doms", "target": "domain_list", "format": "domain_txt", "enabled": True,
             "url": "https://feeds.example.org/doms.txt", "max_bytes": 1048576},
            {"id": "maybe_empty", "target": "pf_blocklist", "format": "cidr_txt", "enabled": True, "allow_empty": True,
             "url": "https://feeds.example.org/empty.txt", "max_bytes": 1048576},
        ]}), encoding="utf-8")
        self.payloads: dict[str, bytes] = {}

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run(self, fail: str = "", **kw: object):
        import update_feeds  # noqa: E402

        def fetcher(url: str, max_bytes: int, **_kw: object) -> bytes:
            if url not in self.payloads:
                raise update_feeds.FeedDownloadError(f"HTTPS download failed for {url}: timed out")
            return self.payloads[url]

        def runner(argv: list[str]) -> object:
            if argv[0] == "yarac":
                Path(argv[-1]).write_bytes(b"YARC")
            return type("Proc", (), {"returncode": int(argv[0] == fail), "stdout": "", "stderr": "no"})()

        return update_feeds.FeedUpdater(
            manifest_path=self.manifest, feeds_dir=self.feeds_dir, staging_root=self.root / "staging",
            suricata_rules_dir=self.root / "rules", clamav_dir=self.root / "clamav", protected_nets_path=self.root / "none.conf",
            custom_yara_path=None, base_yara_path=None, fetcher=fetcher, cmd_runner=runner,
            enforcer_notifier=lambda: {"ok": True}, dns_resolver=lambda host: ["203.0.113.10"],
        ).run(**kw)

    def _ips(self) -> set[str]:
        return set((self.feeds_dir / "karamazov-blocklist.txt").read_text(encoding="utf-8").split())

    def _big_ip_list(self, n: int) -> bytes:
        return "".join(f"45.{i // 250}.{i % 250}.1\n" for i in range(n)).encode()

    def test_switched_off_feeds_leave_an_empty_list_and_failed_ones_keep_theirs(self) -> None:
        self.payloads = {"https://feeds.example.org/ips.txt": b"45.1.2.3\n", "https://feeds.example.org/empty.txt": b"",
                         "https://feeds.example.org/doms.txt": b"bad-login.example\n"}
        self.assertTrue(self._run().ok)
        domains = self.feeds_dir / "karamazov-domains.txt"
        self.assertTrue(self._run(disabled_feeds={"doms"}).ok)
        self.assertEqual((self._ips(), domains.read_text(encoding="utf-8").strip()), ({"45.1.2.3/32"}, ""))
        self.assertTrue(self._run(feed_ids={"doms"}).ok)  # an update of one feed says nothing about the others
        self.assertEqual(self._ips(), {"45.1.2.3/32"})
        self.assertTrue(self._run(disabled_feeds={"ips", "doms", "maybe_empty"}, targets={"domain_list"}).ok)
        self.assertEqual((self._ips(), domains.read_text(encoding="utf-8").strip()), ({"45.1.2.3/32"}, ""))
        self.payloads.clear()
        self._run(disabled_feeds={"doms"})
        self.assertEqual(self._ips(), {"45.1.2.3/32"})
        self.assertTrue(self._run(disabled_feeds={"ips", "doms", "maybe_empty"}).ok)
        self.assertEqual(self._ips(), set())

    def test_domains_of_ioc_feeds_pass_the_same_safety_list(self) -> None:
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        manifest["feeds"] = [{"id": "ioc", "target": "ioc_feed", "format": "otx_json", "enabled": True,
                              "url": "https://feeds.example.org/otx.json", "max_bytes": 1048576}]
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")
        self.payloads = {"https://feeds.example.org/otx.json": json.dumps({"results": [{"indicators": [
            {"type": "domain", "indicator": d} for d in ("google.com", "bad-login.example")]}]}).encode()}
        res = self._run()
        self.assertTrue(res.ok, res.errors)
        self.assertEqual((self.feeds_dir / "karamazov-domains.txt").read_text(encoding="utf-8").split(), ["bad-login.example"])

    def test_resolvers_bogons_and_critical_domains_never_get_through(self) -> None:
        self.payloads = {
            "https://feeds.example.org/ips.txt": b"1.1.1.1\n8.8.8.8\n9.9.9.9\n240.0.0.5\n198.18.0.1\n45.1.2.3\n",
            "https://feeds.example.org/doms.txt": b"docs.google.com\ngoogle.com\ncom\nevil.blogspot.com\nbad-login.example\n",
            "https://feeds.example.org/empty.txt": b"",
        }
        res = self._run()
        self.assertTrue(res.ok, res.errors)
        self.assertEqual(self._ips(), {"45.1.2.3/32"})
        doms = set((self.feeds_dir / "karamazov-domains.txt").read_text(encoding="utf-8").split())
        self.assertIn("evil.blogspot.com", doms)
        self.assertIn("bad-login.example", doms)
        for guarded in ("docs.google.com", "google.com"):
            self.assertNotIn(guarded, doms)
        self.assertGreaterEqual(res.metadata["guarded_domains"], 2)
        self.assertEqual(res.metadata["feeds"]["maybe_empty"]["status"], "updated", "allow_empty feeds may be empty")

    def test_a_failed_feed_keeps_its_last_good_entries(self) -> None:
        self.payloads = {"https://feeds.example.org/ips.txt": b"45.1.2.3\n45.1.2.4\n",
                         "https://feeds.example.org/doms.txt": b"bad-login.example\n"}
        self.assertTrue(self._run().ok)
        self.assertTrue((self.feeds_dir / "cache" / "ips.json").is_file())
        del self.payloads["https://feeds.example.org/ips.txt"]  # the IP feed is down this time
        res = self._run()
        self.assertTrue(res.ok, res.errors)
        self.assertEqual(self._ips(), {"45.1.2.3/32", "45.1.2.4/32"})
        rec = res.metadata["feeds"]["ips"]
        self.assertEqual(rec["status"], "stale_cached")
        self.assertEqual(rec["entries"], 2)
        self.assertIn("timed out", rec["error"])

    def _more_feeds(self) -> dict[str, Path]:
        url = "https://feeds.example.org/"
        kinds = {"suri": ("suricata_rules", "rules_txt"), "yar": ("yara_compiled", "yara_txt"),
                 "clam": ("clamav_db", "clamav_hdb"), "otx": ("ioc_feed", "otx_json")}
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        manifest["feeds"] = manifest["feeds"][:1] + [
            {"id": k, "target": t, "format": f, "enabled": True, "url": url + k, "max_bytes": 1048576} for k, (t, f) in kinds.items()]
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")
        self.payloads = {
            url + "ips.txt": b"45.1.2.3\n", url + "suri": b'alert ip any any -> any any (msg:"One"; sid:9200001; rev:1;)\n',
            url + "yar": b'rule One { strings: $a = "ONE_ATOM" condition: $a }\n', url + "clam": b"a" * 32 + b":68:One\n" + b"b" * 64 + b":68:Two\n",
            url + "otx": json.dumps({"results": [{"indicators": [
                {"type": "domain", "indicator": "bad-login.example"}, {"type": "IPv4", "indicator": "45.7.7.7"}]}]}).encode()}
        (self.root / "clamav").mkdir()
        return {"suri": self.root / "rules" / "karamazov-feeds.rules", "yar": self.feeds_dir / "karamazov-feeds.yar",
                "clam": self.root / "clamav" / "karamazov-clamav.hdb", "hsb": self.root / "clamav" / "karamazov-clamav.hsb",
                "otx": self.feeds_dir / "karamazov-domains.txt"}

    def test_feeds_of_every_kind_keep_their_last_good_copy(self) -> None:
        files = self._more_feeds()
        self.assertTrue(self._run().ok)
        before = {k: p.read_bytes() for k, p in files.items()}
        self.payloads = {"https://feeds.example.org/ips.txt": b"45.1.2.4\n"}
        res = self._run()
        self.assertEqual({k: p.read_bytes() for k, p in files.items()}, before)
        self.assertEqual(self._ips(), {"45.1.2.4/32", "45.7.7.7/32"})
        self.assertEqual({res.metadata["feeds"][k]["status"] for k in ("suri", "yar", "clam", "otx")}, {"stale_cached"})
        (self.root / "none.conf").write_text("45.7.7.0/24\n", encoding="utf-8")  # protected since the copy was made
        self.assertTrue(self._run().ok)
        self.assertEqual(self._ips(), {"45.1.2.4/32"})

    def test_clamav_files_go_when_their_feeds_are_switched_off(self) -> None:
        files = self._more_feeds()
        self._run()
        self._run(feed_ids={"ips"})
        self.payloads["https://feeds.example.org/clam"] = b"a" * 32 + b":68:One\n"
        self.assertTrue(files["hsb"].is_file())
        self._run()
        self.assertEqual((files["clam"].is_file(), files["hsb"].is_file()), (True, False))
        self.assertTrue(self._run(disabled_feeds={"clam"}).ok)
        self.assertFalse(files["clam"].exists())
        self.assertTrue((self.feeds_dir / "previous" / "karamazov-clamav.hdb").is_file())

    def test_a_failed_suricata_reload_puts_back_only_its_own_rules(self) -> None:
        files = self._more_feeds()
        self._run()
        old = files["suri"].read_bytes()
        self.payloads["https://feeds.example.org/ips.txt"] = b"45.1.2.5\n"
        self.payloads["https://feeds.example.org/suri"] = b'alert ip any any -> any any (msg:"New"; sid:9200002; rev:1;)\n'
        res = self._run(fail="configctl", reload_suricata=True)
        self.assertEqual((res.ok, res.rolled_back, files["suri"].read_bytes() == old), (True, True, True))
        self.assertIn("45.1.2.5/32", self._ips())
        meta = json.loads((self.feeds_dir / "feeds_metadata.json").read_text(encoding="utf-8"))
        self.assertEqual((meta["feeds"]["suri"]["status"], meta["feeds"]["ips"]["status"]), ("failed", "updated"))
        del self.payloads["https://feeds.example.org/suri"]
        self._run()
        self.assertEqual(files["suri"].read_bytes(), old, "rules that failed are not kept as a good copy")

    def test_one_bad_rule_feed_does_not_hold_back_the_others(self) -> None:
        import update_feeds  # noqa: E402

        files = self._more_feeds()
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        url = "https://feeds.example.org/"
        for kind in ("suri", "yar"):
            manifest["feeds"].append({**next(f for f in manifest["feeds"] if f["id"] == kind), "id": kind + "_b", "url": url + kind + "_b"})
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")
        rule = 'alert ip any any -> any any (msg:"%s"; sid:%d; rev:1;)\n'
        yara = 'rule %s { strings: $a = "ATOM_%s" condition: $a }\n'
        self.payloads[url + "suri_b"] = (rule % ("OtherOld", 9200012)).encode()
        self.payloads[url + "yar_b"] = (yara % ("OtherOld", 1)).encode()

        def run() -> object:
            def runner(argv: list[str]) -> object:
                bad = argv[0] in ("suricata", "yarac") and any("BROKEN" in Path(a).read_text(encoding="utf-8")
                                                              for a in argv if a.startswith(str(self.root)) and Path(a).suffix in (".rules", ".yar"))
                if argv[0] == "yarac" and not bad:
                    Path(argv[-1]).write_text("compiled " + Path(argv[1]).read_text(encoding="utf-8"), encoding="utf-8")
                return type("Proc", (), {"returncode": int(bad), "stdout": "", "stderr": "bad rule"})()

            with patch.object(update_feeds, "default_cmd_runner", runner):
                return update_feeds.FeedUpdater(
                    manifest_path=self.manifest, feeds_dir=self.feeds_dir, staging_root=self.root / "staging",
                    suricata_rules_dir=self.root / "rules", clamav_dir=self.root / "clamav", protected_nets_path=self.root / "none.conf",
                    custom_yara_path=None, base_yara_path=None, fetcher=lambda u, _m, **_kw: self.payloads[u], cmd_runner=runner,
                    enforcer_notifier=lambda: {"ok": True}, dns_resolver=lambda host: ["203.0.113.10"]).run()

        def state(res: object) -> dict[str, str]:
            return {k: res.metadata["feeds"][k]["status"] for k in ("suri", "suri_b", "yar", "yar_b")}

        # Without a last good copy the bad feed is left out.
        old = {k: self.payloads[url + k] for k in ("suri_b", "yar_b")}
        self.payloads[url + "suri_b"] = (rule % ("BROKEN", 9200012)).encode()
        self.payloads[url + "yar_b"] = (yara % ("BROKEN", 1)).encode()
        self.assertEqual(state(run()), {"suri": "updated", "suri_b": "failed", "yar": "updated", "yar_b": "failed"})
        self.assertFalse((self.feeds_dir / "cache" / "yar_b.json").exists())
        broken = dict(self.payloads)
        self.payloads.update({url + k: v for k, v in old.items()})
        self.assertEqual(set(state(run()).values()), {"updated"})
        # With one, that copy stays, and the news of the other feed still arrive.
        self.payloads = {**broken, url + "suri": (rule % ("New", 9200001)).encode(), url + "yar": (yara % ("New", 2)).encode()}
        self.assertEqual(state(run()), {"suri": "updated", "suri_b": "stale_cached", "yar": "updated", "yar_b": "stale_cached"})
        for path in (files["suri"], files["yar"], self.feeds_dir / "karamazov-compiled.yarc"):
            text = path.read_text(encoding="utf-8")
            self.assertEqual([w in text for w in ("New", "OtherOld", "BROKEN")], [True, True, False], path)

    def test_odd_entries_do_not_spoil_a_list_and_a_wrong_kind_is_told(self) -> None:
        import update_feeds  # noqa: E402

        self.assertEqual(update_feeds.parse_domain_list(
            ",x\n0.0.0.0 bad-one.example\n127.0.0.1\tbad-two.example # why\nhttp://[bad/x\nhttps://bad-three.example/a,b\n0.0.0.0\n"),
            ["bad-one.example", "bad-two.example", "bad-three.example"])
        self.assertEqual(update_feeds.parse_phishtank_csv("id,url\n1,http://[bad/x\n2,http://bad-one.example/\n"), ["bad-one.example"])
        otx = {"results": [{"indicators": [{"type": "IPv4", "indicator": "1.2.3.4:443"}, {"type": "IPv4", "indicator": "45.7.7.7"}]}]}
        self.assertEqual(update_feeds.parse_otx_json(json.dumps(otx))[0], ["45.7.7.7"])
        self.payloads = {"https://feeds.example.org/ips.txt": b"45.1.2.3\n", "https://feeds.example.org/doms.txt": b'{"no": "list"}\n'}
        res = self._run()
        self.assertIn("nothing in it could be read", res.metadata["feeds"]["doms"]["error"])
        self.payloads["https://feeds.example.org/doms.txt"] = b"# an empty list\n"
        self.assertEqual(self._run().metadata["feeds"]["doms"]["status"], "updated")

    def test_a_download_that_ends_early_is_refused_and_every_address_is_tried(self) -> None:
        import http.client  # noqa: E402
        import socket  # noqa: E402
        import threading  # noqa: E402
        import urllib.request  # noqa: E402
        import update_feeds  # noqa: E402

        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def serve() -> None:
            conn, _ = server.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n45.1.2.3\n")

        threading.Thread(target=serve, daemon=True).start()
        port = server.getsockname()[1]

        class Plain(http.client.HTTPConnection):
            _pinned_ips = {"feeds.example.org": ["127.0.0.2", "127.0.0.1"]}
            _context = type("Ctx", (), {"wrap_socket": staticmethod(lambda sock, server_hostname="": sock)})()
            connect = update_feeds._PinnedHTTPSConnection.connect

        class Opener:
            def open(self, _req: object, timeout: float = 5.0) -> object:
                conn = Plain("feeds.example.org", port, timeout=5)
                conn.request("GET", "/ips.txt")
                return conn.getresponse()

        with patch.object(urllib.request, "build_opener", lambda *_a: Opener()):
            with self.assertRaisesRegex(update_feeds.FeedDownloadError, "991 bytes early"):
                update_feeds.default_https_fetcher("https://feeds.example.org/ips.txt", 5000, dns_resolver=lambda _h: ["45.1.1.1"])

    def test_going_back_reaches_the_programs_that_hold_the_lists(self) -> None:
        import update_feeds  # noqa: E402

        calls: list[object] = []
        fake = type("U", (), {"rollback_feeds": lambda _s: ["karamazov-blocklist.txt", "karamazov-feeds.rules"], "reload_cmd": ["reload"],
                              "enforcer_notifier": lambda _s: calls.append("table") or {"ok": True},
                              "cmd_runner": lambda _s, argv: calls.append(argv)})()
        with patch.object(update_feeds, "FeedUpdater", lambda **_kw: fake), patch("builtins.print"):
            self.assertEqual(update_feeds.main(["--rollback", "--feeds-dir", str(self.feeds_dir),
                                                "--staging-root", str(self.feeds_dir / "staging")]), 0)
        self.assertEqual(calls, ["table", ["reload"]])

    def test_changed_rules_of_the_user_are_compiled_with_the_last_feeds(self) -> None:
        import update_feeds  # noqa: E402

        def rule(name: str) -> str:
            return f'rule {name} {{\n  strings:\n    $a = "text of {name}"\n  condition:\n    $a\n}}\n'

        self.manifest.write_text(json.dumps({"version": 1, "feeds": [
            {"id": "yar", "target": "yara_compiled", "format": "yara", "enabled": True,
             "url": "https://feeds.example.org/a.yar", "max_bytes": 1048576}]}), encoding="utf-8")
        custom, base, config = self.root / "custom.yar", self.root / "base.yar", self.root / "karamazov.json"
        base.write_text(rule("built_in"), encoding="utf-8")
        config.write_text("{}", encoding="utf-8")
        runs: list[str] = []
        refuse = ""

        def runner(argv: list[str]) -> object:
            text = "".join(Path(arg).read_text(encoding="utf-8") for arg in argv[1:] if arg.endswith(".yar"))
            runs.append(argv[0])
            bad = bool(refuse) and refuse in text
            if argv[0] == "yarac" and not bad:
                Path(argv[-1]).write_text(text, encoding="utf-8")
            return type("Proc", (), {"returncode": int(bad), "stdout": "", "stderr": "no"})()

        updater = update_feeds.FeedUpdater(
            manifest_path=self.manifest, feeds_dir=self.feeds_dir, staging_root=self.root / "staging",
            suricata_rules_dir=self.root / "rules", clamav_dir=self.root / "clamav", protected_nets_path=self.root / "none.conf",
            custom_yara_path=custom, base_yara_path=base, fetcher=lambda *_a, **_kw: rule("from_feed").encode(), cmd_runner=runner,
            enforcer_notifier=lambda: {"ok": True}, dns_resolver=lambda host: ["203.0.113.10"])

        def compiled() -> list[str]:
            text = (self.feeds_dir / "karamazov-compiled.yarc").read_text(encoding="utf-8")
            return [name for name in ("built_in", "from_feed", "mine", "second") if f"rule {name} " in text]

        self.assertTrue(updater.run().ok)
        runs.clear()
        self.assertEqual((updater.apply_custom_yara(config), runs), ([], []))  # nothing changed
        custom.write_text(rule("mine"), encoding="utf-8")
        self.assertEqual(updater.apply_custom_yara(config), [])
        self.assertEqual(compiled(), ["built_in", "from_feed", "mine"])
        runs.clear()
        self.assertEqual((updater.apply_custom_yara(config), runs), ([], []))
        custom.write_text(rule("second"), encoding="utf-8")
        refuse = "rule second "
        for _ in range(2):  # told at every Apply until it is mended
            self.assertIn("your YARA rules", " ".join(updater.apply_custom_yara(config)))
        self.assertEqual(compiled(), ["built_in", "from_feed"])
        with mock.patch.object(update_feeds, "_only_one", side_effect=OSError(28, "No space left on device")):
            self.assertIn("No space left", updater.apply_custom_yara(config)[0])  # the rest of Apply goes on
        custom.unlink()
        self.assertEqual(updater.apply_custom_yara(config), [])
        self.assertEqual(compiled(), ["built_in", "from_feed"])
        self.assertEqual(list((self.root / "staging").glob("karamazov-stage-*")), [])

    def test_the_address_in_use_never_gets_into_a_list(self) -> None:
        import custom_lists  # noqa: E402
        import own_addresses  # noqa: E402

        nets = frozenset({ipaddress.ip_network("45.0.0.7")})
        with mock.patch.object(own_addresses, "_last", (float("inf"), nets)):
            self.payloads = {"https://feeds.example.org/ips.txt": b"45.0.0.7\n45.0.0.8\n",
                             "https://feeds.example.org/doms.txt": b"bad.example\n", "https://feeds.example.org/empty.txt": b""}
            self._run()
            self.assertEqual(self._ips(), {"45.0.0.8/32"})
            src = self.root / "custom"
            src.mkdir()
            (src / custom_lists.SRC_IP).write_text("45.0.0.7\n45.0.0.9\n", encoding="utf-8")
            custom_lists.build_custom_lists(src_dir=src, out_dir=self.root / "out", rules_out=self.root / "local.rules",
                                            protected_nets_path=self.root / "none.conf")
            self.assertEqual((self.root / "out" / "blocklist.txt").read_text(encoding="utf-8").split(), ["45.0.0.9/32"])

    def test_the_built_in_yara_rules_are_where_the_package_puts_them(self) -> None:
        import update_feeds  # noqa: E402

        self.assertIn("${STAGE_DIR}" + str(update_feeds.DEFAULT_BASE_YARA_PATH), (REPO_ROOT / "deploy" / "build_pkg.sh").read_text(encoding="utf-8"))

    def test_a_stale_copy_is_eventually_dropped(self) -> None:
        import feed_guard  # noqa: E402

        cache = feed_guard.FeedCache(self.feeds_dir / "cache")
        cache.store("ips", ["45.9.9.9/32"], "pf_blocklist", now=time.time() - 10 * 86400)
        self.payloads = {"https://feeds.example.org/doms.txt": b"bad-login.example\n"}
        res = self._run()
        self.assertEqual(res.metadata["feeds"]["ips"]["status"], "failed")
        self.assertFalse((self.feeds_dir / "karamazov-blocklist.txt").exists())

    def test_a_sudden_shrink_is_treated_as_a_broken_download(self) -> None:
        self.payloads = {"https://feeds.example.org/ips.txt": self._big_ip_list(400),
                         "https://feeds.example.org/doms.txt": b"bad-login.example\n"}
        self.assertTrue(self._run().ok)
        self.payloads["https://feeds.example.org/ips.txt"] = self._big_ip_list(20)
        res = self._run()
        rec = res.metadata["feeds"]["ips"]
        self.assertEqual(rec["status"], "stale_cached")
        self.assertIn("shrank from 400 to 20", rec["error"])
        self.assertEqual(len(self._ips()), 400)
        # A list that stays short is believed once the last good copy is too old to be used.
        path = self.feeds_dir / "cache" / "ips.json"
        kept = json.loads(path.read_text(encoding="utf-8"))
        old_text = path.read_text(encoding="utf-8")
        path.write_text(old_text.replace(str(kept["fetched_at"]), str(kept["fetched_at"] - 4 * 86400)), encoding="utf-8")
        self.assertEqual(self._run().metadata["feeds"]["ips"]["status"], "updated")
        self.assertEqual(len(self._ips()), 20)
        path.write_text(old_text, encoding="utf-8")
        # Normal churn is accepted.
        self.payloads["https://feeds.example.org/ips.txt"] = self._big_ip_list(300)
        self.assertEqual(self._run().metadata["feeds"]["ips"]["status"], "updated")
        self.assertEqual(len(self._ips()), 300)


import update_feeds  # noqa: E402


class TestHostileFeeds(unittest.TestCase):
    """What a feed may not do to the network, whoever runs it."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "nets").write_text("", encoding="utf-8")

    def _run(self, bodies: dict, targets: dict | None = None, **kwargs):
        feeds = [{"id": fid, "enabled": True, "target": (targets or {}).get(fid, "pf_blocklist"), "format": "cidr_txt",
                  "url": f"https://{fid}.example.org/list"} for fid in bodies]
        (self.tmp / "manifest.json").write_text(json.dumps({"feeds": feeds}), encoding="utf-8")

        def fetch(url, max_bytes, headers=None):
            body = bodies[url.split("/")[2].split(".")[0]]
            if body is None:
                raise OSError("Connection refused")
            return body

        self.updater = update_feeds.FeedUpdater(
            manifest_path=self.tmp / "manifest.json", feeds_dir=self.tmp / "feeds", clamav_dir=self.tmp / "clam",
            staging_root=self.tmp / "stage", suricata_rules_dir=self.tmp / "rules", protected_nets_path=self.tmp / "nets",
            custom_yara_path=None, base_yara_path=None, opnsense_rules_dir=self.tmp / "ids", fetcher=fetch,
            cmd_runner=lambda argv: types.SimpleNamespace(returncode=0, stdout="", stderr=""),
            dns_resolver=lambda host: ["203.0.113.9"], enforcer_notifier=lambda: {"ok": True})
        return self.updater.run(**kwargs)

    def _list(self, name: str = "karamazov-blocklist.txt") -> list[str]:
        return (self.tmp / "feeds" / name).read_text(encoding="utf-8").split()

    def test_a_list_of_half_the_internet_is_refused(self) -> None:
        wide = "\n".join(f"{n}.0.0.0/8" for n in range(40, 60)).encode()
        res = self._run({"good": b"198.51.100.0/24\n", "bad": wide})
        self.assertEqual((res.failed_feeds, self._list()), (["bad"], ["198.51.100.0/24"]))
        six = "\n".join(f"2600:{n:x}::/32" for n in range(5000)).encode()
        self.assertEqual(self._run({"good": b"198.51.100.0/24\n", "six": six}).failed_feeds, ["six"])
        self.assertEqual(self._run({"good": b"203.0.113.0/24\n40.0.0.0/8\n2600:1f00::/32\n"}).failed_feeds, [])

    def test_a_list_that_blocks_the_downloads_does_not_stay(self) -> None:
        self._run({"bad": b"104.0.0.0/8\n", "good": b"198.51.100.1\n"})
        res = self._run({"bad": None, "good": None}, disabled_feeds={"bad"})
        self.assertEqual((res.ok, res.rebuilt, self._list()), (False, True, ["198.51.100.1/32"]))
        meta = self.tmp / "feeds" / "feeds_metadata.json"
        data = json.loads(meta.read_text(encoding="utf-8"))
        data["updated_at_utc"] = "2026-01-01T00:00:00+00:00"
        meta.write_text(json.dumps(data), encoding="utf-8")
        for kept in (self.tmp / "feeds" / "cache").glob("*.json"):
            copy = json.loads(kept.read_text(encoding="utf-8"))
            kept.write_text(json.dumps({**copy, "fetched_at": 1.0}), encoding="utf-8")
        self._run({"bad": None, "good": None})
        self.assertEqual(self._list(), [])  # too old for any copy
        self.assertEqual(json.loads(meta.read_text(encoding="utf-8"))["updated_at_utc"], "2026-01-01T00:00:00+00:00")

    def test_rules_feeds_may_not_shrink_or_switch_others_off(self) -> None:
        def rules(count):
            return "\n".join(f'alert tcp any any -> any any (msg:"x"; content:"a"; sid:{n};)' for n in range(1, count + 1)).encode()

        kind = {"suri": "suricata_rules"}
        self._run({"suri": rules(500)}, kind)
        self.assertEqual(self._run({"suri": rules(1), "ip": b"198.51.100.1\n"}, kind).failed_feeds, ["suri"])
        self.assertEqual(len((self.tmp / "rules" / "karamazov-feeds.rules").read_text().splitlines()), 500)
        good = ['alert smtp any any -> any any (msg:"a"; sid:1;)', 'drop http any any -> any any (msg:"b"; content:"evil"; sid:2;)',
                'drop ip 198.51.100.1 any -> any any (msg:"c"; sid:3;)',
                'drop tcp any any -> any any (msg:"g"; flowbits:isset,ET.x; sid:7;)']
        bad = ['alert ip any any -> any any (msg:"d"; bypass; noalert; sid:4;)', 'drop ip any any -> any any (msg:"content:x;"; sid:5;)',
               'drop tcp any any -> any any (msg:"h"; flowbits:set,x; sid:8;)', 'drop tcp any any -> any any (msg:"i"; flowbits:isnotset,x; sid:9;)',
               'alert newproto any any -> any any (msg:"e"; sid:6;)']
        with self.assertLogs(update_feeds.LOGGER, "WARNING"):
            read = update_feeds.validate_suricata_rule_syntax("\n".join(good + bad), skip_unknown=True)
            self.assertEqual(update_feeds.drop_pass_rules(read, "x"), good)
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds.validate_suricata_rule_syntax(bad[-1])

    def test_one_domain_feed_does_not_push_out_the_others(self) -> None:
        import dns_blocklist
        one, two = [f"0{n:05d}.example.net" for n in range(3000)], [f"z{n}.example.org" for n in range(200)]
        self._run({"one": "\n".join(one).encode(), "two": "\n".join(two).encode()}, dict.fromkeys(("one", "two"), "domain_list"))
        res = dns_blocklist.build_zones((), self._list("karamazov-domains.txt"), set(), max_domains=1000)
        self.assertEqual((len(res.blocked), len(set(two) & set(res.blocked)), res.truncated), (1000, 200, 2200))
        self.assertEqual(res.blocked, sorted(res.blocked))

    def test_names_that_many_sites_share_are_not_blocked(self) -> None:
        self._run({"doms": b"co.uk\ncom.au\ngithub.io\nwww.paypal.com\nother.example.org\nevil.co.uk\nevil.github.io\n",
                   "other": b"198.51.100.1\n"}, {"doms": "domain_list"})
        self.assertEqual(self._list("karamazov-domains.txt"), ["evil.co.uk", "evil.github.io"])

    def test_the_way_back_outlives_an_update_without_a_change(self) -> None:
        for body in (b"198.51.100.1\n", b"198.51.100.2\n", b"198.51.100.2\n"):
            self._run({"one": body})
        self.updater.rollback_feeds()
        self.assertEqual(self._list(), ["198.51.100.1/32"])

    def test_the_body_of_a_redirect_is_not_read(self) -> None:
        body = io.BytesIO(b"x" * 100)
        handler = update_feeds._SSRFGuardedRedirectHandler(dns_resolver=lambda host: ["93.184.216.34"])
        handler.redirect_request(update_feeds.urllib.request.Request("https://a.example.org/"), body, 302, "Found", {}, "https://b.example.org/")
        self.assertTrue(body.closed)

    def test_odd_lines(self) -> None:
        self.assertEqual(update_feeds.parse_and_filter_ip_blocklist("Start\tEnd\tNetmask\n198.51.100.0\t198.51.100.255\t24\n",
                                                                    fmt="dshield_tsv")[0], ["198.51.100.0/24"])
        digest = "ab" * 32
        self.assertEqual(update_feeds.parse_sha256_hashes(f'"2026-01-01", "{digest}", "x"\n', "csv"), [digest])
        ips: list[str] = []
        for value in ("2a00::1%x", "2a00::2"):
            update_feeds._classify_ioc_value("ipv6", value, ips, [], [])
        self.assertEqual(ips, ["2a00::2"])
        for end in "\r\v\x85\u2028":
            self.assertIn(f'// x{end}include "/etc/passwd"', update_feeds.hoist_yara_imports([f'// x{end}include "/etc/passwd"\nrule a {{}}']))


class TestClamavSignatureFiles(unittest.TestCase):
    def test_hashes_go_to_the_file_type_clamav_parses_them_from(self) -> None:
        import update_feeds  # noqa: E402

        payload = (f"{'a' * 32}:68:Md5.Sample\n{'b' * 64}:1024:Sha256.Sample\n{'c' * 40}:*:Sha1.Sample\n"
                   "Body.Sample:0:*:4d5a90\n").encode()
        files = dict(update_feeds.validate_clamav_payload(payload))
        self.assertEqual(set(files), {"karamazov-clamav.hdb", "karamazov-clamav.hsb", "karamazov-clamav.ndb"})
        self.assertIn(b"Md5.Sample", files["karamazov-clamav.hdb"])
        self.assertIn(b"Sha256.Sample", files["karamazov-clamav.hsb"])
        self.assertIn(b"Sha1.Sample", files["karamazov-clamav.hsb"])
        self.assertNotIn(b"Sha256", files["karamazov-clamav.hdb"])
        self.assertEqual(update_feeds.DEFAULT_CLAMAV_DIR, Path("/var/db/clamav"), "where clamd reads databases")
        with self.assertRaises(update_feeds.FeedValidationError):
            update_feeds.validate_clamav_payload(f"{'d' * 48}:1:Odd.Length\n".encode())


class TestLongLists(unittest.TestCase):
    def test_protected_networks_and_guarded_names(self) -> None:
        import feed_guard  # noqa: E402
        import update_feeds  # noqa: E402

        nets = [ipaddress.ip_network(n) for n in ("203.0.113.64/26", "203.0.113.64/28", "2001:db8:1::/48")]
        for text, kept in (("203.0.113.63", True), ("203.0.113.64", False), ("203.0.113.127", False), ("203.0.113.128", True),
                           ("203.0.112.0/23", False), ("10.1.2.3", False), ("100.128.0.0/10", True), ("100.64.0.0/9", False),
                           ("2001:db8:1::9", False), ("2001:db8:2::/48", True), ("::ffff:9.9.0.0/120", False)):
            entries, stripped = update_feeds.parse_and_filter_ip_blocklist(text, nets)
            self.assertEqual((len(entries), stripped), (1, 0) if kept else (0, 1), text)
        kept_names, dropped = feed_guard.filter_domains(
            ["bad.example", "Good.Example.", "example", "www.good.example", "x.good.example", "notgood.example"],
            frozenset({"www.good.example"}))
        self.assertEqual(dropped, ["good.example", "example", "www.good.example"])
        self.assertEqual(kept_names, ["bad.example", "x.good.example", "notgood.example"])


class TestMergedList(unittest.TestCase):
    def test_same_result_as_a_sorted_set(self) -> None:
        import random
        import feed_guard  # noqa: E402
        import update_feeds  # noqa: E402

        rng = random.Random(7)
        with tempfile.TemporaryDirectory() as tmp:
            for case in range(40):
                feeds = [["".join(rng.choices("ab-.1/:", k=rng.randint(1, 4))) for _ in range(rng.randint(0, 40))]
                         for _ in range(rng.randint(0, 5))]
                merged = update_feeds.MergedList(Path(tmp), f"c{case}")
                for entries in feeds:
                    merged.extend(entries)
                out = Path(tmp) / "out"
                want = sorted({e for entries in feeds for e in entries})
                self.assertEqual((bool(merged), merged.write(out)), (bool(want), len(want)))
                self.assertEqual(out.read_text(), "\n".join(want) + "\n")
            cache = feed_guard.FeedCache(tmp)
            for entries in ([], ["a"], [f"h{i}.example" for i in range(500)],
                            ['],"kind":"x","count":7,"fetched_at":1}']):
                cache.store("f", entries, "domain_list")
                with patch.object(cache, "load", side_effect=AssertionError):
                    self.assertEqual(cache.count("f", 60), len(entries))
                    self.assertEqual(cache.count("f", -1), 0, "too old to be used")
            (Path(tmp) / "f.json").write_text(json.dumps({"count": 3, "fetched_at": time.time(), "entries": ["a", "b", "c"]}))
            self.assertEqual((cache.count("f", 60), cache.count("none", 60)), (3, 0))


class TestOneUpdateAtATime(unittest.TestCase):
    def test_a_second_update_ends_at_once(self) -> None:
        import contextlib
        import io
        import update_feeds  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            args = ["--staging-root", f"{tmp}/s", "--feeds-dir", f"{tmp}/f", "--rollback"]
            out = io.StringIO()
            left = Path(tmp) / "s" / "karamazov-stage-old"
            left.mkdir(parents=True)
            (left / "list.txt").write_text("x")
            with contextlib.redirect_stdout(out), update_feeds._only_one(Path(tmp) / "s") as alone:
                self.assertTrue(alone)
                self.assertEqual(update_feeds.main(args), 1)
                self.assertTrue(left.is_dir())
            self.assertIn("Another feed update is running", out.getvalue())
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                update_feeds.main(args)
            self.assertEqual(json.loads(out.getvalue()), {"ok": False, "restored": []})
            self.assertFalse(left.exists())


class TestSmallPython(unittest.TestCase):
    def test_host_names_work_without_unicodedata(self) -> None:
        """OpenWrt's python3-light has no unicodedata, and with it no idna codec."""
        code = (
            "import sys; sys.modules['unicodedata'] = None\n"
            "import socket, ssl\n"
            "try:\n    socket.getaddrinfo('localhost', 443); sys.exit('the codec is there')\nexcept LookupError:\n    pass\n"
            "sys.path.insert(0, sys.argv[1]); import update_feeds\n"
            "assert update_feeds.default_dns_resolver('localhost')\n"
            "ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_hostname='feeds.example')\n"
        )
        proc = subprocess.run([sys.executable, "-B", "-c", code, str(SCRIPTS_DIR)], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
