"""DNS blocking through Unbound: list building, safety of the generated file, apply and rollback."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "opnsense-plugin" / "src" / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dns_blocklist as dnsbl  # noqa: E402


def _cfg(mode: str = "all", enabled: bool = True, global_mode: str = "enforce", **dns: object) -> dict:
    return {
        "general": {"enabled": enabled, "mode": global_mode},
        "dns": {"blocking": mode, "maxDomains": dns.get("maxDomains", 200000), "allowlist": dns.get("allowlist", "")},
    }


class Runner:
    def __init__(self, checkconf_rc: int = 0) -> None:
        self.calls: list[list[str]] = []
        self.checkconf_rc = checkconf_rc

    def __call__(self, argv: list[str]) -> SimpleNamespace:
        self.calls.append(argv)
        rc = self.checkconf_rc if argv[0].endswith("unbound-checkconf") else 0
        return SimpleNamespace(returncode=rc, stdout="", stderr="syntax error" if rc else "")


class TestNames(unittest.TestCase):
    def test_rejects_anything_that_could_break_the_unbound_file(self) -> None:
        for bad in ['evil.com" always_transparent', "evil.com\nserver:", "a b.com", "evil.com;",
                    "192.0.2.1", "localhost", "arpa", "-bad.com", "x" * 64 + ".com", ""]:
            self.assertIsNone(dnsbl.normalize_domain(bad), bad)

    def test_normalizes_case_trailing_dot_and_wildcard(self) -> None:
        self.assertEqual(dnsbl.normalize_domain("Evil.EXAMPLE.org."), "evil.example.org")
        self.assertEqual(dnsbl.normalize_domain("*.tracker.example.net"), "tracker.example.net")

    def test_international_endings_are_names_too(self) -> None:
        sys.path.insert(0, str(SCRIPTS_DIR.parents[5] / "daemon" / "karamazov-heuristics"))
        import custom_lists
        import intel
        import update_feeds

        for module in (dnsbl, custom_lists, intel, update_feeds):
            for good in ("bad.xn--p1ai", "a.b.xn--fiqs8s", "xn--80ak6aa92e.com"):
                self.assertTrue(module._DOMAIN_RE.match(good), (module.__name__, good))
            for bad in ("bad.xn--", "bad.xn--a-", "bad.x1", "xn--p1ai"):
                self.assertFalse(module._DOMAIN_RE.match(bad), (module.__name__, bad))

    def test_allowlist_accepts_commas_spaces_and_lists(self) -> None:
        self.assertEqual(dnsbl.parse_allowlist("a.example.com, b.example.com\nc.example.com"),
                         {"a.example.com", "b.example.com", "c.example.com"})
        self.assertEqual(dnsbl.parse_allowlist(["ok.example.com", "bad name"]), {"ok.example.com"})


class TestBuild(unittest.TestCase):
    def test_allowlisted_names_and_their_subdomains_are_never_blocked(self) -> None:
        res = dnsbl.build_zones([], ["good.example.com", "cdn.good.example.com", "bad.example.net"],
                                {"good.example.com"})
        self.assertEqual(res.blocked, ["bad.example.net"])
        self.assertEqual(res.allowlisted, 2)

    def test_allowlisted_child_of_blocked_parent_gets_transparent_zone(self) -> None:
        res = dnsbl.build_zones([], ["example.org"], {"mail.example.org"})
        self.assertEqual(res.blocked, ["example.org"])
        self.assertEqual(res.transparent, ["mail.example.org"])
        conf = dnsbl.render_conf(res)
        self.assertLess(conf.index('"mail.example.org." transparent'), conf.index('"example.org." always_nxdomain'))

    def test_children_of_blocked_parents_are_collapsed(self) -> None:
        res = dnsbl.build_zones(["evil.example"], ["a.evil.example", "b.c.evil.example", "other.example"], set())
        self.assertEqual(sorted(res.blocked), ["evil.example", "other.example"])
        self.assertEqual(res.collapsed, 2)

    def test_a_domain_of_yours_does_not_depend_on_a_feed_entry(self) -> None:
        res = dnsbl.build_zones(["a.evil.example", "b.a.evil.example"], ["evil.example", "aaa.example"], set(), max_domains=2)
        self.assertEqual((res.blocked, res.custom_count, res.collapsed), (["a.evil.example", "evil.example"], 1, 1))

    def test_cap_keeps_your_domains_and_drops_feed_domains(self) -> None:
        feed = [f"f{i}.example.com" for i in range(50)]
        res = dnsbl.build_zones(["mine1.example.net", "mine2.example.net"], feed, set(), max_domains=10)
        self.assertEqual(len(res.blocked), 10)
        self.assertIn("mine1.example.net", res.blocked)
        self.assertIn("mine2.example.net", res.blocked)
        self.assertEqual(res.custom_count, 2)
        self.assertEqual(res.truncated, 42)

    def test_render_has_server_clause_and_only_safe_lines(self) -> None:
        conf = dnsbl.render_conf(dnsbl.build_zones(["a.example.com"], [], set()))
        body = [ln for ln in conf.splitlines() if ln and not ln.startswith("#")]
        self.assertEqual(body[0], "server:")
        for line in body[1:]:
            self.assertRegex(line, r'^  local-zone: "[a-z0-9.-]+\." (always_nxdomain|transparent)$')


class TestMode(unittest.TestCase):
    def test_only_active_when_enabled_and_enforcing(self) -> None:
        self.assertEqual(dnsbl.effective_mode(_cfg("all")), "all")
        self.assertEqual(dnsbl.effective_mode(_cfg("custom")), "custom")
        self.assertEqual(dnsbl.effective_mode(_cfg("all", global_mode="monitor")), "off")
        self.assertEqual(dnsbl.effective_mode(_cfg("all", enabled=False)), "off")
        self.assertEqual(dnsbl.effective_mode(_cfg("bogus")), "off")
        self.assertEqual(dnsbl.effective_mode({}), "off")


class TestApply(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.feed = root / "feeds.txt"
        self.custom = root / "custom.txt"
        self.out = root / "unbound.opnsense.d" / "karamazov-dnsbl.conf"
        self.checkconf = root / "unbound-checkconf"
        self.main_conf = root / "unbound.conf"
        self.feed.write_text("# feed\nmalware.example.com\nphish.example.net\n", encoding="utf-8")
        self.custom.write_text("mine.example.org # my note\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _apply(self, cfg: dict, runner: Runner, with_checkconf: bool = False) -> dict:
        if with_checkconf:
            self.checkconf.write_text("", encoding="utf-8")
            self.main_conf.write_text("", encoding="utf-8")
        return dnsbl.apply(cfg, feed_path=self.feed, custom_path=self.custom, out_path=self.out,
                           checkconf=self.checkconf, main_conf=self.main_conf, runner=runner)

    def test_all_writes_feeds_and_yours_then_reloads_once(self) -> None:
        run = Runner()
        res = self._apply(_cfg("all"), run)
        self.assertTrue(res["ok"], res)
        self.assertEqual((res["blocked"], res["yours"], res["feeds"]), (3, 1, 2))
        text = self.out.read_text(encoding="utf-8")
        self.assertIn('"malware.example.com." always_nxdomain', text)
        self.assertIn('"mine.example.org." always_nxdomain', text)
        self.assertEqual(run.calls, [dnsbl.RELOAD_CMD])
        # Same input: nothing written, no reload.
        run2 = Runner()
        res2 = self._apply(_cfg("all"), run2)
        self.assertFalse(res2["changed"])
        self.assertEqual(run2.calls, [])

    def test_custom_mode_ignores_feeds(self) -> None:
        res = self._apply(_cfg("custom"), Runner())
        self.assertEqual(res["blocked"], 1)
        self.assertNotIn("malware.example.com", self.out.read_text(encoding="utf-8"))

    def test_off_removes_the_file_and_reloads(self) -> None:
        self._apply(_cfg("all"), Runner())
        run = Runner()
        res = self._apply(_cfg("all", global_mode="monitor"), run)
        self.assertTrue(res["changed"])
        self.assertFalse(self.out.exists())
        self.assertEqual(run.calls, [dnsbl.RELOAD_CMD])

    def test_off_without_file_touches_nothing(self) -> None:
        run = Runner()
        res = self._apply(_cfg("off"), run)
        self.assertFalse(res["changed"])
        self.assertEqual(run.calls, [])
        self.assertFalse(self.out.parent.exists())

    def test_checkconf_failure_restores_previous_file_and_skips_reload(self) -> None:
        self._apply(_cfg("custom"), Runner())
        before = self.out.read_text(encoding="utf-8")
        run = Runner(checkconf_rc=1)
        res = self._apply(_cfg("all"), run, with_checkconf=True)
        self.assertFalse(res["ok"])
        self.assertIn("previous file kept", res["error"])
        self.assertEqual(self.out.read_text(encoding="utf-8"), before)
        self.assertNotIn(dnsbl.RELOAD_CMD, run.calls)

    def test_checkconf_failure_on_first_write_leaves_no_file(self) -> None:
        res = self._apply(_cfg("all"), Runner(checkconf_rc=1), with_checkconf=True)
        self.assertFalse(res["ok"])
        self.assertFalse(self.out.exists())

    def test_refuses_symlinked_output(self) -> None:
        self.out.parent.mkdir(parents=True)
        target = Path(self.tmp.name) / "elsewhere.conf"
        target.write_text("keep\n", encoding="utf-8")
        self.out.symlink_to(target)
        res = self._apply(_cfg("all"), Runner())
        self.assertFalse(res["ok"])
        self.assertEqual(target.read_text(encoding="utf-8"), "keep\n")

    def test_feed_refresh_skips_unless_mode_uses_feeds(self) -> None:
        import json

        import update_feeds

        cfg_path = Path(self.tmp.name) / "karamazov.json"
        cfg_path.write_text(json.dumps(_cfg("custom")), encoding="utf-8")
        res = update_feeds._refresh_dns_blocking(cfg_path, Path(self.tmp.name))
        self.assertIn("skipped", res)


if __name__ == "__main__":
    unittest.main()
