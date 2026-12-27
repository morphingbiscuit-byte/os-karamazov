#!/usr/bin/env python3
"""Static validation and script unit tests for OPNsense 26.7 os-karamazov plugin core (Task 8)."""

from __future__ import annotations

import ast
import importlib.util
import io
import json
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hygiene import load_local_patterns  # noqa: E402

PLUGIN_ROOT = REPO_ROOT / "opnsense-plugin"
SRC_ROOT = PLUGIN_ROOT / "src"
SCRIPTS_DIR = SRC_ROOT / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
TEMPLATES_DIR = SRC_ROOT / "opnsense" / "service" / "templates" / "OPNsense" / "Karamazov"

sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-avd"))
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-ml"))
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-heuristics"))


def _find_php_binary() -> str | None:
    win_php = Path(r"C:\tools\php85\php.exe")
    if win_php.is_file():
        return str(win_php)
    return shutil.which("php")


def _load_script_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestTask8FileLayoutAndSyntax(unittest.TestCase):
    """Verify all Task 8 OPNsense plugin files exist and pass XML, PHP, and hygiene checks."""

    EXPECTED_FILES = [
        SRC_ROOT / "etc" / "inc" / "plugins.inc.d" / "karamazov.inc",
        SRC_ROOT / "etc" / "rc.d" / "karamazov_dpid",
        SRC_ROOT / "etc" / "rc.d" / "karamazov_enforcer",
        SRC_ROOT / "etc" / "rc.d" / "karamazov_heuristics",
        SRC_ROOT / "etc" / "rc.d" / "karamazov_avd",
        SRC_ROOT / "etc" / "rc.d" / "karamazov_icapd",
        SRC_ROOT / "etc" / "rc.d" / "karamazov_watchdog",
        SRC_ROOT / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Karamazov" / "Karamazov.xml",
        SRC_ROOT / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Karamazov" / "Karamazov.php",
        SRC_ROOT / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Karamazov" / "ACL" / "ACL.xml",
        SRC_ROOT / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Karamazov" / "Menu" / "Menu.xml",
        SRC_ROOT / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Firewall" / "DynamicAliases" / "KaramazovAliases.php",
        SRC_ROOT / "opnsense" / "service" / "conf" / "actions.d" / "actions_karamazov.conf",
        TEMPLATES_DIR / "+TARGETS",
        TEMPLATES_DIR / "karamazov-suricata.yaml",
        TEMPLATES_DIR / "karamazov-clamd.conf",
        TEMPLATES_DIR / "karamazov-squid-icap.conf",
        TEMPLATES_DIR / "protected-nets.conf",
        TEMPLATES_DIR / "karamazov-pf.conf",
        TEMPLATES_DIR / "karamazov.json",
        TEMPLATES_DIR / "karamazov-dpid.conf",
        TEMPLATES_DIR / "karamazov-heuristics.json",
        TEMPLATES_DIR / "karamazov-avd.json",
        TEMPLATES_DIR / "karamazov-policy.rules",
        TEMPLATES_DIR / "karamazov-custom.yar",
        SRC_ROOT / "opnsense" / "scripts" / "suricata" / "metadata" / "rules" / "karamazov.xml",
        SCRIPTS_DIR / "karamazovctl.py",
        SCRIPTS_DIR / "self_test.py",
        SCRIPTS_DIR / "query_db.py",
    ]

    def test_expected_files_exist(self) -> None:
        missing = [str(p.relative_to(REPO_ROOT)) for p in self.EXPECTED_FILES if not p.is_file()]
        self.assertEqual(missing, [], f"Missing Task 8 files: {missing}")

    def test_all_xml_files_well_formed(self) -> None:
        xml_files = sorted(PLUGIN_ROOT.rglob("*.xml"))
        self.assertGreaterEqual(len(xml_files), 4)
        for xml_path in xml_files:
            with self.subTest(path=str(xml_path.relative_to(REPO_ROOT))):
                ET.parse(xml_path)

    def test_all_php_and_inc_files_pass_lint(self) -> None:
        php_bin = _find_php_binary()
        self.assertIsNotNone(php_bin, "PHP CLI binary not found for syntax verification")
        php_files = sorted(
            list(PLUGIN_ROOT.rglob("*.php")) + list(PLUGIN_ROOT.rglob("*.inc"))
        )
        self.assertGreaterEqual(len(php_files), 3)
        for php_path in php_files:
            with self.subTest(path=str(php_path.relative_to(REPO_ROOT))):
                proc = subprocess.run(
                    [php_bin, "-l", str(php_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"php -l failed for {php_path}: {proc.stdout}\n{proc.stderr}",
                )

    def test_plugins_inc_hooks_and_firewall_rules(self) -> None:
        inc_path = SRC_ROOT / "etc" / "inc" / "plugins.inc.d" / "karamazov.inc"
        text = inc_path.read_text(encoding="utf-8")
        for fn in (
            "function karamazov_enabled(",
            "function karamazov_services(",
            "function karamazov_configure(",
            "function karamazov_firewall(",
            "function karamazov_syslog(",
            "function karamazov_cron(",
        ):
            self.assertIn(fn, text)

        for svc in (
            "karamazov_dpid",
            "karamazov_enforcer",
            "karamazov_heuristics",
            "karamazov_avd",
            "karamazov_icapd",
            "karamazov_watchdog",
        ):
            self.assertIn(svc, text)

        for token in (
            "registerFilterRule",
            "'to_port' => '443'",
            "udp",
            "blockQuic",
            "enableIcap",
            "karamazov_module_enabled('dpiEnabled')",
            "karamazovNode->zones->zone",
            "$fw->registerAnchor('karamazov', 'fw', 0, $placement, $placement === 'head')",
            "return $priority === 'last' ? 'tail' : 'head';",
            "pfctl -a karamazov -f /usr/local/etc/karamazov/pf-karamazov.conf",
        ):
            self.assertIn(token, text)

        # Ensure anchor-only tables are NOT referenced in main-ruleset registerFilterRule calls.
        self.assertNotIn("'<karamazov_ban>'", text)
        self.assertNotIn("'<karamazov_feed_ban>'", text)
        self.assertNotIn("'<karamazov_allowlist>'", text)
        self.assertNotIn("'destination' => ['port'", text)
        self.assertNotIn("failsafe_bypass", text)
        self.assertNotIn("'type' => 'pass',\n                'descr' => sprintf('Karamazov fail-safe", text)

    def test_rc_d_scripts_structure_and_pidfiles(self) -> None:
        daemons = [
            "karamazov_dpid",
            "karamazov_enforcer",
            "karamazov_heuristics",
            "karamazov_avd",
            "karamazov_icapd",
            "karamazov_watchdog",
        ]
        for daemon in daemons:
            rc_path = SRC_ROOT / "etc" / "rc.d" / daemon
            text = rc_path.read_text(encoding="utf-8")
            with self.subTest(daemon=daemon):
                self.assertTrue(text.startswith("#!/bin/sh\n"))
                self.assertIn("/etc/rc.subr", text)
                self.assertIn(f"name={daemon}", text)
                self.assertIn(f"/var/run/karamazov/{daemon}.pid", text)
                self.assertIn("/usr/sbin/daemon", text)
                self.assertIn('extra_commands="status"', text)
                self.assertIn("run_rc_command", text)

    def test_model_xml_acl_menu_and_suricata_metadata(self) -> None:
        karamazov_xml = ET.parse(
            SRC_ROOT / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Karamazov" / "Karamazov.xml"
        ).getroot()
        items = karamazov_xml.find("items")
        self.assertIsNotNone(items)
        for section in (
            "general",
            "zones",
            "inspection",
            "dpiRules",
            "heuristics",
            "antivirus",
            "feeds",
        ):
            self.assertIsNotNone(items.find(section), f"Missing <{section}> in Karamazov.xml")

        # Zones are user-defined: no built-in zone, unzoned traffic is only monitored by default.
        self.assertEqual(items.findtext("zones/defaultMode/Default"), "monitor")
        self.assertEqual(items.find("zones/zone").get("type"), "ArrayField")
        self.assertEqual(items.findtext("zones/zone/mode/Default"), "monitor")
        self.assertEqual(items.findtext("zones/zone/icap/Default"), "0")
        self.assertEqual(items.findtext("zones/zone/interfaces/Multiple"), "Y")
        for legacy in ("labMode", "labInterface", "serversMode", "dmzMode", "socMode", "wanMode"):
            self.assertIsNone(items.find(f"zones/{legacy}"), legacy)
        self.assertEqual(items.findtext("inspection/enableIcap/Default"), "0")
        self.assertIsNone(items.find("inspection/icapZones"))
        for module in ("dpiEnabled", "heuristicsEnabled", "antivirusEnabled"):
            self.assertEqual(items.findtext(f"general/{module}/Default"), "1", module)
        self.assertEqual(items.findtext("feeds/includeOptIn/Default"), "0")

        acl_text = (
            SRC_ROOT / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Karamazov" / "ACL" / "ACL.xml"
        ).read_text(encoding="utf-8")
        self.assertIn("page-services-karamazov", acl_text)
        self.assertIn("ui/karamazov/*", acl_text)
        self.assertIn("api/karamazov/*", acl_text)

        menu_text = (
            SRC_ROOT / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Karamazov" / "Menu" / "Menu.xml"
        ).read_text(encoding="utf-8")
        for label in (
            "Dashboard",
            "Threats",
            "Inspection",
            "Applications",
            "Behaviour checks",
            "File scanning",
            "Policy &amp; Rollback",
        ):
            self.assertIn(label, menu_text)

        suri_meta = ET.parse(
            SRC_ROOT / "opnsense" / "scripts" / "suricata" / "metadata" / "rules" / "karamazov.xml"
        ).getroot()
        files_text = [el.text for el in suri_meta.findall(".//file") if el.text]
        self.assertIn("karamazov-custom.rules", files_text)

    def test_checking_the_lists_changes_nothing_in_use(self) -> None:
        php = (SRC_ROOT / "opnsense/mvc/app/controllers/OPNsense/Karamazov/Api/PolicyController.php").read_text(encoding="utf-8")
        body = php.split("function checkCustomListsAction", 1)[1].split("\n    }", 1)[0]
        self.assertLess(body.index("throwReadOnly()"), body.index("template reload"))
        self.assertIn("['OPNsense/KaramazovCheck']", body)
        actions = (SRC_ROOT / "opnsense/service/conf/actions.d/actions_karamazov.conf").read_text(encoding="utf-8")
        check = actions.split("[custom.check]", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(re.findall(r"--\w[\w-]*(?: \S+)?", check), [
            "--check --src-dir", "--protected-nets /usr/local/etc/karamazov/check/protected-nets.conf",
            "--config /usr/local/etc/karamazov/check/settings.json"])
        self.assertIn("--src-dir /usr/local/etc/karamazov/check ", check)

    def test_actions_karamazov_conf_and_templates_invariants(self) -> None:
        actions_text = (
            SRC_ROOT / "opnsense" / "service" / "conf" / "actions.d" / "actions_karamazov.conf"
        ).read_text(encoding="utf-8")
        required_sections = [
            "start",
            "stop",
            "restart",
            "status",
            "reconfigure",
            "validate",
            "updatefeeds",
            "rollbackfeeds",
            "quarantine.list",
            "quarantine.delete",
            "quarantine.purge",
            "threats.query",
            "threats.summary",
            "policy.mlrollback",
            "policy.snapshot",
            "policy.listsnapshots",
            "policy.rollback",
            "policy.selftest",
            "stream.threats",
        ]
        for sec in required_sections:
            self.assertIn(f"[{sec}]", actions_text)

        # Ensure zero shell metacharacters in command/parameters lines.
        forbidden_shell = ("&&", "||", ";", "|", "`", "$(", "sh -c")
        for line in actions_text.splitlines():
            if line.startswith(("command:", "parameters:")):
                for tok in forbidden_shell:
                    self.assertNotIn(tok, line, f"Unsafe shell token {tok!r} in {line!r}")

        targets_text = (TEMPLATES_DIR / "+TARGETS").read_text(encoding="utf-8")
        self.assertIn("karamazov-suricata.yaml:/usr/local/etc/suricata/conf.d/karamazov.yaml", targets_text)
        self.assertNotIn(":/usr/local/etc/suricata/suricata.yaml", targets_text)
        self.assertIn("karamazov-clamd.conf:/usr/local/etc/karamazov/clamd.conf", targets_text)
        self.assertIn("karamazov-squid-icap.conf:/usr/local/etc/karamazov/squid-icap.conf", targets_text)
        self.assertIn("protected-nets.conf:/usr/local/etc/karamazov/protected-nets.conf", targets_text)
        self.assertIn("karamazov-pf.conf:/usr/local/etc/karamazov/pf-karamazov.conf", targets_text)
        self.assertIn("karamazov.json:/usr/local/etc/karamazov/karamazov.json", targets_text)
        self.assertIn("karamazov-custom.yar:/usr/local/etc/karamazov/custom.yar", targets_text)

        suri_tpl = (TEMPLATES_DIR / "karamazov-suricata.yaml").read_text(encoding="utf-8")
        self.assertIn("eve-log:", suri_tpl)
        self.assertIn("/var/log/suricata/eve.json", suri_tpl)
        self.assertIn("/var/run/karamazov/eve.sock", suri_tpl)
        self.assertIn("ja4-fingerprints: yes", suri_tpl)
        self.assertIn("file-store:", suri_tpl)
        self.assertIn("100mb", suri_tpl)
        self.assertNotIn("rule-files:", suri_tpl)

        policy_tpl = (TEMPLATES_DIR / "karamazov-policy.rules").read_text(encoding="utf-8")
        self.assertIn("helpers.toList('OPNsense.Karamazov.dpiRules.rule')", policy_tpl)
        self.assertNotIn(".items()", policy_tpl)

        prot_tpl = (TEMPLATES_DIR / "protected-nets.conf").read_text(encoding="utf-8")
        self.assertIn("'.' in ifcfg.ipaddr or ':' in ifcfg.ipaddr", prot_tpl)
        self.assertIn("ifcfg.ipaddr is defined", prot_tpl)
        self.assertIn("'128' if ':' in ifcfg.ipaddr else '32'", prot_tpl)

        clamd_tpl = (TEMPLATES_DIR / "karamazov-clamd.conf").read_text(encoding="utf-8")
        for directive in (
            "AlertOLE2Macros yes",
            "ConcurrentDatabaseReload no",
            "StreamMaxLength 25M",
            "HeuristicScanPrecedence no",
            "AlertBrokenExecutables yes",
            "AlertBrokenMedia yes",
            "AlertEncrypted yes",
            "DetectPUA yes",
        ):
            self.assertIn(directive, clamd_tpl)
        self.assertNotIn("AlertMacros", clamd_tpl)

        avd_tpl = (TEMPLATES_DIR / "karamazov-avd.json").read_text(encoding="utf-8")
        self.assertIn("OPNsense.Karamazov.inspection.clamdHost", avd_tpl)
        self.assertIn("127.0.0.1", avd_tpl)

        self.assertIn("type:stream_output", actions_text)
        self.assertIn("[servicestatus]", actions_text)
        self.assertIn("[threats.ban]", actions_text)
        self.assertIn("[threats.unban]", actions_text)
        self.assertIn("ban --ip=%s --ttl=%s --reason=%s", actions_text)
        self.assertIn("unban --ip=%s", actions_text)
        self.assertIn("--limit=%s --offset=%s --zone=%s --detector=%s --search=%s", actions_text)
        self.assertIn("--sha256=%s", actions_text)
        self.assertIn("--target=%s", actions_text)
        self.assertIn("rollback --to=%s", actions_text)
        self.assertIn("--since-id=%s", actions_text)
        self.assertIn("--config /usr/local/etc/karamazov/karamazov.json", actions_text)
        for line in actions_text.splitlines():
            if line.startswith("parameters:") and "%s" in line:
                self.assertNotIn("'%s'", line, f"Double-quoted %s in {line!r}")

        pf_tpl = (TEMPLATES_DIR / "karamazov-pf.conf").read_text(encoding="utf-8")
        self.assertIn("table <karamazov_allowlist> persist", pf_tpl)
        self.assertIn("table <karamazov_ban> persist", pf_tpl)
        self.assertIn("table <karamazov_feed_ban> persist", pf_tpl)
        # From a listed address nothing gets through, not even to the firewall's own (protected) addresses.
        # The allowlist only exempts connections that protected hosts begin. A "pass quick" here would skip the
        # site's own default-deny isolation rules for every protected net.
        self.assertNotRegex(pf_tpl, r"(?m)^\s*pass\b")
        self.assertIn("block drop in quick from <karamazov_ban> to any", pf_tpl)
        self.assertIn("block drop quick from ! <karamazov_allowlist> to <karamazov_ban>", pf_tpl)
        self.assertIn("block drop in quick from <karamazov_feed_ban> to any", pf_tpl)
        self.assertIn("block drop quick from ! <karamazov_allowlist> to <karamazov_feed_ban>", pf_tpl)

        dpid_rc = (SRC_ROOT / "etc" / "rc.d" / "karamazov_dpid").read_text(encoding="utf-8")
        self.assertIn("/usr/local/etc/karamazov/dpid.conf", dpid_rc)
        # status reports enabled from rc.conf.d so the dashboard can tell "disabled" from "crashed".
        ctl = _load_script_module("karamazovctl_status_enabled", SCRIPTS_DIR / "karamazovctl.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            rc_dir = Path(tmpdir) / "rc.conf.d"
            rc_dir.mkdir()
            (rc_dir / "karamazov_icapd").write_text('karamazov_icapd_enable="NO"\n', encoding="utf-8")
            (rc_dir / "karamazov_dpid").write_text('karamazov_dpid_enable="YES"\n', encoding="utf-8")
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                ctl.main(["status", "--run-dir", str(Path(tmpdir) / "run"), "--rc-conf-dir", str(rc_dir)])
            svcs = json.loads(buf.getvalue())["services"]
            self.assertIs(svcs["karamazov_icapd"]["enabled"], False)
            self.assertIs(svcs["karamazov_dpid"]["enabled"], True)
            self.assertIsNone(svcs["karamazov_avd"]["enabled"])
        # rc.subr runs the whole command as ${name}_user: bpf(4) must be opened as root first.
        self.assertNotRegex(dpid_rc, r"karamazov_dpid_user\b")
        for rc_path in sorted((SRC_ROOT / "etc" / "rc.d").glob("karamazov_*")):
            rc_text = rc_path.read_text(encoding="utf-8")
            # The pidfile must hold the child PID, or rc.subr status/stop never match procname.
            self.assertIn("-f -p ${pidfile}", rc_text, rc_path.name)
            self.assertNotIn("-P ${pidfile}", rc_text, rc_path.name)

        enforcer_src = (REPO_ROOT / "daemon" / "karamazov-enforcer" / "karamazov_enforcer.py").read_text(encoding="utf-8")
        # OPNsense uses the _karamazov group; the OpenWrt init script sets KARAMAZOV_GROUP=karamazov.
        self.assertIn('grp.getgrnam(os.environ.get("KARAMAZOV_GROUP") or "_karamazov")', enforcer_src)
        self.assertIn('KARAMAZOV_PF_ANCHOR = "karamazov"', enforcer_src)
        self.assertIn('"-a", self.pf_anchor', enforcer_src)

        icap_tpl = (TEMPLATES_DIR / "karamazov-squid-icap.conf").read_text(encoding="utf-8")
        self.assertIn("reqmod_precache", icap_tpl)
        self.assertIn("respmod_precache", icap_tpl)
        self.assertIn("icap://127.0.0.1:1344/", icap_tpl)
        self.assertIn("icap_preview_enable on", icap_tpl)
        self.assertIn("icap_preview_size 4096", icap_tpl)

    def test_no_em_dashes_no_local_patterns_no_shell_true(self) -> None:
        disallowed_ips = load_local_patterns(REPO_ROOT)
        for path in PLUGIN_ROOT.rglob("*"):
            if not path.is_file():
                continue
            if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo", ".so", ".o", ".a", ".yarc", ".karamazovml"}:
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"Em-dash found in {path}")
            self.assertNotIn(".innerHTML =", text, f"Unsafe innerHTML in {path}")
            for pat in disallowed_ips:
                self.assertIsNone(pat.search(text), f"Disallowed IP {pat.pattern} in {path}")

        for py_path in SCRIPTS_DIR.glob("*.py"):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.keyword) and node.arg == "shell":
                    if isinstance(node.value, ast.Constant) and node.value.value is True:
                        self.fail(f"shell=True forbidden in {py_path}")


class TestControlAndQueryScripts(unittest.TestCase):
    """Functional unit tests for karamazovctl.py, self_test.py, and query_db.py."""

    def test_karamazovctl_validate_ban_quarantine_and_ml_rollback(self) -> None:
        karamazovctl = _load_script_module("karamazovctl_mod", SCRIPTS_DIR / "karamazovctl.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg = tmp / "karamazov.json"
            cfg.write_text(
                json.dumps(
                    {
                        "general": {"enabled": True, "mode": "enforce", "memoryCapMb": 4096},
                        "zones": {"LAB": "enforce", "SERVERS": "monitor", "DMZ": "monitor"},
                        "inspection": {"clamdMode": "local"},
                    }
                ),
                encoding="utf-8",
            )
            prot = tmp / "protected-nets.conf"
            prot.write_text("192.0.2.0/30\n198.51.100.53/32\n", encoding="utf-8")

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = karamazovctl.main(["validate", "--config", str(cfg), "--protected-nets", str(prot)])
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["ok"])

            # Invalid IP / command injection attempt rejected cleanly.
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_bad = karamazovctl.main(["ban", "--ip", "203.0.113.5;rm -rf /", "--ttl", "600"])
            self.assertNotEqual(rc_bad, 0)
            self.assertFalse(json.loads(buf.getvalue())["ok"])

            # Protected IP ban rejected.
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_prot = karamazovctl.main(
                    ["ban", "--ip", "192.0.2.1", "--protected-nets", str(prot)]
                )
            self.assertNotEqual(rc_prot, 0)
            self.assertFalse(json.loads(buf.getvalue())["ok"])

            # Quarantine list / delete / purge with strict SHA-256 validation.
            from quarantine import QuarantineVault

            vault_dir = tmp / "quarantine"
            vault = QuarantineVault(vault_dir=vault_dir)
            meta1 = vault.quarantine_bytes(b"bad1", filename="evil1.exe", reason="test1", stage="yara", score=95)
            meta2 = vault.quarantine_bytes(b"bad2", filename="evil2.exe", reason="test2", stage="clamd", score=99)

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_ql = karamazovctl.main(["quarantine-list", "--vault-dir", str(vault_dir)])
            self.assertEqual(rc_ql, 0)
            ql_out = json.loads(buf.getvalue())
            self.assertEqual(len(ql_out["items"]), 2)

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_qbad = karamazovctl.main(
                    ["quarantine-delete", "--vault-dir", str(vault_dir), "--sha256", "../etc/passwd"]
                )
            self.assertNotEqual(rc_qbad, 0)

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_qdel = karamazovctl.main(
                    ["quarantine-delete", "--vault-dir", str(vault_dir), "--sha256", meta1["sha256"]]
                )
            self.assertEqual(rc_qdel, 0)
            self.assertTrue(json.loads(buf.getvalue())["deleted"])

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_qpurge = karamazovctl.main(["quarantine-purge", "--vault-dir", str(vault_dir)])
            self.assertEqual(rc_qpurge, 0)
            self.assertEqual(json.loads(buf.getvalue())["removed"], 1)
            self.assertEqual(meta2["sha256"] in [x["sha256"] for x in vault.list_items()], False)

            # ML rollback via ModelManager.
            from model_manager import ModelManager

            model_dir = tmp / "models"
            mgr = ModelManager(model_dir=model_dir)
            self.assertTrue(mgr.active_path.is_file())
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_rb = karamazovctl.main(
                    ["ml-rollback", "--model-dir", str(model_dir), "--target", "factory-default"]
                )
            self.assertEqual(rc_rb, 0)
            rb_out = json.loads(buf.getvalue())
            self.assertTrue(rb_out["ok"])
            self.assertEqual(rb_out["target_used"], "factory-default")

            # Invalid DPI policy rejected by validate.
            bad_policy = tmp / "bad-dpi.conf"
            bad_policy.write_text("bad_action | * | * | * | * | * | *\n", encoding="utf-8")
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_val_bad = karamazovctl.main(
                    ["validate", "--config", str(cfg), "--protected-nets", str(prot), "--dpi-policy", str(bad_policy)]
                )
            self.assertNotEqual(rc_val_bad, 0)
            self.assertFalse(json.loads(buf.getvalue())["ok"])

    def test_self_test_verifies_configs_models_yarc_and_sqlite(self) -> None:
        self_test = _load_script_module("self_test_mod", SCRIPTS_DIR / "self_test.py")
        from model_manager import ModelManager

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg = tmp / "karamazov.json"
            cfg.write_text(json.dumps({"general": {"enabled": True, "mode": "monitor"}}), encoding="utf-8")
            prot = tmp / "protected-nets.conf"
            prot.write_text("127.0.0.0/8\n192.0.2.0/30\n", encoding="utf-8")
            clamd_conf = tmp / "clamd.conf"
            clamd_conf.write_text("OLE2BlockMacros yes\nStreamMaxLength 25M\n", encoding="utf-8")
            suri_conf = tmp / "karamazov.yaml"
            suri_conf.write_text("%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n", encoding="utf-8")

            model_dir = tmp / "models"
            ModelManager(model_dir=model_dir)
            feeds_dir = tmp / "feeds"
            feeds_dir.mkdir()
            yarc = feeds_dir / "karamazov-compiled.yarc"
            yarc.write_bytes(b"YARA_TEST_BLOB")
            db_path = tmp / "karamazov.db"
            conn = sqlite3.connect(str(db_path))
            conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, score INTEGER);")
            conn.commit()
            conn.close()

            report = self_test.run_self_test(
                config_path=cfg,
                protected_nets_path=prot,
                clamd_conf_path=clamd_conf,
                suricata_conf_path=suri_conf,
                model_dir=model_dir,
                feeds_dir=feeds_dir,
                db_path=db_path,
                offline=True,
            )
            self.assertTrue(report["ok"], f"Self-test failed unexpectedly: {report}")

            # Tamper active.karamazovml and confirm self-test catches SHA-256 failure.
            active_ml = model_dir / "active.karamazovml"
            raw = bytearray(active_ml.read_bytes())
            raw[-1] ^= 0xFF
            active_ml.write_bytes(bytes(raw))

            bad_report = self_test.run_self_test(
                config_path=cfg,
                protected_nets_path=prot,
                clamd_conf_path=clamd_conf,
                suricata_conf_path=suri_conf,
                model_dir=model_dir,
                feeds_dir=feeds_dir,
                db_path=db_path,
                offline=True,
            )
            self.assertFalse(bad_report["ok"])

    def test_query_db_parameterized_queries_and_sqli_resistance(self) -> None:
        query_db = _load_script_module("query_db_mod", SCRIPTS_DIR / "query_db.py")
        from detectors import Finding
        from engine import TelemetryDB

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "karamazov.db"
            db = TelemetryDB(db_path=db_path)
            db.insert_finding(
                Finding(
                    ts=1700000100.0,
                    detector="dga_dns",
                    mitre_id="T1568.002",
                    score=88,
                    src_ip="203.0.113.20",
                    dst_ip="198.51.100.53",
                    dst_port=53,
                    proto="UDP",
                    vlan_zone="LAB",
                    sni="xkq9z1a9.example.test",
                    ja4="",
                    summary="High-entropy domain",
                ),
                action="ban",
            )
            db.insert_finding(
                Finding(
                    ts=1700000200.0,
                    detector="ja4_mismatch",
                    mitre_id="T1071.001",
                    score=62,
                    src_ip="198.51.100.40",
                    dst_ip="203.0.113.99",
                    dst_port=443,
                    proto="TCP",
                    vlan_zone="SERVERS",
                    sni="cdn.example.test",
                    ja4="t13d1516h2_8daaf6152771_e5627efa2ab1",
                    summary="JA4 mismatch",
                ),
                action="alert",
            )
            db.close()

            feeds_dir = tmp / "feeds"
            feeds_dir.mkdir()
            (feeds_dir / "feeds_metadata.json").write_text(
                json.dumps({"active_feed_count": 18, "suricata_rule_count": 32}),
                encoding="utf-8",
            )

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = query_db.main(["summary", "--db", str(db_path), "--feeds-dir", str(feeds_dir)])
            self.assertEqual(rc, 0)
            summary = json.loads(buf.getvalue())
            self.assertEqual(summary["total_findings"], 2)
            self.assertEqual(summary["high_severity"], 1)

            # SQLi attempt in zone/search must be treated as literal bound value and never error or dump table.
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_sqli = query_db.main(
                    [
                        "events",
                        "--db",
                        str(db_path),
                        "--zone",
                        "LAB' OR '1'='1",
                        "--search",
                        "'; DROP TABLE findings; --",
                    ]
                )
            self.assertEqual(rc_sqli, 0)
            ev_out = json.loads(buf.getvalue())
            self.assertEqual(ev_out["items"], [])

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_all = query_db.main(["events", "--db", str(db_path), "--limit", "999999", "--offset", "-5"])
            self.assertEqual(rc_all, 0)
            all_out = json.loads(buf.getvalue())
            self.assertEqual(all_out["limit"], 1000)
            self.assertEqual(all_out["offset"], 0)
            self.assertEqual(len(all_out["items"]), 2)

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_filt = query_db.main(["events", "--db", str(db_path), "--zone", "LAB", "--min-score", "80", "--search", "xkq9"])
            self.assertEqual(rc_filt, 0)
            filt_out = json.loads(buf.getvalue())
            self.assertEqual(len(filt_out["items"]), 1)
            self.assertEqual(filt_out["items"][0]["detector"], "dga_dns")

            # Empty filter strings must act as no filter.
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_empty = query_db.main(["events", "--db", str(db_path), "--zone=", "--detector=", "--search="])
            self.assertEqual(rc_empty, 0)
            self.assertEqual(len(json.loads(buf.getvalue())["items"]), 2)

            stream_out = query_db.query_stream_once(db_path, since_id=1)
            self.assertEqual(len(stream_out["items"]), 1)
            self.assertEqual(stream_out["items"][0]["id"], 2)

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_feeds = query_db.main(["feeds", "--feeds-dir", str(feeds_dir)])
            self.assertEqual(rc_feeds, 0)
            self.assertEqual(json.loads(buf.getvalue())["active_feed_count"], 18)

    def test_daemon_entrypoints_and_reconfigure_icap_stop(self) -> None:
        daemon_scripts = [
            REPO_ROOT / "daemon" / "karamazov-heuristics" / "engine.py",
            REPO_ROOT / "daemon" / "karamazov-avd" / "scanner.py",
            REPO_ROOT / "daemon" / "karamazov-avd" / "icap_server.py",
        ]
        for idx, script_path in enumerate(daemon_scripts):
            mod = _load_script_module(f"daemon_cli_mod_{idx}", script_path)
            self.assertTrue(callable(getattr(mod, "main", None)), f"Missing main() in {script_path}")
            proc = subprocess.run(
                [sys.executable, str(script_path), "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"--help failed for {script_path}: {proc.stderr}")
            self.assertIn("--config", proc.stdout)

        karamazovctl = _load_script_module("karamazovctl_reconf_mod", SCRIPTS_DIR / "karamazovctl.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg = tmp / "karamazov.json"
            cfg.write_text(
                json.dumps(
                    {
                        "general": {"enabled": True, "mode": "monitor", "memoryCapMb": 4096},
                        "default_zone_mode": "monitor",
                        "zones": [{"name": "HOME", "mode": "enforce", "icap": False, "devices": ["", "igb1"], "networks": [""]}],
                        "inspection": {"enableIcap": False, "clamdMode": "local"},
                    }
                ),
                encoding="utf-8",
            )
            # DPI starts only once an interface is chosen (the rendered dpid.conf names one).
            (tmp / "dpid.conf").write_text("iface=igb1\n", encoding="utf-8")
            prot = tmp / "protected-nets.conf"
            prot.write_text("127.0.0.0/8\n", encoding="utf-8")
            rc_conf_dir = tmp / "rc.conf.d"
            calls: list[tuple[str, str]] = []

            def _fake_svc(action: str, svc: str):
                calls.append((action, svc))
                return {"service": svc, "action": action, "returncode": 0, "stdout": "", "stderr": ""}

            with patch.object(karamazovctl, "_service_cmd", side_effect=_fake_svc):
                buf = io.StringIO()
                with patch("sys.stdout", buf):
                    rc = karamazovctl.main(
                        [
                            "reconfigure",
                            "--config",
                            str(cfg),
                            "--protected-nets",
                            str(prot),
                            "--rc-conf-dir",
                            str(rc_conf_dir),
                            "--feed-domains",
                            str(rc_conf_dir.parent / "feeds" / "domains.txt"),
                            "--custom-src",
                            str(rc_conf_dir.parent / "custom"),
                            "--custom-out",
                            str(rc_conf_dir.parent / "custom-out"),
                            "--local-rules",
                            str(rc_conf_dir.parent / "local.rules"),
                            "--enforcer-sock",
                            str(rc_conf_dir.parent / "missing.sock"),
                            "--snapshots-dir",
                            str(rc_conf_dir.parent / "snapshots"),
                        ]
                    )
            self.assertEqual(rc, 0)
            self.assertIn(("stop", "karamazov_icapd"), calls)
            self.assertNotIn(("restart", "karamazov_icapd"), calls)
            self.assertEqual((rc_conf_dir / "karamazov_icapd").read_text(encoding="utf-8").strip(), 'karamazov_icapd_enable="NO"')
            self.assertEqual((rc_conf_dir / "karamazov_dpid").read_text(encoding="utf-8").strip(), 'karamazov_dpid_enable="YES"')
            # Local ClamAV is started with the Karamazov clamd.conf and kept fresh by freshclam.
            clamd_rc = (rc_conf_dir / "clamav_clamd").read_text(encoding="utf-8")
            self.assertIn('clamav_clamd_enable="YES"', clamd_rc)
            self.assertIn('clamav_clamd_flags="-c /usr/local/etc/karamazov/clamd.conf"', clamd_rc)
            self.assertIn('clamav_freshclam_enable="YES"', (rc_conf_dir / "clamav_freshclam").read_text(encoding="utf-8"))
            self.assertIn(("restart", "clamav_freshclam"), calls)
            self.assertIn(("restart", "clamav_clamd"), calls)

            # Remote clamd: Karamazov stops only the local services it manages.
            cfg_data = json.loads(cfg.read_text(encoding="utf-8"))
            cfg_data["inspection"]["clamdMode"] = "remote"
            cfg.write_text(json.dumps(cfg_data), encoding="utf-8")
            calls.clear()
            with patch.object(karamazovctl, "_service_cmd", side_effect=_fake_svc):
                with patch("sys.stdout", io.StringIO()):
                    karamazovctl.main(["reconfigure", "--config", str(cfg), "--protected-nets", str(prot), "--rc-conf-dir", str(rc_conf_dir),
                                      "--custom-src", str(rc_conf_dir.parent / "custom"), "--custom-out", str(rc_conf_dir.parent / "custom-out"),
                                      "--local-rules", str(rc_conf_dir.parent / "local.rules"), "--enforcer-sock", str(rc_conf_dir.parent / "none.sock"),
                                      "--snapshots-dir", str(rc_conf_dir.parent / "snapshots")])
            self.assertIn(("stop", "clamav_clamd"), calls)
            self.assertIn('clamav_clamd_enable="NO"', (rc_conf_dir / "clamav_clamd").read_text(encoding="utf-8"))

            # A ClamAV not managed by Karamazov (no marker) is never touched.
            (rc_conf_dir / "clamav_clamd").write_text('clamav_clamd_enable="YES"\n', encoding="utf-8")
            (rc_conf_dir / "clamav_freshclam").write_text('clamav_freshclam_enable="YES"\n', encoding="utf-8")
            calls.clear()
            with patch.object(karamazovctl, "_service_cmd", side_effect=_fake_svc):
                with patch("sys.stdout", io.StringIO()):
                    karamazovctl.main(["reconfigure", "--config", str(cfg), "--protected-nets", str(prot), "--rc-conf-dir", str(rc_conf_dir),
                                      "--custom-src", str(rc_conf_dir.parent / "custom"), "--custom-out", str(rc_conf_dir.parent / "custom-out"),
                                      "--local-rules", str(rc_conf_dir.parent / "local.rules"), "--enforcer-sock", str(rc_conf_dir.parent / "none.sock"),
                                      "--snapshots-dir", str(rc_conf_dir.parent / "snapshots")])
            self.assertFalse(any(svc.startswith("clamav_") for _, svc in calls))
            self.assertEqual((rc_conf_dir / "clamav_clamd").read_text(encoding="utf-8"), 'clamav_clamd_enable="YES"\n')


    def test_threat_stream_opens_immediately_without_findings(self) -> None:
        # EventSource stays "connecting" until the first byte arrives; with no findings the
        # stream must still send an SSE comment at once, then keepalives.
        query_db = _load_script_module("query_db_stream_open", SCRIPTS_DIR / "query_db.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            buf = io.StringIO()
            clock = iter([0.0, 0.0, 0.5, 16.0, 16.5, 31.0, 61.0, 61.0, 61.0])
            with patch("sys.stdout", buf), patch.object(query_db.time, "sleep", lambda s: None), \
                    patch.object(query_db.time, "monotonic", lambda: next(clock)):
                rc = query_db.main(["stream", "--db", str(Path(tmpdir) / "missing.db"), "--duration", "60"])
            out = buf.getvalue()
            self.assertEqual(rc, 0)
            self.assertTrue(out.startswith(":"), out[:80])
            self.assertNotIn("data:", out)
            self.assertGreaterEqual(out.count("\n:"), 1, "expected at least one keepalive comment")

    def test_update_feeds_reads_karamazov_json_config_and_watchdog_handles_failure(self) -> None:
        update_feeds = _load_script_module("update_feeds_cfg_mod", SCRIPTS_DIR / "update_feeds.py")
        self_test = _load_script_module("self_test_watch_mod", SCRIPTS_DIR / "self_test.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg = tmp / "karamazov.json"
            cfg.write_text(
                json.dumps(
                    {
                        "feeds": {
                            "includeOptIn": True,
                            "disabledFeeds": "abuse_ipdb, alienvault_otx",
                        }
                    }
                ),
                encoding="utf-8",
            )
            include_opt, disabled = update_feeds.load_karamazov_feed_config(cfg)
            self.assertTrue(include_opt)
            self.assertEqual(disabled, {"abuse_ipdb", "alienvault_otx"})

            res = self_test.run_watchdog_once(
                config_path=tmp / "missing.json",
                protected_nets_path=tmp / "missing.conf",
                clamd_conf_path=tmp / "missing_clamd.conf",
                suricata_conf_path=tmp / "missing_suri.yaml",
                model_dir=tmp / "models",
                feeds_dir=tmp / "feeds",
                db_path=tmp / "missing.db",
                consecutive_failures=2,
                rollback_threshold=3,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["consecutive_failures"], 3)
            self.assertTrue(res["alert_triggered"])


class TestTask9MvcApiAndForms(unittest.TestCase):
    """Static validation and security audit for Task 9 MVC controllers and Form XMLs."""

    CONTROLLERS_DIR = (
        SRC_ROOT / "opnsense" / "mvc" / "app" / "controllers" / "OPNsense" / "Karamazov"
    )
    API_DIR = CONTROLLERS_DIR / "Api"
    FORMS_DIR = CONTROLLERS_DIR / "forms"

    EXPECTED_TASK9_FILES = [
        CONTROLLERS_DIR / "IndexController.php",
        API_DIR / "ServiceController.php",
        API_DIR / "SettingsController.php",
        API_DIR / "ThreatsController.php",
        API_DIR / "PolicyController.php",
        FORMS_DIR / "general.xml",
        FORMS_DIR / "inspection.xml",
        FORMS_DIR / "dpiRule.xml",
        FORMS_DIR / "zone.xml",
        FORMS_DIR / "heuristics.xml",
        FORMS_DIR / "antivirus.xml",
        FORMS_DIR / "rules.xml",
        FORMS_DIR / "customFeed.xml",
    ]

    @staticmethod
    def _extract_php_method_body(text: str, method_name: str) -> str:
        sig_match = re.search(
            rf"public\s+function\s+{re.escape(method_name)}\s*\([^)]*\)\s*(?::\s*array\s*)?\{{",
            text,
        )
        if sig_match is None:
            raise AssertionError(f"Method {method_name} not found")
        start = sig_match.end()
        depth = 1
        idx = start
        while idx < len(text) and depth > 0:
            ch = text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        return text[start : idx - 1]

    def test_task9_files_exist(self) -> None:
        missing = [
            str(p.relative_to(REPO_ROOT))
            for p in self.EXPECTED_TASK9_FILES
            if not p.is_file()
        ]
        self.assertEqual(missing, [], f"Missing Task 9 files: {missing}")

    def test_form_xml_field_ids_resolve_to_karamazov_model(self) -> None:
        karamazov_xml = ET.parse(
            SRC_ROOT
            / "opnsense"
            / "mvc"
            / "app"
            / "models"
            / "OPNsense"
            / "Karamazov"
            / "Karamazov.xml"
        ).getroot()
        items = karamazov_xml.find("items")
        self.assertIsNotNone(items)

        valid_paths: set[str] = set()
        for section in list(items):
            if section.tag == "dpiRules":
                rule_node = section.find("rule")
                if rule_node is not None:
                    for field in list(rule_node):
                        valid_paths.add(f"dpiRule.{field.tag}")
            elif section.tag == "zones":
                for field in list(section):
                    if field.tag == "zone":
                        for sub in list(field):
                            valid_paths.add(f"zone.{sub.tag}")
                    else:
                        valid_paths.add(f"karamazov.zones.{field.tag}")
            elif section.tag == "custom":
                for field in list(section):
                    if field.tag == "feed":
                        for sub in list(field):
                            valid_paths.add(f"feed.{sub.tag}")
                    else:
                        valid_paths.add(f"karamazov.custom.{field.tag}")
            else:
                for field in list(section):
                    valid_paths.add(f"karamazov.{section.tag}.{field.tag}")

        seen_ids: set[str] = set()
        for form_name in ("general", "inspection", "dpiRule", "zone", "heuristics", "antivirus", "rules", "customFeed"):
            form_path = self.FORMS_DIR / f"{form_name}.xml"
            root = ET.parse(form_path).getroot()
            self.assertEqual(root.tag, "form", f"Root tag must be <form> in {form_path}")
            fields = root.findall("field")
            self.assertGreater(len(fields), 0, f"No <field> entries in {form_path}")
            for field in fields:
                fid = (field.findtext("id") or "").strip()
                label = (field.findtext("label") or "").strip()
                ftype = (field.findtext("type") or "").strip()
                if ftype == "header":
                    # OPNsense section header row: a label only, no model field behind it.
                    self.assertTrue(label, f"Header without <label> in {form_path}")
                    continue
                self.assertTrue(fid, f"Missing <id> in {form_path}")
                self.assertTrue(label, f"Missing <label> for {fid} in {form_path}")
                self.assertTrue(ftype, f"Missing <type> for {fid} in {form_path}")
                self.assertIn(
                    fid,
                    valid_paths,
                    f"Form field id {fid!r} in {form_path.name} does not resolve in Karamazov.xml",
                )
                seen_ids.add(fid)

        for required_id in (
            "karamazov.general.enabled",
            "karamazov.zones.defaultMode",
            "karamazov.inspection.enableIcap",
            "karamazov.general.dpiEnabled",
            "zone.name",
            "zone.interfaces",
            "zone.mode",
            "dpiRule.sid",
            "karamazov.heuristics.beaconEnabled",
            "karamazov.antivirus.cdrLiteEnabled",
            "karamazov.feeds.autoUpdate",
        ):
            self.assertIn(required_id, seen_ids)

    def test_index_controller_actions_and_forms(self) -> None:
        idx_text = (self.CONTROLLERS_DIR / "IndexController.php").read_text(encoding="utf-8")
        self.assertIn("namespace OPNsense\\Karamazov;", idx_text)
        self.assertIn("extends \\OPNsense\\Base\\IndexController", idx_text)
        for action in (
            "indexAction",
            "dashboardAction",
            "threatsAction",
            "inspectionAction",
            "dpiAction",
            "heuristicsAction",
            "antivirusAction",
            "policyAction",
        ):
            self.assertIn(f"function {action}(", idx_text)
        for view_name in (
            "OPNsense/Karamazov/dashboard",
            "OPNsense/Karamazov/threats",
            "OPNsense/Karamazov/inspection",
            "OPNsense/Karamazov/dpi",
            "OPNsense/Karamazov/heuristics",
            "OPNsense/Karamazov/antivirus",
            "OPNsense/Karamazov/policy",
            "OPNsense/Karamazov/rules",
        ):
            self.assertIn(view_name, idx_text)
        for form_name in ("general", "inspection", "dpiRule", "zone", "heuristics", "antivirus", "rules", "customFeed"):
            self.assertIn(f"getForm('{form_name}')", idx_text)

    def test_api_controllers_security_audit(self) -> None:
        mutating_actions_by_file = {
            "ServiceController.php": [
                "reconfigureAction",
                "startAction",
                "stopAction",
                "restartAction",
            ],
            "SettingsController.php": [
                "setAction",
                "addDpiRuleAction",
                "setDpiRuleAction",
                "delDpiRuleAction",
                "toggleDpiRuleAction",
                "addZoneAction",
                "setZoneAction",
                "delZoneAction",
                "toggleZoneAction",
                "addCustomFeedAction",
                "setCustomFeedAction",
                "delCustomFeedAction",
                "toggleCustomFeedAction",
            ],
            "ThreatsController.php": [
                "banAction",
                "unbanAction",
                "quarantineDeleteAction",
                "quarantinePurgeAction",
            ],
            "PolicyController.php": [
                "selfTestAction",
                "mlRollbackAction",
                "updateFeedsAction",
                "rollbackFeedsAction",
                "validateYaraAction",
                "checkCustomListsAction",
                "importRulesAction",
            ],
        }

        for fname, mutating_actions in mutating_actions_by_file.items():
            path = self.API_DIR / fname
            text = path.read_text(encoding="utf-8")
            with self.subTest(controller=fname):
                # Never allow non-parameterized configdRun in API controllers.
                self.assertNotIn(
                    "configdRun(",
                    text,
                    f"Forbidden configdRun() in {fname}; must use configdpRun() or configdStream()",
                )
                for action in mutating_actions:
                    body = self._extract_php_method_body(text, action)
                    self.assertIn(
                        "$this->request->isPost()",
                        body,
                        f"{fname}::{action}() must enforce $this->request->isPost()",
                    )

        # ServiceController preflight validation order and service properties.
        svc_text = (self.API_DIR / "ServiceController.php").read_text(encoding="utf-8")
        for prop in (
            "$internalServiceClass = '\\OPNsense\\Karamazov\\Karamazov'",
            "$internalServiceTemplate = 'OPNsense/Karamazov'",
            "$internalServiceEnabled = 'general.enabled'",
            "$internalServiceName = 'karamazov'",
        ):
            self.assertIn(prop, svc_text)
        reconf_body = self._extract_php_method_body(svc_text, "reconfigureAction")
        tpl_idx = reconf_body.find("template reload")
        val_idx = reconf_body.find("karamazov validate")
        rec_idx = reconf_body.find("karamazov reconfigure")
        flt_idx = reconf_body.find("filter reload")
        self.assertGreater(tpl_idx, -1)
        self.assertGreater(val_idx, tpl_idx)
        self.assertGreater(rec_idx, val_idx)
        self.assertGreater(flt_idx, rec_idx)
        self.assertIn("statusAction", svc_text)

        # SettingsController BaseModel CRUD hooks.
        set_text = (self.API_DIR / "SettingsController.php").read_text(encoding="utf-8")
        for token in (
            "ApiMutableModelControllerBase",
            "searchDpiRulesAction",
            "getDpiRuleAction",
            "addDpiRuleAction",
            "setDpiRuleAction",
            "delDpiRuleAction",
            "toggleDpiRuleAction",
            "searchZonesAction",
            "getZoneAction",
            "addZoneAction",
            "setZoneAction",
            "delZoneAction",
            "toggleZoneAction",
        ):
            self.assertIn(token, set_text)

        # ThreatsController SSE stream and strict parameter validation.
        thr_text = (self.API_DIR / "ThreatsController.php").read_text(encoding="utf-8")
        self.assertIn("configdStream(", thr_text)
        self.assertIn("karamazov stream threats", thr_text)
        self.assertIn("FILTER_VALIDATE_IP", thr_text)
        self.assertIn("FILTER_VALIDATE_INT", thr_text)
        self.assertIn("[a-fA-F0-9]{64}", thr_text)
        self.assertNotIn("quarantineDownload", thr_text)

        # PolicyController ML rollback allowlist and YARA safety checks.
        pol_text = (self.API_DIR / "PolicyController.php").read_text(encoding="utf-8")
        self.assertIn("factory-default", pol_text)
        self.assertIn("previous", pol_text)
        self.assertIn("65536", pol_text)
        self.assertIn("karamazov policy mlrollback", pol_text)
        self.assertIn("karamazov policy selftest", pol_text)
        self.assertIn("karamazov updatefeeds", pol_text)
        self.assertIn("karamazov rollbackfeeds", pol_text)

    def test_configd_command_paths_match_action_tree(self) -> None:
        actions = (SRC_ROOT / "opnsense/service/conf/actions.d/actions_karamazov.conf").read_text(encoding="utf-8")
        paths = {section.replace(".", " ") for section in re.findall(r"^\[([^\]]+)\]", actions, re.M)}
        for path in paths:
            self.assertFalse(any(other.startswith(path + " ") for other in paths), path)
        for controller in self.API_DIR.glob("*.php"):
            for command in re.findall(r"'karamazov ([a-z. ]+)'", controller.read_text(encoding="utf-8")):
                self.assertIn(command, paths)

    def test_api_controllers_runtime_behavior_via_php(self) -> None:
        php_bin = _find_php_binary()
        self.assertIsNotNone(php_bin, "PHP CLI binary not found")

        harness = r'''<?php
namespace OPNsense\Core {
    class Backend {
        public static array $calls = [];
        public static array $responses = [];
        public function configdpRun(string $action, array $params = []) {
            self::$calls[] = [$action, $params];
            return self::$responses[$action] ?? json_encode(['ok' => true]);
        }
    }
    class Config {
        private static ?Config $inst = null;
        public static function getInstance(): Config {
            if (self::$inst === null) { self::$inst = new Config(); }
            return self::$inst;
        }
        public function lock(): void {}
        public function save(array $meta = []): void {}
    }
}
namespace OPNsense\Base {
    class MockRequest {
        public bool $post = false;
        public array $postData = [];
        public array $getData = [];
        public array $headers = [];
        public function isPost(): bool { return $this->post; }
        public function hasPost(string $k): bool { return array_key_exists($k, $this->postData); }
        public function getPost(?string $k = null) { return $k === null ? $this->postData : ($this->postData[$k] ?? null); }
        public function get(?string $k = null) { return $k === null ? $this->getData : ($this->getData[$k] ?? null); }
        public function getHeader(string $k): string { return $this->headers[$k] ?? ''; }
    }
    class ApiControllerBase {
        public MockRequest $request;
        public static array $streamCalls = [];
        public function __construct() { $this->request = new MockRequest(); }
        protected function sessionClose(): void {}
        public bool $readOnly = false;
        protected function throwReadOnly(): void {
            if ($this->readOnly) { throw new \LogicException('read-only'); }
        }
        protected function configdStream(string $action, array $params = [], array $headers = [], int $timeout = 60) {
            self::$streamCalls[] = [$action, $params, $headers, $timeout];
            return ['streamed' => true, 'action' => $action, 'params' => $params];
        }
    }
    class ApiMutableServiceControllerBase extends ApiControllerBase {}
    class MockModelNode {
        public array $data = [];
        public function __construct(array $d = []) { $this->data = $d; }
        public function setNodes(array $d): void { $this->data = array_replace_recursive($this->data, $d); }
        public function getNodes(): array { return $this->data; }
    }
    class MockKaramazovModel {
        public MockModelNode $antivirus;
        public MockModelNode $zones;
        public function __construct() {
            $this->antivirus = new MockModelNode(['yaraEnabled' => '1']);
            $this->zones = new MockModelNode(['defaultMode' => 'monitor']);
        }
        public function setNodes(array $d): void {
            if (isset($d['antivirus'])) { $this->antivirus->setNodes($d['antivirus']); }
            if (isset($d['zones'])) { $this->zones->setNodes($d['zones']); }
        }
        public function getNodes(): array {
            return ['antivirus' => $this->antivirus->getNodes(), 'zones' => $this->zones->getNodes()];
        }
    }
    class ApiMutableModelControllerBase extends ApiControllerBase {
        protected static $internalModelName = 'model';
        protected static $internalModelClass = '';
        public static ?MockKaramazovModel $sharedModel = null;
        public static array $saveCalls = [];
        protected function getModel() {
            if (self::$sharedModel === null) { self::$sharedModel = new MockKaramazovModel(); }
            return self::$sharedModel;
        }
        public function getAction() { return [static::$internalModelName => $this->getModel()->getNodes()]; }
        public function setAction() {
            if (!$this->request->isPost()) { return ['result' => 'failed']; }
            $this->getModel()->setNodes($this->request->getPost(static::$internalModelName) ?? []);
            return ['result' => 'saved'];
        }
        protected function validate($node = null, $prefix = '') { return ['validations' => []]; }
        protected function save($validateFullModel = false, $disable_validation = false) {
            self::$saveCalls[] = [$validateFullModel, $disable_validation];
            return ['result' => 'saved'];
        }
        protected function searchBase($path, $fields = null, $sort = null) { return ['rows' => []]; }
        protected function getBase($field, $path, $uuid = null) { return [$field => []]; }
        protected function addBase($field, $path) { return ['result' => 'saved']; }
        protected function setBase($field, $path, $uuid) { return ['result' => 'saved']; }
        protected function delBase($path, $uuid) { return ['result' => 'deleted']; }
        protected function toggleBase($path, $uuid, $enabled = null) { return ['result' => 'toggled']; }
    }
}
namespace {
    if (!function_exists('gettext')) {
        function gettext(string $msg): string { return $msg; }
    }
    $apiDir = $argv[1];
    require_once $apiDir . '/ServiceController.php';
    require_once $apiDir . '/SettingsController.php';
    require_once $apiDir . '/ThreatsController.php';
    require_once $apiDir . '/PolicyController.php';

    // 1. ServiceController template_reload abort, preflight abort, and success.
    $svc = new \OPNsense\Karamazov\Api\ServiceController();
    $getReconf = $svc->reconfigureAction();
    if (($getReconf['result'] ?? '') !== 'failed') { fwrite(STDERR, "GET reconfigure must fail\n"); exit(2); }

    \OPNsense\Core\Backend::$calls = [];
    \OPNsense\Core\Backend::$responses['template reload'] = 'ERR';
    $svc->request->post = true;
    $tplAbort = $svc->reconfigureAction();
    if (($tplAbort['stage'] ?? '') !== 'template_reload' || count(\OPNsense\Core\Backend::$calls) !== 1) {
        fwrite(STDERR, "reconfigure must abort when template reload fails\n"); exit(20);
    }

    \OPNsense\Core\Backend::$calls = [];
    \OPNsense\Core\Backend::$responses['template reload'] = 'OK';
    \OPNsense\Core\Backend::$responses['karamazov validate'] = json_encode(['ok' => false, 'errors' => ['bad config']]);
    $abort = $svc->reconfigureAction();
    if (($abort['stage'] ?? '') !== 'preflight_validate' || count(\OPNsense\Core\Backend::$calls) !== 2) {
        fwrite(STDERR, "reconfigure must abort right after validate\n"); exit(3);
    }

    \OPNsense\Core\Backend::$calls = [];
    \OPNsense\Core\Backend::$responses['template reload'] = 'OK';
    \OPNsense\Core\Backend::$responses['karamazov validate'] = json_encode(['ok' => true]);
    \OPNsense\Core\Backend::$responses['karamazov reconfigure'] = json_encode(['ok' => true]);
    $okReconf = $svc->reconfigureAction();
    if (($okReconf['result'] ?? '') !== 'ok' || count(\OPNsense\Core\Backend::$calls) !== 5
        || \OPNsense\Core\Backend::$calls[4][0] !== 'cron restart') {
        fwrite(STDERR, "reconfigure happy path failed\n"); exit(4);
    }

    \OPNsense\Core\Backend::$calls = [];
    \OPNsense\Core\Backend::$responses['karamazov testnotify'] = json_encode(['ok' => false, 'error' => 'no route']);
    $told = $svc->testNotifyAction();
    $svc->request->post = false;
    $refused = $svc->testNotifyAction();
    $svc->request->post = true;
    if ($told !== ['ok' => false, 'error' => 'no route'] || !empty($refused['ok']) || count(\OPNsense\Core\Backend::$calls) !== 1) {
        fwrite(STDERR, "test notification failed\n"); exit(97);
    }
    $badStart = $svc->startAction('evil_daemon;id');
    if (($badStart['result'] ?? '') !== 'failed') { fwrite(STDERR, "invalid service must fail\n"); exit(5); }

    // 2. SettingsController saves.
    $set = new \OPNsense\Karamazov\Api\SettingsController();
    if (($set->setAction()['result'] ?? '') !== 'failed') { fwrite(STDERR, "GET must not save\n"); exit(6); }
    $set->request->post = true;
    $set->request->postData = ['karamazov' => ['antivirus' => ['yaraEnabled' => '0']]];
    $saved = $set->setAction();
    if (($saved['result'] ?? '') !== 'saved' || \OPNsense\Base\ApiMutableModelControllerBase::$sharedModel->antivirus->data['yaraEnabled'] !== '0') {
        fwrite(STDERR, "settings were not saved\n"); exit(7);
    }
    // 3. ThreatsController validation (including leading-dash argparse guard) + SSE stream.
    $thr = new \OPNsense\Karamazov\Api\ThreatsController();
    $thr->request->getData = ['detector' => '-evil'];
    if (!empty(($thr->queryAction())['ok'])) { fwrite(STDERR, "leading dash detector must fail\n"); exit(22); }
    $thr->request->getData = ['detector' => 'dga_dns', 'search' => '-flag'];
    if (!empty(($thr->queryAction())['ok'])) { fwrite(STDERR, "leading dash search must fail\n"); exit(23); }
    $thr->request->getData = [];
    $thr->request->post = true;
    $thr->request->postData = ['ip' => '203.0.113.44', 'ttl' => '900', 'reason' => '-evil-flag'];
    if (!empty(($thr->banAction())['ok'])) { fwrite(STDERR, "leading dash reason must fail\n"); exit(24); }
    $thr->request->postData = ['ip' => '203.0.113.5;rm -rf /', 'ttl' => '900'];
    if (!empty(($thr->banAction())['ok'])) { fwrite(STDERR, "bad IP must fail\n"); exit(8); }
    $thr->request->postData = ['ip' => '203.0.113.0/8', 'ttl' => '900'];
    if (!empty(($thr->banAction())['ok'])) { fwrite(STDERR, "broad /8 must fail\n"); exit(9); }
    $thr->request->postData = ['ip' => '203.0.113.44', 'ttl' => '900', 'reason' => 'c2_beacon'];
    if (empty(($thr->banAction())['ok'])) { fwrite(STDERR, "valid IP ban failed\n"); exit(10); }
    $thr->request->postData = ['sha256' => '../etc/passwd'];
    if (!empty(($thr->quarantineDeleteAction())['ok'])) { fwrite(STDERR, "traversal sha256 must fail\n"); exit(11); }
    $thr->request->postData = ['sha256' => str_repeat('a', 64)];
    if (empty(($thr->quarantineDeleteAction())['ok'])) { fwrite(STDERR, "valid sha256 failed\n"); exit(12); }
    $thr->request->getData = ['since_id' => '42'];
    $streamRes = $thr->streamAction();
    if (($streamRes['action'] ?? '') !== 'karamazov stream threats' || ($streamRes['params'][0] ?? '') !== '42') {
        fwrite(STDERR, "streamAction failed\n"); exit(13);
    }

    // 4. PolicyController ML rollback + YARA validator (including import bypasses).
    $pol = new \OPNsense\Karamazov\Api\PolicyController();
    $pol->request->post = true;
    $pol->request->postData = ['target' => 'evil_model'];
    if (($pol->mlRollbackAction()['result'] ?? '') !== 'failed') { fwrite(STDERR, "invalid ml target must fail\n"); exit(14); }
    $pol->request->postData = ['target' => 'factory-default'];
    if (empty(($pol->mlRollbackAction())['ok'])) { fwrite(STDERR, "valid ml rollback failed\n"); exit(15); }

    // Karamazov actions use one argument per configd section component.
    \OPNsense\Core\Backend::$calls = [];
    $pol->request->post = false;
    foreach (['snapshotAction', 'listSnapshotsAction', 'rollbackAction'] as $action) {
        if (!method_exists($pol, $action) || ($pol->$action()['ok'] ?? null) !== false) {
            throw new \Exception("Missing POST-only snapshot action: " . $action);
        }
    }
    $pol->request->post = true;
    foreach ([null, [], true, 123, '', ' a', 'a..b', 'a/b', "a\n", str_repeat('x', 65)] as $bad) {
        $pol->request->postData = ['snapshot_id' => $bad];
        if (($pol->rollbackAction()['ok'] ?? null) !== false) {
            throw new \Exception("Invalid snapshot ID accepted");
        }
    }
    if (\OPNsense\Core\Backend::$calls !== []) { throw new \Exception("Unexpected dispatch"); }
    $id = '20261218T000000-000001Z-00';
    $pol->request->postData = ['snapshot_id' => $id];
    foreach ([[$pol, 'mlRollbackAction'], [$pol, 'updateFeedsAction'], [$pol, 'rollbackFeedsAction'],
              [$thr, 'banAction'], [$thr, 'unbanAction'], [$thr, 'quarantineDeleteAction'],
              [$thr, 'quarantinePurgeAction'], [$svc, 'startAction'], [$svc, 'stopAction'],
              [$svc, 'restartAction'], [$svc, 'reconfigureAction']] as [$controller, $method]) {
        $controller->readOnly = true;
        $controller->request->post = true;
        try {
            $controller->$method();
            throw new \Exception("Missing read-only guard on " . $method);
        } catch (\LogicException $e) {
            if ($e->getMessage() !== 'read-only') { throw $e; }
        }
        $controller->readOnly = false;
    }
    $pol->readOnly = true;
    foreach (['snapshotAction', 'rollbackAction'] as $write) {
        try {
            $pol->$write();
            throw new \Exception("Read-only mutation accepted");
        } catch (\LogicException $e) {
            if ($e->getMessage() !== 'read-only') { throw $e; }
        }
    }
    $pol->readOnly = false;
    \OPNsense\Core\Backend::$responses['karamazov policy snapshot'] = json_encode(['ok'=>true,'snapshot_id'=>$id]);
    \OPNsense\Core\Backend::$responses['karamazov policy listsnapshots'] = json_encode(['ok'=>true,'snapshots'=>[['snapshot_id'=>$id]]]);
    \OPNsense\Core\Backend::$responses['karamazov policy rollback'] = json_encode(['ok'=>true,'snapshot_id'=>$id,'restored_files'=>['custom.yar']]);
    if ($pol->snapshotAction()['snapshot_id'] !== $id ||
        $pol->listSnapshotsAction()['snapshots'][0]['snapshot_id'] !== $id ||
        $pol->rollbackAction()['restored_files'] !== ['custom.yar'] ||
        \OPNsense\Core\Backend::$calls !== [
            ['karamazov policy snapshot', []], ['karamazov policy listsnapshots', []], ['karamazov policy rollback', [$id]]
        ]) { throw new \Exception("Snapshot dispatch failed"); }
    \OPNsense\Core\Backend::$responses['karamazov policy rollback'] = 'invalid output';
    if ($pol->rollbackAction()['ok'] !== false) { throw new \Exception("Invalid backend output"); }

    $validYara = "import \"pe\"\nrule test_pe_dropper {\n  strings:\n    \$s1 = \"VirtualAllocEx\"\n  condition:\n    uint16(0) == 0x5A4D and \$s1\n}\n";
    $pol->request->postData = ['rules' => $validYara];
    $yv = $pol->validateYaraAction();
    if (empty($yv['ok']) || ($yv['rule_count'] ?? 0) !== 1) { fwrite(STDERR, "valid YARA rejected\n"); exit(16); }

    $sameLineBypassYara = "import \"pe\" import \"cuckoo\"\nrule bad_inline_import {\n  strings:\n    \$s1 = \"VirtualAllocEx\"\n  condition:\n    uint16(0) == 0x5A4D and \$s1\n}\n";
    $pol->request->postData = ['rules' => $sameLineBypassYara];
    if (!empty(($pol->validateYaraAction())['ok'])) { fwrite(STDERR, "same-line cuckoo import bypass must fail\n"); exit(25); }

    $commentBypassYara = "/* comment */ import \"cuckoo\"\nrule bad_comment_import {\n  strings:\n    \$s1 = \"VirtualAllocEx\"\n  condition:\n    uint16(0) == 0x5A4D and \$s1\n}\n";
    $pol->request->postData = ['rules' => $commentBypassYara];
    if (!empty(($pol->validateYaraAction())['ok'])) { fwrite(STDERR, "comment-prefixed cuckoo import bypass must fail\n"); exit(26); }

    $greedyYara = "rule bad_greedy {\n  strings:\n    \$r = /.*evil/\n  condition:\n    filesize < 1024 and \$r\n}\n";
    $pol->request->postData = ['rules' => $greedyYara];
    if (!empty(($pol->validateYaraAction())['ok'])) { fwrite(STDERR, "greedy YARA must fail\n"); exit(17); }

    $luaYara = "import \"lua\"\nrule bad_lua {\n  strings:\n    \$a = \"abcd\"\n  condition:\n    os.execute(\"id\")\n}\n";
    $pol->request->postData = ['rules' => $luaYara];
    if (!empty(($pol->validateYaraAction())['ok'])) { fwrite(STDERR, "lua YARA must fail\n"); exit(18); }

    $pol->request->postData = ['rules' => str_repeat('a', 65537)];
    if (!empty(($pol->validateYaraAction())['ok'])) { fwrite(STDERR, "oversized YARA must fail\n"); exit(19); }

    echo "PHP_RUNTIME_OK\n";
}
'''
        with tempfile.TemporaryDirectory() as tmpdir:
            script_path = Path(tmpdir) / "test_api_runtime.php"
            script_path.write_text(harness, encoding="utf-8")
            proc = subprocess.run(
                [php_bin, str(script_path), str(self.API_DIR)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"PHP runtime harness failed (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}",
            )
            self.assertIn("PHP_RUNTIME_OK", proc.stdout)

    def test_argparse_equals_joined_flags_handle_leading_dash_values(self) -> None:
        query_db = _load_script_module("query_db_eq_mod", SCRIPTS_DIR / "query_db.py")
        karamazovctl = _load_script_module("karamazovctl_eq_mod", SCRIPTS_DIR / "karamazovctl.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = tmp / "karamazov.db"
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                "CREATE TABLE findings (id INTEGER PRIMARY KEY, ts REAL, detector TEXT, "
                "mitre_id TEXT, score INTEGER, src_ip TEXT, dst_ip TEXT, dst_port INTEGER, "
                "proto TEXT, vlan_zone TEXT, sni TEXT, ja4 TEXT, summary TEXT, action TEXT, "
                "evidence_json TEXT);"
            )
            conn.commit()
            conn.close()

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_q = query_db.main(
                    [
                        "events",
                        f"--db={db_path}",
                        "--limit=10",
                        "--offset=0",
                        "--zone=",
                        "--detector=-dga",
                        "--search=-foo",
                    ]
                )
            self.assertEqual(rc_q, 0)
            self.assertTrue(json.loads(buf.getvalue())["ok"])

            prot = tmp / "protected-nets.conf"
            prot.write_text("127.0.0.0/8\n", encoding="utf-8")
            captured: list[dict[str, object]] = []

            def _fake_ipc(_sock: Path, payload: dict[str, object]) -> dict[str, object]:
                captured.append(payload)
                return {"ok": True, "ip": payload.get("ip")}

            with patch.object(karamazovctl, "_send_enforcer_ipc", side_effect=_fake_ipc):
                buf = io.StringIO()
                with patch("sys.stdout", buf):
                    rc_b = karamazovctl.main(
                        [
                            "ban",
                            "--ip=203.0.113.55",
                            "--ttl=900",
                            "--reason=-note",
                            f"--protected-nets={prot}",
                        ]
                    )
            self.assertEqual(rc_b, 0)
            self.assertTrue(json.loads(buf.getvalue())["ok"])
            self.assertEqual(captured[0]["reason"], "note")


class TestTask10WebUiAndWidget(unittest.TestCase):
    """Static validation, endpoint contract, and DOM XSS audit for Task 10 Web UI & Widget."""

    VIEWS_DIR = (
        SRC_ROOT / "opnsense" / "mvc" / "app" / "views" / "OPNsense" / "Karamazov"
    )
    API_DIR = (
        SRC_ROOT / "opnsense" / "mvc" / "app" / "controllers" / "OPNsense" / "Karamazov" / "Api"
    )
    WWW_JS_DIR = SRC_ROOT / "opnsense" / "www" / "js"
    KARAMAZOV_UI_JS = WWW_JS_DIR / "karamazov" / "karamazov-ui.js"
    WIDGET_JS = WWW_JS_DIR / "widgets" / "KaramazovStatus.js"
    WIDGET_META_XML = WWW_JS_DIR / "widgets" / "Metadata" / "Karamazov.xml"

    PAGES = (
        "dashboard",
        "threats",
        "inspection",
        "dpi",
        "heuristics",
        "antivirus",
        "policy",
    )

    EXPECTED_TASK10_FILES = [
        VIEWS_DIR / "dashboard.volt",
        VIEWS_DIR / "threats.volt",
        VIEWS_DIR / "inspection.volt",
        VIEWS_DIR / "dpi.volt",
        VIEWS_DIR / "heuristics.volt",
        VIEWS_DIR / "antivirus.volt",
        VIEWS_DIR / "policy.volt",
        KARAMAZOV_UI_JS,
        WIDGET_JS,
        WIDGET_META_XML,
    ]

    def test_task10_files_exist(self) -> None:
        missing = [
            str(p.relative_to(REPO_ROOT))
            for p in self.EXPECTED_TASK10_FILES
            if not p.is_file()
        ]
        self.assertEqual(missing, [], f"Missing Task 10 files: {missing}")

    def test_widget_metadata_and_class_contract(self) -> None:
        root = ET.parse(self.WIDGET_META_XML).getroot()
        self.assertEqual(root.tag, "metadata")
        meta_text = self.WIDGET_META_XML.read_text(encoding="utf-8")
        self.assertIn("<filename>KaramazovStatus.js</filename>", meta_text)
        endpoints = [el.text.strip() for el in root.findall(".//endpoint") if el.text]
        self.assertIn("/api/karamazov/threats/summary", endpoints)
        self.assertIn("/api/karamazov/service/status", endpoints)
        self.assertIn("/ui/karamazov/index/dashboard", meta_text)
        # OPNsense routes /ui/<module>/<controller>/<action>: every menu URL must hit IndexController.
        menu = (SRC_ROOT / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Karamazov" / "Menu" / "Menu.xml").read_text(encoding="utf-8")
        index_php = (SRC_ROOT / "opnsense" / "mvc" / "app" / "controllers" / "OPNsense" / "Karamazov" / "IndexController.php").read_text(encoding="utf-8")
        urls = re.findall(r'url="(/ui/karamazov/[^"]*)"', menu)
        self.assertTrue(urls)
        for url in urls:
            m = re.fullmatch(r"/ui/karamazov/index/([a-z]+)", url)
            self.assertIsNotNone(m, url)
            self.assertIn(f"function {m.group(1)}Action(", index_php, url)
        translations_el = root.find(".//translations")
        self.assertIsNotNone(translations_el)
        # OPNsense dashboard XML parser crashes on XML comments inside <translations>.
        trans_block = re.search(r"<translations>(.*?)</translations>", meta_text, re.DOTALL)
        self.assertIsNotNone(trans_block)
        self.assertNotIn("<!--", trans_block.group(1))

        widget_src = self.WIDGET_JS.read_text(encoding="utf-8")
        self.assertNotIn("import BaseWidget", widget_src)
        self.assertNotIn("./BaseWidget.js", widget_src)
        self.assertIn("extends BaseWidget", widget_src)
        self.assertIn("getMarkup(", widget_src)
        self.assertIn("onWidgetTick(", widget_src)
        self.assertIn("data-karamazov-widget-id", widget_src)
        self.assertIn("data-karamazov-field", widget_src)
        self.assertIn("document.createElement(", widget_src)
        self.assertIn("textContent", widget_src)
        self.assertIn("/api/karamazov/threats/summary", widget_src)
        self.assertIn("/api/karamazov/service/status", widget_src)
        self.assertIn("/ui/karamazov/index/dashboard", widget_src)
        on_rendered = re.search(r"async\s+onMarkupRendered\s*\(\s*\)\s*\{([^}]*)\}", widget_src, re.DOTALL)
        self.assertIsNotNone(on_rendered)
        self.assertNotIn("onWidgetTick(", on_rendered.group(1))

    def test_volt_form_bindings_and_script_includes(self) -> None:
        expected_forms = {
            "dashboard": "generalForm",
            "inspection": "inspectionForm",
            "dpi": "formDialogDpiRule",
            "heuristics": "heuristicsForm",
            "antivirus": "antivirusForm",
        }
        for page in self.PAGES:
            vpath = self.VIEWS_DIR / f"{page}.volt"
            text = vpath.read_text(encoding="utf-8")
            with self.subTest(page=page):
                self.assertIn(f'data-karamazov-page="{page}"', text)
                self.assertIn("cache_safe('/ui/js/karamazov/karamazov-ui.js')", text)
                if page in expected_forms:
                    self.assertIn(expected_forms[page], text)
                if page == "antivirus":
                    self.assertNotIn("quarantineDownload", text)

        ui_js = self.KARAMAZOV_UI_JS.read_text(encoding="utf-8")
        for token in (
            "EventSource",
            "/api/karamazov/threats/stream",
            "200",
            "UIBootgrid",
            "textContent",
            "replaceChildren",
            "document.createElement",
        ):
            self.assertIn(token, ui_js)

    def test_all_api_endpoints_resolve_and_match_http_methods(self) -> None:
        controller_actions: dict[str, dict[str, bool]] = {}
        for ctrl_key, fname in (
            ("service", "ServiceController.php"),
            ("settings", "SettingsController.php"),
            ("threats", "ThreatsController.php"),
            ("policy", "PolicyController.php"),
            ("training", "TrainingController.php"),
        ):
            php_text = (self.API_DIR / fname).read_text(encoding="utf-8")
            actions: dict[str, bool] = {}
            for m in re.finditer(r"public\s+function\s+([A-Za-z0-9_]+)Action\s*\(", php_text):
                act_name = m.group(1)
                body = TestTask9MvcApiAndForms._extract_php_method_body(php_text, f"{act_name}Action")
                actions[act_name] = "$this->request->isPost()" in body
            controller_actions[ctrl_key] = actions
        controller_actions["settings"]["get"] = False  # OPNsense's own

        api_re = re.compile(r"/api/karamazov/([a-zA-Z0-9_]+)/([a-zA-Z0-9_]+)")
        scan_files = list(self.VIEWS_DIR.glob("*.volt")) + [self.KARAMAZOV_UI_JS, self.WIDGET_JS]
        found_endpoints: set[tuple[str, str]] = set()
        for fpath in scan_files:
            text = fpath.read_text(encoding="utf-8")
            for match in api_re.finditer(text):
                ctrl, act = match.group(1), match.group(2)
                found_endpoints.add((ctrl, act))
                self.assertIn(ctrl, controller_actions, f"Unknown controller {ctrl!r} in {fpath}")
                self.assertIn(
                    act,
                    controller_actions[ctrl],
                    f"Unknown API action /api/karamazov/{ctrl}/{act} in {fpath}",
                )

        # Ensure key endpoints across all 4 controllers are actively wired.
        for required in (
            ("service", "status"),
            ("service", "start"),
            ("service", "stop"),
            ("service", "restart"),
            ("service", "reconfigure"),
            ("settings", "get"),
            ("settings", "set"),
            ("settings", "searchZones"),
            ("settings", "getZone"),
            ("settings", "addZone"),
            ("settings", "setZone"),
            ("settings", "delZone"),
            ("settings", "toggleZone"),
            ("settings", "searchDpiRules"),
            ("settings", "getDpiRule"),
            ("settings", "addDpiRule"),
            ("settings", "setDpiRule"),
            ("settings", "delDpiRule"),
            ("settings", "toggleDpiRule"),
            ("threats", "query"),
            ("threats", "summary"),
            ("threats", "ban"),
            ("threats", "unban"),
            ("threats", "quarantineList"),
            ("threats", "quarantineDelete"),
            ("threats", "quarantinePurge"),
            ("threats", "stream"),
            ("policy", "snapshot"),
            ("policy", "listSnapshots"),
            ("policy", "rollback"),
            ("policy", "selfTest"),
            ("policy", "mlRollback"),
            ("policy", "updateFeeds"),
            ("policy", "rollbackFeeds"),
            ("policy", "validateYara"),
        ):
            self.assertIn(required, found_endpoints, f"Unwired API endpoint: {required}")

        # Verify POST-only endpoints are never called with GET wrappers in JS.
        karamazov_ui_text = self.KARAMAZOV_UI_JS.read_text(encoding="utf-8")
        widget_text = self.WIDGET_JS.read_text(encoding="utf-8")
        ui_text = karamazov_ui_text + "\n" + widget_text
        for ctrl, actions in controller_actions.items():
            for act, post_only in actions.items():
                ep = f"/api/karamazov/{ctrl}/{act}"
                if post_only:
                    self.assertIsNone(
                        re.search(rf"ajaxGet\s*\(\s*['\"]{re.escape(ep)}", ui_text),
                        f"POST-only endpoint {ep} must not be called with ajaxGet()",
                    )
                    self.assertIsNone(
                        re.search(rf"EventSource\s*\(\s*['\"]{re.escape(ep)}", ui_text),
                        f"POST-only endpoint {ep} must not be called with EventSource()",
                    )
                elif act in ("status", "searchZones", "query", "summary", "quarantineList"):
                    self.assertIsNone(
                        re.search(rf"(?:ajaxCall|apiPost)\s*\(\s*['\"]{re.escape(ep)}", karamazov_ui_text),
                        f"GET endpoint {ep} should not be called via POST wrapper in karamazov-ui.js",
                    )
                    self.assertIsNone(
                        re.search(rf"this\.ajaxCall\s*\(\s*['\"]{re.escape(ep)}['\"][^)]*['\"]POST['\"]", widget_text),
                        f"GET endpoint {ep} should not be called with POST in KaramazovStatus.js",
                    )

    def test_zero_dom_xss_sinks_across_js_and_volt(self) -> None:
        forbidden_patterns = [
            (re.compile(r"\binnerHTML\b"), "innerHTML"),
            (re.compile(r"\bouterHTML\b"), "outerHTML"),
            (re.compile(r"\binsertAdjacentHTML\b"), "insertAdjacentHTML"),
            (re.compile(r"\bdocument\.write\b"), "document.write"),
            (re.compile(r"\beval\s*\("), "eval("),
            (re.compile(r"\bnew\s+Function\b"), "new Function"),
            (re.compile(r"\.\s*html\s*\("), ".html("),
        ]
        inline_event_re = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
        jq_html_re = re.compile(r"(?:jQuery|\$)\s*\(\s*['\"]<")

        target_files = list(self.VIEWS_DIR.glob("*.volt")) + list(self.WWW_JS_DIR.rglob("*.js"))
        self.assertGreaterEqual(len(target_files), 9)
        for path in target_files:
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=str(path.relative_to(REPO_ROOT))):
                for pat, label in forbidden_patterns:
                    self.assertIsNone(pat.search(text), f"Forbidden DOM XSS sink {label} in {path}")
                if path.suffix == ".volt":
                    self.assertIsNone(
                        inline_event_re.search(text),
                        f"Forbidden inline event handler in {path}",
                    )
                if path.suffix == ".js":
                    self.assertIsNone(
                        jq_html_re.search(text),
                        f"Forbidden jQuery HTML string construction in {path}",
                    )

    def test_snapshot_controls_and_confirmation(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            return
        subprocess.run([node_bin, str(REPO_ROOT / "tests/policy_snapshots.js"),
                        str(self.VIEWS_DIR / "policy.volt"), str(self.KARAMAZOV_UI_JS)], check=True)

    def test_js_syntax_if_node_available(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            return
        proc = subprocess.run(
            [node_bin, "--check", str(self.KARAMAZOV_UI_JS)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"node --check failed for karamazov-ui.js: {proc.stderr}")

        # Verify KaramazovStatus.js ES module syntax and karamazov-ui.js helper runtime behavior.
        widget_src = self.WIDGET_JS.read_text(encoding="utf-8")
        proc_w = subprocess.run(
            [node_bin, "--input-type=module", "--check"],
            input=widget_src,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_w.returncode, 0, f"node ES module check failed for KaramazovStatus.js: {proc_w.stderr}")

        helper_test = r"""
const assert = require("assert");
const ui = require(process.argv[2]);
assert.strictEqual(ui.MAX_STREAM_ROWS, 200);
assert.strictEqual(ui.isValidIpOrCidr("203.0.113.10"), true);
assert.strictEqual(ui.isValidIpOrCidr("203.0.113.0/24"), true);
assert.strictEqual(ui.isValidIpOrCidr("2001:db8::1/64"), true);
assert.strictEqual(ui.isValidIpOrCidr("203.0.113.0/8"), false);
assert.strictEqual(ui.isValidIpOrCidr("203.0.113.5;id"), false);
assert.strictEqual(ui.isValidIpOrCidr("999.0.0.1"), false);
assert.strictEqual(ui.isValidSha256("a".repeat(64)), true);
assert.strictEqual(ui.isValidSha256("../etc/passwd"), false);
assert.strictEqual(ui.escapeText('<img src=x onerror="1">'), "&lt;img src=x onerror=&quot;1&quot;&gt;");
assert.strictEqual(ui.nextBackoffMs(0), 1000);
assert.strictEqual(ui.nextBackoffMs(2), 4000);
assert.strictEqual(ui.nextBackoffMs(10), 30000);

// Verify prependCappedRow enforces strict 200-row cap.
const fakeTbody = {
    children: [],
    get firstChild() { return this.children[0] || null; },
    get lastElementChild() { return this.children[this.children.length - 1] || null; },
    insertBefore(node) { this.children.unshift(node); },
    removeChild(node) {
        const idx = this.children.indexOf(node);
        if (idx >= 0) this.children.splice(idx, 1);
    }
};
for (let i = 0; i < 250; i += 1) {
    ui.prependCappedRow(fakeTbody, { id: i }, 200);
}
assert.strictEqual(fakeTbody.children.length, 200);
assert.strictEqual(fakeTbody.children[0].id, 249);

// Verify bounded seenIds Set FIFO eviction.
assert.strictEqual(ui.MAX_SEEN_IDS, 1000);
const seen = new Set();
for (let i = 1; i <= 5; i += 1) {
    assert.strictEqual(ui.trackSeenId(seen, i, 3), false);
}
assert.strictEqual(seen.size, 3);
assert.strictEqual(seen.has("1"), false);
assert.strictEqual(seen.has("2"), false);
assert.strictEqual(seen.has("3"), true);
assert.strictEqual(seen.has("4"), true);
assert.strictEqual(seen.has("5"), true);
assert.strictEqual(ui.trackSeenId(seen, 5, 3), true);

// Verify formatApiError handles errors arrays cleanly.
assert.strictEqual(ui.formatApiError({ errors: ["e1", "e2"] }, "fb"), "e1; e2");

// The block button is for the address outside, whichever side started the connection.
assert.strictEqual(ui.blockableAddress({ src_ip: "203.0.113.7", dst_ip: "192.168.1.20" }), "203.0.113.7");
assert.strictEqual(ui.blockableAddress({ src_ip: "192.168.1.20", dst_ip: "203.0.113.7" }), "203.0.113.7");
assert.strictEqual(ui.blockableAddress({ src_ip: "2001:db8::7", dst_ip: "fd00::1" }), "2001:db8::7");
assert.strictEqual(ui.blockableAddress({ src_ip: "10.0.0.5", dst_ip: "172.16.0.9" }), "172.16.0.9");
assert.strictEqual(ui.blockableAddress({ src_ip: "172.32.0.5", dst_ip: "-" }), "172.32.0.5");
assert.strictEqual(ui.blockableAddress({ src_ip: "<b>", dst_ip: null }), "");
// The answer of query_db.py counts, also when it is that nothing should be blocked.
assert.strictEqual(ui.blockableAddress({ src_ip: "198.51.100.9", dst_ip: "203.0.113.7", block_target: "198.51.100.9" }), "198.51.100.9");
assert.strictEqual(ui.blockableAddress({ src_ip: "198.51.100.9", dst_ip: "203.0.113.7", block_target: "" }), "");
assert.strictEqual(ui.blockableAddress({ dst_ip: "203.0.113.7", block_target: "<b>" }), "");
console.log("JS_HELPERS_OK");
"""
        widget_test = r"""
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

class FakeElement {
    constructor(tag) {
        this.tagName = tag;
        this.className = "";
        this.textContent = "";
        this.style = {};
        this.attrs = {};
        this.children = [];
        this.href = "";
    }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
    appendChild(child) { this.children.push(child); return child; }
    cloneTree() {
        const copy = new FakeElement(this.tagName);
        copy.className = this.className;
        copy.textContent = this.textContent;
        copy.attrs = { ...this.attrs };
        copy.href = this.href;
        copy.children = this.children.map((c) => c.cloneTree());
        return copy;
    }
    querySelector(selector) {
        const m = selector.match(/^\[([a-zA-Z0-9_-]+)="([^"]+)"\]$/);
        if (!m) return null;
        const [, attr, val] = m;
        const walk = (node) => {
            if (node.getAttribute(attr) === val) return node;
            for (const ch of node.children) {
                const hit = walk(ch);
                if (hit) return hit;
            }
            return null;
        };
        return walk(this);
    }
}

let mountedRoot = null;
globalThis.document = {
    createElement(tag) { return new FakeElement(tag); },
    querySelector(selector) { return mountedRoot ? mountedRoot.querySelector(selector) : null; }
};

const calls = [];
globalThis.BaseWidget = class BaseWidget {
    constructor() { this.id = "karamazovstatus-1"; this.translations = {}; }
    async ajaxCall(url) {
        calls.push(url);
        if (url === "/api/karamazov/service/status") return { status: "running" };
        if (url === "/api/karamazov/threats/summary") {
            return { total_findings: 42, high_severity: 5, blocked_actions: 12, feeds: { active_feed_count: 18 } };
        }
        return {};
    }
};

const { default: KaramazovStatus } = await import(pathToFileURL(process.argv[2]).href);
const widget = new KaramazovStatus();
const originalMarkup = widget.getMarkup();

// Simulate OPNsense createGridItem serializing getMarkup() and discarding original nodes.
mountedRoot = originalMarkup.cloneTree();
assert.notStrictEqual(mountedRoot, originalMarkup);

await widget.onMarkupRendered();
assert.strictEqual(calls.length, 0, "onMarkupRendered must not double-fetch before WidgetInstance.start tick");

await widget.onWidgetTick();
assert.strictEqual(calls.length, 2);

const liveField = (k) => mountedRoot.querySelector(`[data-karamazov-field="${k}"]`);
assert.strictEqual(liveField("status").textContent, "Running");
assert.strictEqual(liveField("total").textContent, "42");
assert.strictEqual(liveField("high").textContent, "5");
assert.strictEqual(liveField("blocked").textContent, "12");
assert.strictEqual(liveField("feeds").textContent, "18");

// Original discarded markup must remain untouched (proving live DOM query, not stale refs).
assert.strictEqual(originalMarkup.querySelector('[data-karamazov-field="total"]').textContent, "0");
console.log("WIDGET_LIVE_DOM_OK");
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            js_test_path = Path(tmpdir) / "test_karamazov_ui.js"
            js_test_path.write_text(helper_test, encoding="utf-8")
            proc_h = subprocess.run(
                [node_bin, str(js_test_path), str(self.KARAMAZOV_UI_JS)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_h.returncode, 0, f"JS helper tests failed: {proc_h.stderr}\n{proc_h.stdout}")
            self.assertIn("JS_HELPERS_OK", proc_h.stdout)

            widget_test_path = Path(tmpdir) / "test_karamazov_widget.mjs"
            widget_test_path.write_text(widget_test, encoding="utf-8")
            proc_wt = subprocess.run(
                [node_bin, str(widget_test_path), str(self.WIDGET_JS)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_wt.returncode, 0, f"Widget live DOM test failed: {proc_wt.stderr}\n{proc_wt.stdout}")
            self.assertIn("WIDGET_LIVE_DOM_OK", proc_wt.stdout)


def _find_bash_binary() -> str | None:
    candidates: list[str] = []
    git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
    if git_bash.is_file():
        candidates.append(str(git_bash))
    path_bash = shutil.which("bash")
    if path_bash and path_bash not in candidates:
        candidates.append(path_bash)
    for cand in candidates:
        proc = subprocess.run(
            [cand, "-c", "echo KARAMAZOV_BASH_OK"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and "KARAMAZOV_BASH_OK" in proc.stdout:
            return cand
    return None


class TestReadmeFigures(unittest.TestCase):
    """The README pictures are current, safe to show on GitHub, and described for screen readers."""

    FIGURES = REPO_ROOT / "docs" / "figures"

    def _generated(self) -> dict[str, str]:
        spec = importlib.util.spec_from_file_location("build_figures", self.FIGURES / "build_figures.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.figures()

    def test_committed_figures_match_the_script(self) -> None:
        generated = self._generated()
        self.assertEqual({p.name for p in self.FIGURES.glob("*.svg")}, set(generated))
        for name, svg in generated.items():
            self.assertEqual((self.FIGURES / name).read_text(encoding="utf-8"), svg,
                             f"{name} is out of date: run docs/figures/build_figures.py")

    def test_figures_have_no_active_or_outside_content(self) -> None:
        for name, svg in self._generated().items():
            root = ET.fromstring(svg)
            tags = {el.tag.rsplit("}", 1)[-1] for el in root.iter()}
            self.assertLessEqual(tags, {"svg", "title", "desc", "rect", "circle", "path", "text"}, name)
            self.assertNotIn("href", svg, name)
            self.assertNotRegex(svg, r"\d+\.\d+\.\d+", f"{name} must not carry a version number")

    def test_figures_are_thin_black_lines_on_white(self) -> None:
        for name, svg in self._generated().items():
            self.assertLessEqual(set(re.findall(r"#[0-9A-Fa-f]{3,8}", svg)), {"#000", "#FFF"}, name)
            self.assertLessEqual({float(w) for w in re.findall(r'stroke-width="([^"]+)"', svg)}, {1.2}, name)

    def test_figures_and_tables_are_numbered_in_order(self) -> None:
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        captions = [int(n) for n in re.findall(r"<b>Fig\. (\d+)\.</b>", text)]
        self.assertEqual(captions, list(range(1, len(re.findall(r'src="docs/figures/', text)) + 1)))
        self.assertLessEqual({int(n) for n in re.findall(r"Fig\. (\d+)", text)}, set(captions))
        numerals = re.findall(r"TABLE ([IVX]+)<br>", text)
        self.assertEqual(numerals, ["I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X"][:len(numerals)])

    def test_readme_images_exist_and_are_described(self) -> None:
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        images = re.findall(r"<img\b[^>]*>", text)
        self.assertTrue(images)
        for tag in images:
            self.assertRegex(tag, r'alt="[^"]{8,}"', tag)
        for src in re.findall(r'(?:src|srcset)="([^"]+)"', text):
            if not src.startswith("https://"):
                self.assertTrue((REPO_ROOT / src).is_file(), f"README points to a missing file: {src}")

    def test_readme_section_links_and_folds_are_whole(self) -> None:
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        anchors = {re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-")
                   for h in re.findall(r"^#{2,3} (.+)$", text, re.M)}
        for target in re.findall(r'(?:href="|\]\()#([^")]+)', text):
            self.assertIn(target, anchors)
        self.assertEqual(text.count("<details>"), text.count("</details>"))


class TestTask11PackagingAndDocs(unittest.TestCase):
    """Static validation and script checks for packaging, install, uninstall, and docs."""

    DOC_FILES = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "docs" / "ARCHITECTURE.md",
        REPO_ROOT / "docs" / "SECURITY-MODEL.md",
        REPO_ROOT / "docs" / "OPERATIONS-RUNBOOK.md",
        REPO_ROOT / "docs" / "UI-GUIDE.md",
        REPO_ROOT / "docs" / "DEVELOPMENT.md",
        REPO_ROOT / "SECURITY.md",
        REPO_ROOT / "CONTRIBUTING.md",
        REPO_ROOT / "LICENSE",
    ]

    DEPLOY_SCRIPTS = [
        REPO_ROOT / "deploy" / "build_pkg.sh",
        REPO_ROOT / "deploy" / "install.sh",
        REPO_ROOT / "deploy" / "uninstall.sh",
    ]

    def test_expected_files_exist(self) -> None:
        expected = [
            REPO_ROOT / "Makefile",
            PLUGIN_ROOT / "Makefile",
            *self.DEPLOY_SCRIPTS,
            *self.DOC_FILES,
        ]
        missing = [str(p.relative_to(REPO_ROOT)) for p in expected if not p.is_file()]
        self.assertEqual(missing, [], f"Missing Task 11 files: {missing}")

    def test_makefiles_targets_and_flags(self) -> None:
        root_mk = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        for target in ("all:", "build-dpid:", "test:", "hygiene:", "stage:", "pkg:", "clean:"):
            self.assertIn(target, root_mk, f"Missing target {target} in root Makefile")
        self.assertIn("-O3 -march=x86-64-v3 -flto", root_mk)
        self.assertIn("-O2", root_mk)
        self.assertIn("deploy/build_pkg.sh", root_mk)
        self.assertIn("USE_PREBUILT=1", root_mk)

        plugin_mk = (PLUGIN_ROOT / "Makefile").read_text(encoding="utf-8")
        for token in (
            "PLUGIN_NAME=",
            "karamazov",
            "PLUGIN_VERSION=",
            "PLUGIN_COMMENT=",
            "PLUGIN_MAINTAINER=",
            "PLUGIN_DEPENDS=",
            "suricata",
            "py313-sqlite3",
            ".if exists(../../Mk/plugins.mk)",
            '.include "../../Mk/plugins.mk"',
            ".else",
            ".endif",
            "stage:",
            "install:",
            "plist:",
        ):
            self.assertIn(token, plugin_mk, f"Missing {token!r} in opnsense-plugin/Makefile")

    def test_release_abi_and_python_dependencies_match_267(self) -> None:
        manifest = (REPO_ROOT / "deploy/build_pkg.sh").read_text(encoding="utf-8")
        self.assertIn('abi: "FreeBSD:15:amd64"', manifest)
        self.assertIn("py313-sqlite3", manifest)
        self.assertIn("py313-yara", (PLUGIN_ROOT / "Makefile").read_text(encoding="utf-8"))

    def test_deploy_scripts_safety_and_staging_alignment(self) -> None:
        unsafe_rm_re = re.compile(r"rm\s+-rf\s+/(?:\s|$|;|\"|')")
        for script_path in self.DEPLOY_SCRIPTS:
            text = script_path.read_text(encoding="utf-8")
            with self.subTest(script=script_path.name):
                if script_path.name == "build_pkg.sh":
                    self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
                    self.assertIn("set -euo pipefail", text)
                else:
                    # Runs on the firewall, which has no bash by default.
                    self.assertTrue(text.startswith("#!/bin/sh\n"))
                    self.assertIn("set -eu", text)
                self.assertIsNone(unsafe_rm_re.search(text), f"Unsafe rm -rf / in {script_path}")
                self.assertNotIn("sha256 -c", text, f"FreeBSD-incompatible sha256 -c in {script_path}")

        build_txt = (REPO_ROOT / "deploy" / "build_pkg.sh").read_text(encoding="utf-8")
        for expected_path in (
            "/usr/local/sbin/karamazov-dpid",
            "/usr/local/libexec/karamazov/karamazov_enforcer.py",
            "/usr/local/libexec/karamazov/root_helper.py",
            "/usr/local/libexec/karamazov/own_addresses.py",
            "/usr/local/libexec/karamazov/karamazov-heuristics/",
            "/usr/local/libexec/karamazov/karamazov-avd/",
            "/usr/local/libexec/karamazov/karamazov-ml/",
            "/usr/local/etc/inc/plugins.inc.d/karamazov.inc",
            "/usr/local/etc/rc.d/",
            "/usr/local/opnsense/",
            "/usr/local/etc/suricata/rules.d/karamazov-custom.rules",
            "factory-default.karamazovml",
            "active.karamazovml",
            "SHA256SUMS",
            "--owner=0 --group=0 --numeric-owner",
            "--uid 0 --gid 0 --numeric-owner",
        ):
            self.assertIn(expected_path, build_txt, f"build_pkg.sh missing staged path {expected_path}")

        # Verify staging paths align with rc.d and actions_karamazov.conf.
        rc_dpid = (SRC_ROOT / "etc" / "rc.d" / "karamazov_dpid").read_text(encoding="utf-8")
        self.assertIn("/usr/local/sbin/karamazov-dpid", rc_dpid)
        rc_enf = (SRC_ROOT / "etc" / "rc.d" / "karamazov_enforcer").read_text(encoding="utf-8")
        self.assertIn("/usr/local/libexec/karamazov/karamazov_enforcer.py", rc_enf)
        rc_heur = (SRC_ROOT / "etc" / "rc.d" / "karamazov_heuristics").read_text(encoding="utf-8")
        self.assertIn("/usr/local/libexec/karamazov/karamazov-heuristics/engine.py", rc_heur)
        rc_avd = (SRC_ROOT / "etc" / "rc.d" / "karamazov_avd").read_text(encoding="utf-8")
        self.assertIn("/usr/local/libexec/karamazov/karamazov-avd/scanner.py", rc_avd)
        rc_icap = (SRC_ROOT / "etc" / "rc.d" / "karamazov_icapd").read_text(encoding="utf-8")
        self.assertIn("/usr/local/libexec/karamazov/karamazov-avd/icap_server.py", rc_icap)
        actions_txt = (
            SRC_ROOT / "opnsense" / "service" / "conf" / "actions.d" / "actions_karamazov.conf"
        ).read_text(encoding="utf-8")
        self.assertIn("/usr/local/opnsense/scripts/OPNsense/Karamazov/karamazovctl.py", actions_txt)

        install_txt = (REPO_ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
        for token in (
            "sha256 -q",
            "SHA256SUMS",
            "--no-same-owner",
            "pw groupadd _karamazov",
            "[ ! -e \"/var/db/karamazov/feeds/${seed##*/}\" ]",
            "template reload OPNsense/Karamazov",
            "karamazovctl.py validate",
            "TelemetryDB",
            "installed-files.txt",
            "DISABLED",
        ):
            self.assertIn(token, install_txt, f"install.sh missing {token!r}")
        # The installer never turns the plugin on or switches anything to enforce.
        self.assertNotIn("general->enabled", install_txt)
        self.assertNotIn("enforce'", install_txt)
        self.assertLess(install_txt.index("sha256 -q"), install_txt.index('tar -xzf "${TARBALL}"'))

        uninstall_txt = (REPO_ROOT / "deploy" / "uninstall.sh").read_text(encoding="utf-8")
        for token in ("installed-files.txt", "karamazovctl.py stop all", "pfctl -a karamazov -F all", "--purge", "conf.d/karamazov.yaml"):
            self.assertIn(token, uninstall_txt, f"uninstall.sh missing {token!r}")

    @staticmethod
    def _run_loop(script: str, first: str, last: str, prelude: str, root: str) -> None:
        """Part of a deploy script, with every folder of the system moved into root."""
        text = (REPO_ROOT / "deploy" / script).read_text(encoding="utf-8")
        part = first + text.split(first, 1)[1].split(last, 1)[0] + last
        for path in ("${path}", "${old}"):
            part = part.replace(f'-f "{path}"', f'-f "{root}{path}"').replace(f'-L "{path}"', f'-L "{root}{path}"')
            part = part.replace(f'-- "{path}"', f'-- "{root}{path}"').replace(f'        "{path}" onestop', f'        "{root}{path}" onestop')
        part = part.replace('"/etc/rc.conf.d', f'"{root}/etc/rc.conf.d')
        subprocess.run(["sh", "-eu", "-c", prelude + part], check=True, capture_output=True, text=True)

    def test_uninstall_keeps_the_learned_model_and_removes_only_its_own_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            names = ("/var/db/karamazov/models/active.karamazovml", "/etc/passwd", "/usr/local/sbin/karamazov-dpid")
            for name in names:
                (Path(tmp + name)).parent.mkdir(parents=True)
                Path(tmp + name).write_text("x", encoding="utf-8")
            (Path(tmp) / "list").write_text("\n".join(names) + "\n/usr/local/../../etc/passwd\n", encoding="utf-8")
            self._run_loop("uninstall.sh", "while IFS= read -r path; do", 'done < "${LIST}"\n', f"LIST={tmp}/list\n", tmp)
            self.assertEqual([Path(tmp + name).exists() for name in names], [True, True, False])

    def test_an_update_removes_what_the_new_package_leaves_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            keep, rc, conf = "/usr/local/sbin/kept", "/usr/local/etc/rc.d/karamazov_dpid", "/etc/rc.conf.d/karamazov_dpid"
            data = "/var/db/karamazov/models/active.karamazovml"
            for name in (keep, rc, conf, data):
                Path(tmp + name).parent.mkdir(parents=True, exist_ok=True)
                Path(tmp + name).write_text(f"#!/bin/sh\necho $1 >{tmp}/told\n", encoding="utf-8")
                Path(tmp + name).chmod(0o755)
            (Path(tmp) / "list").write_text(f"{keep}\n{rc}\n{data}\n", encoding="utf-8")
            (Path(tmp) / "installed-files.txt").write_text(f"{keep}\n", encoding="utf-8")
            self._run_loop("install.sh", 'if [ -f "${LIST}" ]; then', "\nfi\n", f"LIST={tmp}/list WORKDIR={tmp}\n", tmp)
            self.assertEqual([Path(tmp + name).exists() for name in (keep, rc, conf, data)], [True, False, False, True])
            self.assertEqual((Path(tmp) / "told").read_text(encoding="utf-8"), "onestop\n")

    def test_bash_syntax_and_missing_env_refusal(self) -> None:
        bash_bin = _find_bash_binary()
        if not bash_bin:
            return
        for script_path in self.DEPLOY_SCRIPTS:
            with self.subTest(script=script_path.name):
                proc = subprocess.run(
                    [bash_bin, "-n", str(script_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"bash -n failed for {script_path}: {proc.stderr}")

        # Both firewall scripts refuse to run anywhere but FreeBSD, and reject unknown options.
        for name in ("install.sh", "uninstall.sh"):
            script = REPO_ROOT / "deploy" / name
            proc_help = subprocess.run([bash_bin, str(script), "--help"], capture_output=True, text=True, check=False)
            self.assertEqual(proc_help.returncode, 0, f"{name} --help failed: {proc_help.stderr}")
            proc_bad = subprocess.run([bash_bin, str(script), "--bogus"], capture_output=True, text=True, check=False)
            self.assertEqual(proc_bad.returncode, 2, f"{name} accepted an unknown option")
            if sys.platform != "freebsd" and not sys.platform.startswith("freebsd"):
                proc_run = subprocess.run([bash_bin, str(script)], capture_output=True, text=True, check=False)
                self.assertNotEqual(proc_run.returncode, 0, f"{name} ran off-firewall")
                self.assertIn("FreeBSD", proc_run.stderr + proc_run.stdout)

    def test_docs_and_packaging_hygiene_zero_em_dash_and_no_local_patterns(self) -> None:
        disallowed_ips = load_local_patterns(REPO_ROOT)
        key_pat = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
        targets = [
            REPO_ROOT / "Makefile",
            PLUGIN_ROOT / "Makefile",
            *self.DEPLOY_SCRIPTS,
            *self.DOC_FILES,
        ]
        for path in targets:
            text = path.read_text(encoding="utf-8")
            with self.subTest(path=str(path.relative_to(REPO_ROOT))):
                self.assertNotIn("\u2014", text, f"Em-dash found in {path}")
                self.assertIsNone(key_pat.search(text), f"Private key found in {path}")
                for pat in disallowed_ips:
                    self.assertIsNone(pat.search(text), f"Disallowed IP {pat.pattern} in {path}")


class TestTask12VerificationAndHarness(unittest.TestCase):
    """Static and functional verification for the unified test harness."""

    RUN_ALL = REPO_ROOT / "tests" / "run_all.py"

    def test_task12_files_exist(self) -> None:
        self.assertTrue(self.RUN_ALL.is_file(), f"Missing harness: {self.RUN_ALL}")

    def test_blocklist_file_precreated_before_pfctl_across_plugin_and_deploy(self) -> None:
        inc_txt = (SRC_ROOT / "etc" / "inc" / "plugins.inc.d" / "karamazov.inc").read_text(encoding="utf-8")
        self.assertIn("function karamazov_load_pf_anchor(", inc_txt)
        self.assertIn("/var/db/karamazov/feeds/karamazov-blocklist.txt", inc_txt)
        self.assertLess(
            inc_txt.index("/var/db/karamazov/feeds/karamazov-blocklist.txt"),
            inc_txt.index("pfctl -a karamazov -f /usr/local/etc/karamazov/pf-karamazov.conf"),
        )
        self.assertGreaterEqual(inc_txt.count("karamazov_load_pf_anchor();"), 2)

        build_txt = (REPO_ROOT / "deploy" / "build_pkg.sh").read_text(encoding="utf-8")
        self.assertIn("${STAGE_DIR}/var/db/karamazov/feeds/karamazov-blocklist.txt", build_txt)

        install_txt = (REPO_ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
        self.assertIn("touch /var/db/karamazov/feeds/karamazov-blocklist.txt", install_txt)
        self.assertLess(
            install_txt.index("touch /var/db/karamazov/feeds/karamazov-blocklist.txt"),
            install_txt.index("karamazovctl.py validate"),
        )

    def test_run_all_harness_functions_and_cli(self) -> None:
        text = self.RUN_ALL.read_text(encoding="utf-8")
        self.assertNotIn("\u2014", text)
        ast.parse(text, filename=str(self.RUN_ALL))
        for token in (
            "--require-c",
            "AlertMacros",
            "shell",
            "innerHTML",
            "test_policy.c",
            "unittest",
        ):
            self.assertIn(token, text, f"run_all.py missing {token!r}")

        proc_help = subprocess.run(
            [sys.executable, "-B", str(self.RUN_ALL), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_help.returncode, 0, proc_help.stderr)
        self.assertIn("--require-c", proc_help.stdout)

        run_all = _load_script_module("run_all_mod", self.RUN_ALL)
        hyg = run_all.check_hygiene()
        self.assertTrue(hyg.ok, f"Hygiene check failed: {hyg.detail}")
        xml_res = run_all.check_xml()
        self.assertTrue(xml_res.ok, f"XML check failed: {xml_res.detail}")
        php_res = run_all.check_php()
        self.assertTrue(php_res.ok, f"PHP check failed: {php_res.detail}")
        bash_res = run_all.check_bash()
        self.assertTrue(bash_res.ok, f"Bash check failed: {bash_res.detail}")

        # Ran 0 tests must fail rather than report PASS.
        zero_res = run_all.check_unittest(test_pattern="test_nonexistent_zero_*.py")
        self.assertEqual(zero_res.status, "FAIL")
        self.assertFalse(zero_res.ok)


if __name__ == "__main__":
    unittest.main()
