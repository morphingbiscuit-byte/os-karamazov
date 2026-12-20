"""Web UI settings: every control is backed by the model, reaches a daemon, and is explained."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import sys
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent
OPN = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense"
MODEL = OPN / "mvc" / "app" / "models" / "OPNsense" / "Karamazov" / "Karamazov.xml"
FORMS = OPN / "mvc" / "app" / "controllers" / "OPNsense" / "Karamazov" / "forms"
TEMPLATES = OPN / "service" / "templates" / "OPNsense" / "Karamazov"
VIEWS = OPN / "mvc" / "app" / "views" / "OPNsense" / "Karamazov"
HEUR_DIR = REPO_ROOT / "daemon" / "karamazov-heuristics"


def _model_fields() -> dict[str, ET.Element]:
    items = ET.parse(MODEL).getroot().find("items")
    fields: dict[str, ET.Element] = {}
    for section in items:
        for field in section:
            fields[f"{section.tag}.{field.tag}"] = field
    return fields


class TestUiControls(unittest.TestCase):
    def test_every_form_field_exists_in_model_and_has_help(self) -> None:
        fields = _model_fields()
        for form in FORMS.glob("*.xml"):
            if form.stem in ("dpiRule", "zone", "customFeed"):  # grid dialogs: covered by the static form test
                continue
            for field in ET.parse(form).getroot():
                if field.findtext("type") == "header":
                    self.assertTrue(field.findtext("label"), form.name)
                    continue
                fid = field.findtext("id", "")
                with self.subTest(field=fid):
                    self.assertTrue(fid.startswith("karamazov."))
                    self.assertIn(fid[len("karamazov."):], fields)
                    help_text = field.findtext("help", "")
                    self.assertGreaterEqual(len(help_text), 25, "help text too short")
                    self.assertNotIn("\u2014", help_text + field.findtext("label", ""))

    def test_every_template_reference_exists_in_model(self) -> None:
        fields = _model_fields()
        refs: set[str] = set()
        for tpl in TEMPLATES.iterdir():
            if tpl.is_file():
                refs |= set(re.findall(r"OPNsense\.Karamazov\.([a-z]+\.[A-Za-z0-9]+)", tpl.read_text(encoding="utf-8")))
        missing = sorted(r for r in refs if r not in fields)
        self.assertEqual(missing, [])

    def test_new_limits_respect_security_invariants(self) -> None:
        fields = _model_fields()
        limits = {
            "antivirus.yaraTimeoutSec": 5,
            "antivirus.clamavTimeoutSec": 10,
            "antivirus.blockScore": 85,
            "general.telemetryDbMaxMb": 250,
        }
        for key, cap in limits.items():
            with self.subTest(field=key):
                self.assertLessEqual(int(fields[key].findtext("MaximumValue")), cap)

    def test_views_have_no_unescaped_quotes_in_translations(self) -> None:
        for view in VIEWS.glob("*.volt"):
            for literal in re.findall(r"lang\._\('((?:[^'\\]|\\.)*)'\)", view.read_text(encoding="utf-8")):
                self.assertNotIn("\u2014", literal, view.name)
            self.assertNotRegex(view.read_text(encoding="utf-8"), r"lang\._\('[^')]*'[A-Za-z]", view.name)


class TestHeuristicsConfigIsHonoured(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        sys.path.insert(0, str(HEUR_DIR))
        spec = importlib.util.spec_from_file_location("karamazov_heur_engine_ui", HEUR_DIR / "engine.py")
        cls.engine = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.engine)

    def test_toggles_and_tuning_reach_detectors_and_responder(self) -> None:
        cfg = {
            "detectors": {"beacon": {"enabled": False, "sensitivity": 70}, "recon": {"enabled": True, "sensitivity": 40}},
            "tuning": {"beacon_min_callbacks": 6, "recon_port_threshold": 9999, "exfil_ratio": 3},
            "canary_ports": "4444, 31337, 99999",
            "short_ban_ttl": 1800,
            "long_ban_ttl": 7200,
            "crowdsec_push": False,
        }
        det = self.engine.build_detectors_from_config(json.loads(json.dumps(cfg)))
        self.assertIn("beacon", det.disabled_groups)
        self.assertEqual(det.beacon_min_callbacks, 6)
        self.assertEqual(det.recon_port_threshold, 500)  # clamped to the UI maximum
        self.assertEqual(det.exfil_ratio, 3.0)
        self.assertAlmostEqual(det.group_weights["recon"], 0.5)
        resp = self.engine.build_responder_from_config(cfg)
        self.assertEqual((resp.short_ban_ttl, resp.long_ban_ttl), (1800, 7200))
        self.assertFalse(resp.crowdsec_push)

    def test_no_syslog_server_means_nothing_leaves_the_box(self) -> None:
        resp = self.engine.build_responder_from_config({"syslog_server_ip": "", "zones": {"LAB": "monitor"}})
        sent: list[tuple[str, int]] = []
        resp._syslog_sender = lambda msg, host, port: sent.append((host, port))
        finding = self.engine.Finding(
            detector="beacon", mitre_id="T1071", score=80, src_ip="10.0.0.5", dst_ip="203.0.113.9",
            dst_port=443, proto="tcp", vlan_zone="LAB", sni="", ja4="", summary="x", ts=0.0,
        )
        self.assertEqual(resp.handle_finding(finding)["action"], "monitor_would_ban_short")
        self.assertEqual(sent, [])
        resp.syslog_host = "198.51.100.10"
        resp.handle_finding(finding)
        self.assertEqual(sent, [("198.51.100.10", 514)])

    def test_malformed_thresholds_and_zones_do_not_crash_the_daemon(self) -> None:
        resp = self.engine.build_responder_from_config(
            {"thresholds": {"alert": "abc", "ban_short": 30, "ban_long": 999}, "zones": {"LAB": "bogus", "DMZ": "enforce"}}
        )
        self.assertEqual(resp.alert_threshold, 40)
        self.assertEqual(resp.short_ban_threshold, 40)  # raised to the alert level, never below it
        self.assertEqual(resp.long_ban_threshold, 100)
        self.assertEqual(resp.zone_modes["DMZ"], "enforce")
        self.assertNotEqual(resp.zone_modes.get("LAB"), "bogus")


class TestAvScanCapInvariant(unittest.TestCase):
    def test_scan_and_icap_caps_never_exceed_25_mib(self) -> None:
        avd = REPO_ROOT / "daemon" / "karamazov-avd"
        sys.path.insert(0, str(avd))
        from scanner import FilestoreWatcher, PipelineScanner  # noqa: E402
        from icap_server import KaramazovICAPServer  # noqa: E402

        cap = 25 * 1024 * 1024
        self.assertEqual(PipelineScanner(max_scan_bytes=10**12).max_scan_bytes, cap)
        self.assertEqual(FilestoreWatcher(max_scan_bytes=10**12).max_scan_bytes, cap)
        self.assertEqual(PipelineScanner(max_scan_bytes=128).max_scan_bytes, 128)
        server = KaramazovICAPServer(host="127.0.0.1", port=0, scanner=PipelineScanner(), max_body_bytes=10**12)
        try:
            self.assertEqual(server.max_body_bytes, cap)
        finally:
            server._sock.close()


if __name__ == "__main__":
    unittest.main()
