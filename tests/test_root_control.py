"""Karamazov's blocks are evaluated before every OPNsense filter rule unless the admin chooses otherwise.

Runs the real plugins.inc.d hook under PHP with a stub Config and a recording firewall object.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
INC = REPO_ROOT / "opnsense-plugin" / "src" / "etc" / "inc" / "plugins.inc.d" / "karamazov.inc"
PF_TPL = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "service" / "templates" / "OPNsense" / "Karamazov" / "karamazov-pf.conf"

HARNESS = r'''<?php
namespace OPNsense\Core {
    class Config {
        public static $xml;
        public static function getInstance() { return new self(); }
        public function object() { return self::$xml; }
    }
}
namespace {
    if (!function_exists("gettext")) { function gettext($s) { return $s; } }
    function mwexec($cmd, $mute = false) { return 0; }
    function configd_run($c) { return ''; }
    function configdp_run($c, $a = []) { return ''; }
    define('KARAMAZOV_DB_DIR', $argv[3]);
    $priority = $argv[2];
    [$mode, $zoneMode] = [$argv[4], $argv[5]];
    $xml = "<opnsense><interfaces><lan><if>igb1</if></lan><opt1><if>igb2</if></opt1></interfaces>"
         . "<OPNsense><Karamazov><general><enabled>1</enabled><rulePriority>$priority</rulePriority><mode>$mode</mode></general>"
         . "<zones><zone uuid='a'><enabled>1</enabled><name>HOME</name><interfaces>lan</interfaces><mode>$zoneMode</mode></zone></zones>"
         . "<inspection><blockQuic>1</blockQuic></inspection></Karamazov></OPNsense></opnsense>";
    \OPNsense\Core\Config::$xml = simplexml_load_string($xml);
    require $argv[1];
    class RecordingFw {
        public $anchors = [];
        public $rules = [];
        public function registerAnchor($name, $type = "fw", $priority = 0, $placement = "tail", $quick = false) {
            $this->anchors[] = compact('name', 'type', 'priority', 'placement', 'quick');
        }
        public function registerFilterRule($prio, $conf, $defaults = null) { $this->rules[] = [$prio, $conf]; }
    }
    $fw = new RecordingFw();
    karamazov_firewall($fw);
    echo json_encode(['anchors' => $fw->anchors, 'rules' => $fw->rules]);
}
'''


@unittest.skipIf(shutil.which("php") is None, "php not installed")
class TestRootControl(unittest.TestCase):
    def run_hook(self, priority: str, mode: str = "enforce", zone_mode: str = "enforce") -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            harness = Path(tmp) / "h.php"
            harness.write_text(HARNESS, encoding="utf-8")
            proc = subprocess.run(["php", str(harness), str(INC), priority, str(Path(tmp) / "db"), mode, zone_mode],
                                  capture_output=True, text=True, check=False)
            self.assertTrue((Path(tmp) / "db" / "custom" / "blocklist.txt").is_file(), proc.stderr)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        return json.loads(proc.stdout)

    def test_default_first_places_anchor_at_head_with_quick(self) -> None:
        out = self.run_hook("first")
        self.assertEqual(out["anchors"], [{"name": "karamazov", "type": "fw", "priority": 0, "placement": "head", "quick": True}])

    def test_unknown_value_still_means_first(self) -> None:
        self.assertEqual(self.run_hook("bogus")["anchors"][0]["placement"], "head")

    def test_last_places_anchor_at_tail(self) -> None:
        anchor = self.run_hook("last")["anchors"][0]
        self.assertEqual((anchor["placement"], anchor["quick"]), ("tail", False))

    def test_quic_block_only_on_zone_interfaces(self) -> None:
        rules = self.run_hook("first")["rules"]
        self.assertEqual([r[1]["interface"] for r in rules], ["lan"])

    def test_monitor_does_not_block_quic(self) -> None:
        for mode, zone_mode in (("monitor", "enforce"), ("", "enforce"), ("enforce", "monitor"), ("enforce", "disabled")):
            self.assertEqual(self.run_hook("first", mode, zone_mode)["rules"], [], (mode, zone_mode))


class TestAnchorRulesKeepLockoutSafety(unittest.TestCase):
    def test_block_rules(self) -> None:
        blocks = [line for line in PF_TPL.read_text(encoding="utf-8").splitlines() if line.startswith("block")]
        self.assertGreaterEqual(len(blocks), 4)
        for line in blocks:
            # Protected addresses never get into the tables, and their own connections are left alone.
            self.assertRegex(line, r"from (<\w+> to any|! <karamazov_allowlist> to <\w+>) label")
            self.assertIn("quick", line, line)
            # Outbound NAT comes before the filter: "out" would stop everything if the own address got into a list.
            self.assertEqual("> to any" in line, line.startswith("block drop in quick"), line)
        # No pass rule: a quick pass in a head anchor would override the site's own rules.
        self.assertFalse([l for l in PF_TPL.read_text(encoding="utf-8").splitlines() if l.startswith("pass")])


if __name__ == "__main__":
    unittest.main()
