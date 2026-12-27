"""The rules file (karamazov-rules-v1): strict parsing, line merge and keyed row merge."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
BUNDLE_PHP = REPO_ROOT / "opnsense-plugin" / "src" / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Karamazov" / "RulesBundle.php"

HARNESS = r'''<?php
require $argv[1];
use OPNsense\Karamazov\RulesBundle;
use OPNsense\Karamazov\YaraValidator;
if (!function_exists('gettext')) { function gettext($s) { return $s; } }
$cases = json_decode(file_get_contents($argv[2]), true);
$out = [];
foreach ($cases['parse'] as $raw) {
    $out['parse'][] = RulesBundle::parse($raw);
}
$out['merge'] = RulesBundle::mergeText("203.0.113.1\n# keep\n", "203.0.113.1\r\n198.51.100.0/24\n\n198.51.100.0/24\n");
$out['mergeEmpty'] = RulesBundle::mergeText("", "a.example\n");
$out['rows'] = RulesBundle::newRows([['name' => 'Mine'], ['name' => 'new'], ['name' => ''], ['name' => 'NEW']], ['mine'], 'name');
$rule = fn($name, $text) => "rule $name\n{\n    strings:\n        \$a = \"$text\" // }\n        \$b = { 4D 5A }\n    condition:\n        \$a or \$b\n}\n";
$two = "import \"pe\"\n" . $rule('one', 'rule x { }') . $rule('two : tag', 'second');
$out['yaraEmpty'] = RulesBundle::mergeYara('', $two);
$out['yaraSome'] = RulesBundle::mergeYara($rule('one', 'mine'), $two);
$out['yaraSame'] = RulesBundle::mergeYara($two, $two) === $two;
$out['yaraBad'] = RulesBundle::mergeYara($rule('one', 'mine'), "rule two\n\$a = \"xxxx\"\n");
foreach (['yaraEmpty', 'yaraSome', 'yaraBad'] as $key) {
    $out['checked'][$key] = YaraValidator::validate($out[$key]);
}
$out['wreck'] = YaraValidator::validate($rule('one', 'mine') . "rule two\n\$a = \"xxxx\"\n");
$out['modifiers'] = YaraValidator::validate("/* x */ private global rule a : b c { condition: filesize < 9 } // end")['ok'];
echo json_encode($out);
'''


@unittest.skipIf(shutil.which("php") is None, "php not installed")
class TestRulesBundle(unittest.TestCase):
    def run_php(self, parse_inputs: list[str]) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            h = Path(tmp) / "h.php"
            h.write_text(HARNESS, encoding="utf-8")
            c = Path(tmp) / "c.json"
            c.write_text(json.dumps({"parse": parse_inputs}), encoding="utf-8")
            proc = subprocess.run(["php", str(h), str(BUNDLE_PHP), str(c)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        return json.loads(proc.stdout)

    def test_parse_good_and_bad_files(self) -> None:
        good = json.dumps({
            "schema": "karamazov-rules-v1",
            "lists": {"ip": "203.0.113.1\r\n", "yara": "", "evil": "ignored"},
            "feeds": [{"enabled": True, "name": "mine", "url": "https://x.example/a", "type": "ip", "extra": "dropped"}],
            "dpiRules": [{"sid": 9100200, "protocol": "BitTorrent", "action": "drop_rst"}],
        })
        out = self.run_php([
            good,
            "not json",
            json.dumps({"schema": "other"}),
            json.dumps({"schema": "karamazov-rules-v1", "lists": {"ip": ["x"]}}),
            json.dumps({"schema": "karamazov-rules-v1", "feeds": {"a": 1}}),
            json.dumps({"schema": "karamazov-rules-v1", "feeds": [{"name": {"x": 1}}]}),
            json.dumps({"schema": "karamazov-rules-v1", "feeds": [{"name": str(i)} for i in range(33)]}),
            json.dumps({"schema": "karamazov-rules-v1", "lists": {"ip": "x"}}),
        ])
        first = out["parse"][0]
        self.assertTrue(first["ok"], first)
        self.assertEqual(first["bundle"]["lists"], {"ip": "203.0.113.1\n", "yara": ""})
        self.assertEqual(first["bundle"]["feeds"], [{"enabled": "1", "name": "mine", "url": "https://x.example/a", "type": "ip"}])
        self.assertEqual(first["bundle"]["dpiRules"][0]["sid"], "9100200")
        self.assertEqual(out["parse"][-1]["bundle"], {"lists": {"ip": "x"}})  # a replace leaves the other sections alone
        for bad in out["parse"][1:-1]:
            self.assertFalse(bad["ok"], bad)
            self.assertTrue(bad["errors"])

    def test_merge_helpers(self) -> None:
        out = self.run_php([])
        self.assertEqual(out["merge"], "203.0.113.1\n# keep\n198.51.100.0/24\n")
        self.assertEqual(out["mergeEmpty"], "a.example\n")
        self.assertEqual(out["rows"], {"add": [{"name": "new"}], "skipped": 3})

    def test_yara_rules_are_merged_as_a_whole(self) -> None:
        out = self.run_php([])
        self.assertEqual(out["checked"]["yaraEmpty"]["rules"], ["one", "two"], out["checked"])
        self.assertEqual(out["checked"]["yaraSome"]["rules"], ["one", "two"])
        self.assertEqual((out["yaraEmpty"].count("condition:"), out["yaraSome"].count("condition:")), (2, 2))
        self.assertIn('"mine"', out["yaraSome"])
        self.assertNotIn("rule x { }", out["yaraSome"])
        self.assertTrue(out["yaraSome"].startswith('import "pe"\n'))
        self.assertTrue(out["yaraSame"])
        self.assertTrue(out["modifiers"])
        for broken in (out["checked"]["yaraBad"], out["wreck"]):  # a rule without a body is no rule
            self.assertFalse(broken["ok"])


if __name__ == "__main__":
    unittest.main()
