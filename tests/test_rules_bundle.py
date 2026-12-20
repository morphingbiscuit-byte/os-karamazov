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
$cases = json_decode(file_get_contents($argv[2]), true);
$out = [];
foreach ($cases['parse'] as $raw) {
    $out['parse'][] = RulesBundle::parse($raw);
}
$out['merge'] = RulesBundle::mergeText("203.0.113.1\n# keep\n", "203.0.113.1\r\n198.51.100.0/24\n\n198.51.100.0/24\n");
$out['mergeEmpty'] = RulesBundle::mergeText("", "a.example\n");
$out['rows'] = RulesBundle::newRows([['name' => 'Mine'], ['name' => 'new'], ['name' => ''], ['name' => 'NEW']], ['mine'], 'name');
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
        ])
        first = out["parse"][0]
        self.assertTrue(first["ok"], first)
        self.assertEqual(first["bundle"]["lists"], {"ip": "203.0.113.1\n", "yara": ""})
        self.assertEqual(first["bundle"]["feeds"], [{"enabled": "1", "name": "mine", "url": "https://x.example/a", "type": "ip"}])
        self.assertEqual(first["bundle"]["dpiRules"][0]["sid"], "9100200")
        for bad in out["parse"][1:]:
            self.assertFalse(bad["ok"], bad)
            self.assertTrue(bad["errors"])

    def test_merge_helpers(self) -> None:
        out = self.run_php([])
        self.assertEqual(out["merge"], "203.0.113.1\n# keep\n198.51.100.0/24\n")
        self.assertEqual(out["mergeEmpty"], "a.example\n")
        self.assertEqual(out["rows"], {"add": [{"name": "new"}], "skipped": 3})


if __name__ == "__main__":
    unittest.main()
