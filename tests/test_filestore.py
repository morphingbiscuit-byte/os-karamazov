"""The file scanner against the layout that Suricata's file store version 2 really writes.

Layout and record were taken from Suricata 7.0.3: <first two digits>/<sha256>, beside it
<sha256>.<seconds>.<id>.json, and tmp/file.<n> while a file is still arriving. Offline, harmless stand-ins.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-avd"))

import scanner  # noqa: E402

BAD = b"x" * 40 + scanner._EICAR_BYTES
SERVER, CLIENT = "203.0.113.5", "10.0.0.5"


class TestFileStore(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name) / "filestore"
        (self.dir / "tmp").mkdir(parents=True)
        self.sent: list[dict] = []
        self.told: list[dict] = []
        self.watcher = scanner.FilestoreWatcher(filestore_dir=self.dir, scanner=scanner.PipelineScanner(),
                                                enforcer_sender=self.sent.append)

    def store(self, data: bytes = BAD) -> Path:
        name = hashlib.sha256(data).hexdigest()
        (self.dir / name[:2]).mkdir(exist_ok=True)
        path = self.dir / name[:2] / name
        path.write_bytes(data)
        return path

    def record(self, path: Path, number: int = 1, src: object = SERVER, dst: object = CLIENT) -> Path:
        out = path.with_name(f"{path.name}.1700000000.{number}.json")
        out.write_text(json.dumps({
            "event_type": "fileinfo", "src_ip": src, "src_port": 80, "dest_ip": dst, "dest_port": 40000, "proto": "TCP",
            "http": {"hostname": "files.example", "url": "/a/tool.exe", "http_content_type": "application/octet-stream"},
            "fileinfo": {"filename": "/a/tool.exe", "state": "CLOSED", "stored": True, "size": 108}}), encoding="utf-8")
        return out

    def files(self) -> list[str]:
        return [p.name for p in self.dir.rglob("*") if p.is_file()]

    def bans(self) -> list[str]:
        return [c["ip"] for c in self.sent if c["action"] == "ban"]

    def test_the_sender_is_blocked_and_the_receiver_cut(self) -> None:
        self.record(self.store())
        verdicts = self.watcher.scan_once()
        self.assertEqual([v.malicious for v in verdicts], [True])  # the record itself is not scanned
        self.assertEqual(self.bans(), [SERVER])
        self.assertIn({"action": "kill_state", "ip": CLIENT}, self.sent)
        self.assertEqual(self.files(), [])

    def test_the_engine_and_the_quarantine_get_name_and_addresses(self) -> None:
        self.watcher.verdict_sender = lambda event: self.told.append(event) or True
        self.watcher.quarantine = mock.Mock()
        self.record(self.store())
        self.watcher.scan_once()
        self.assertEqual([(e["src_ip"], e["dest_ip"]) for e in self.told], [(CLIENT, SERVER)])
        self.assertEqual(self.bans(), [])  # the engine decides
        kept = self.watcher.quarantine.quarantine_bytes.call_args.kwargs
        self.assertEqual((kept["filename"], kept["src_ip"], kept["dst_ip"]), ("tool.exe", CLIENT, SERVER))

    def test_every_receiver_of_the_same_file_is_reported_once(self) -> None:
        path = self.store()
        self.record(path, 1)
        self.record(path, 2)
        self.record(path, 3, dst="10.0.0.6")
        self.watcher.scan_once()
        self.assertEqual([c["ip"] for c in self.sent if c["action"] == "kill_state"], [CLIENT, "10.0.0.6"])
        self.assertEqual(self.files(), [])

    def test_a_file_waits_for_its_record_but_not_forever(self) -> None:
        path = self.store()
        self.assertEqual(self.watcher.scan_once(), [])
        self.assertTrue(path.exists())
        partial = self.record(path)
        whole = partial.read_text(encoding="utf-8")
        partial.write_text(whole[:50], encoding="utf-8")
        self.assertEqual(self.watcher.scan_once(), [])
        partial.write_text(whole, encoding="utf-8")
        self.assertEqual(len(self.watcher.scan_once()), 1)
        self.assertEqual(self.bans(), [SERVER])

        self.store()
        with mock.patch.object(scanner, "RECORD_WAIT_SEC", 0.0):
            self.assertTrue(self.watcher.scan_once()[0].malicious)
        self.assertEqual(self.files(), [])

    def test_a_download_in_progress_is_left_alone(self) -> None:
        part = self.dir / "tmp" / "file.1"
        part.write_bytes(BAD[:50])
        self.assertEqual(self.watcher.scan_once(), [])
        self.assertTrue(part.exists())
        old = time.time() - 7 * 3600
        os.utime(part, (old, old))
        self.watcher.scan_once()
        self.assertFalse(part.exists())

    def test_a_late_record_is_removed(self) -> None:
        path = self.store()
        late = self.record(path)
        path.unlink()
        self.assertEqual(self.watcher.scan_once(), [])
        self.assertFalse(late.exists())

    def test_only_real_addresses_reach_the_enforcer(self) -> None:
        for src in ("203.0.113.5; reboot", "", None, 5, ["203.0.113.5"], "fe80::1%em0", "0.0.0.0/0"):
            with self.subTest(src=src):
                self.sent.clear()
                self.record(self.store(), src=src)
                self.assertEqual(len(self.watcher.scan_once()), 1)
                self.assertEqual(self.sent, [{"action": "kill_state", "ip": CLIENT}])
        self.record(self.store()).write_text("[1]", encoding="utf-8")
        with mock.patch.object(scanner, "RECORD_WAIT_SEC", 0.0):
            self.assertEqual(len(self.watcher.scan_once()), 1)


if __name__ == "__main__":
    unittest.main()
