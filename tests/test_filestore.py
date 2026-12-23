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
sys.path.insert(0, str(REPO_ROOT / "daemon" / "karamazov-enforcer"))

import karamazov_enforcer as enf  # noqa: E402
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
        os.remove(path)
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


class TestStoreOfRoot(TestFileStore):
    """The same store, but the scanner may only read it, as on OPNsense: the enforcer deletes."""

    def setUp(self) -> None:
        super().setUp()
        self.requests: list[dict] = []
        self.up = True
        enforcer = enf.KaramazovEnforcer.__new__(enf.KaramazovEnforcer)  # these commands use no state

        def remover(request: dict) -> dict | None:
            self.requests.append(request)
            if not self.up:
                return None
            raw = json.dumps(request)
            self.assertLess(len(raw), enf.MAX_IPC_LINE_BYTES)
            return enforcer.handle_line(raw)

        self.watcher.remover = remover
        for patch in (mock.patch.object(Path, "unlink", side_effect=PermissionError),
                      mock.patch.object(enf, "FILESTORE_DIR", str(self.dir))):
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_file_and_its_records_go_in_one_request(self) -> None:
        path = self.store()
        self.record(path, 1)
        self.record(path, 2)
        self.watcher.scan_once()
        self.assertEqual(self.files(), [])
        self.assertEqual(len(self.requests), 1)

    def test_without_the_enforcer_a_file_is_scanned_once_and_deleted_later(self) -> None:
        self.up = False
        self.record(self.store())
        self.assertEqual(len(self.watcher.scan_once()), 1)
        self.assertEqual(self.watcher.scan_once(), [])
        self.assertEqual(len(self.bans()), 1)
        self.assertEqual(len(self.files()), 2)
        self.up = True
        self.assertEqual(self.watcher.scan_once(), [])
        self.assertEqual(self.files(), [])
        self.assertEqual(self.watcher._kept, {})

    def test_a_file_stored_again_meanwhile_is_scanned_again(self) -> None:
        self.up = False
        path = self.store()
        self.record(path)
        self.watcher.scan_once()
        new = path.with_name("new")
        new.write_bytes(BAD)
        os.replace(new, path)
        self.record(path, 2, src="203.0.113.77")
        self.watcher.scan_once()
        self.assertIn("203.0.113.77", self.bans())


class TestRemovalByTheEnforcer(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name)
        self.store = self.top / "store"
        (self.store / "aa").mkdir(parents=True)
        (self.store / "tmp").mkdir()
        self.name = "aa" + "0" * 62
        patch = mock.patch.object(enf, "FILESTORE_DIR", str(self.store))
        patch.start()
        self.addCleanup(patch.stop)

    def test_only_names_that_suricata_gives_are_accepted(self) -> None:
        (self.store / "aa" / self.name).write_text("x")
        for sha in ("", "aa", self.name.upper(), self.name + "\n", "../" + self.name[3:], None, 7, ["aa"]):
            self.assertEqual(enf.drop_stored(sha, [""])["status"], "invalid_name", sha)
        for names in (None, "", [], [1], ["/../x"], [".1.json"], [".1.2.json\n"], [".a.1.json"], [""] * 33, {"": 1}):
            self.assertEqual(enf.drop_stored(self.name, names)["status"], "invalid_name", names)
        self.assertTrue((self.store / "aa" / self.name).exists())
        self.assertEqual(enf.drop_stored(self.name, ["", ".1.2.json"]), {"ok": True, "status": "dropped", "count": 1})

    def test_no_link_is_followed(self) -> None:
        outside = self.top / "outside"
        outside.mkdir()
        (outside / self.name).write_text("kept")
        (self.store / "aa").rmdir()
        (self.store / "aa").symlink_to(outside)
        self.assertFalse(enf.drop_stored(self.name, [""])["ok"])
        (self.store / "tmp").rmdir()
        (self.store / "tmp").symlink_to(outside)
        self.assertFalse(enf.drop_unfinished(now=time.time() + 1e6)["ok"])
        self.store.rename(self.top / "moved")
        self.store.symlink_to(self.top / "moved")
        self.assertFalse(enf.drop_stored(self.name, [""])["ok"])
        self.assertEqual((outside / self.name).read_text(), "kept")

    def test_unfinished_files_go_after_hours(self) -> None:
        old, new = self.store / "tmp" / "file.1", self.store / "tmp" / "file.2"
        old.write_text("x")
        new.write_text("x")
        os.utime(old, (1, 1))
        self.assertEqual(enf.drop_unfinished()["count"], 1)
        self.assertEqual(os.listdir(self.store / "tmp"), ["file.2"])


if __name__ == "__main__":
    unittest.main()
