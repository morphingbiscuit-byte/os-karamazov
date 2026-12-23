"""Every gap the sparring generators found stays closed, and a fresh sample of their cases runs each time.

The cases are synthetic: records, bytes in memory and harmless stand-ins. Passing says that these cases are handled. It
does not show that an unknown attack would be.
"""
from __future__ import annotations

import bz2
import collections
import gzip
import importlib.util
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tests" / "sparring"))
import botnet  # noqa: E402  sets the import path of the tests
import files  # noqa: E402
import records  # noqa: E402

DPID = REPO / "daemon" / "karamazov-dpid"
FRESH = int(os.environ.get("SPARRING_SEED", time.time_ns() // 10**9 % 10**6)) * 1000 + 10**8  # printed when something fails


def sample(kind, family, trick):
    made = kind[family][trick] if trick else kind[family]
    name, data, *mime = made(random.Random(f"{family}:{trick}"), 7)
    return data, name, (mime or [""])[0]


class Packets(unittest.TestCase):
    @unittest.skipUnless(shutil.which("cc"), "no C compiler")
    def test_frames_and_hidden_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / "packets"
            subprocess.run(["cc", "-std=c11", "-D_GNU_SOURCE", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{DPID}",
                            str(REPO / "tests" / "sparring" / "packets.c"),
                            *(str(DPID / f"{n}.c") for n in ("flow_table", "packet_parse", "dpi_engine", "policy")), "-lm", "-o", str(program)],
                           check=True)
            done = subprocess.run([str(program), str(FRESH), "60000"], capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, f"first case {FRESH}: {done.stderr}")
        import json
        hidden = json.loads(done.stdout)["hidden"]
        for trick in ("TLS final dot", "HTTP final dot", "HTTP name with port", "HTTP second request", "HTTP full address in the request line",
                      "TLS plain", "HTTP plain", "DNS plain", "TLS mixed case"):
            self.assertEqual(*hidden[trick], trick)


class Files(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.scan = files.scanner.PipelineScanner(yara_rules_path=files.RULES)
        cls.yara = importlib.util.find_spec("yara") is not None

    def test_disguises_that_went_unseen(self) -> None:
        for family, trick in (("injecting program", "two endings"), ("injecting program", "in a zip in a zip"),
                              ("injecting program", "in a tar.gz"), ("injecting program", "second part of a gzip"),
                              ("document macro", "other part name"), ("document macro", "in a zip"), ("document macro", "plain"),
                              ("download script", "two-byte text"), ("download script", "back ticks"), ("download script", "in a zip"),
                              ("download script", "in a zip as .js"), ("download script", "short option"),
                              ("web shell", "through a variable"), ("web shell", "comment inside the call"),
                              ("archive bomb", "zip, false size"), ("archive bomb", "bzip2 in tar")):
            if family == "injecting program" and trick != "two endings" and not self.yara:
                continue  # its rule is a YARA rule
            with self.subTest(family=family, trick=trick):
                self.assertTrue(self.scan.scan_bytes(*sample(files.BAD, family, trick)).malicious)
        v = self.scan.scan_bytes(*sample(files.BAD, "active PDF", "names written in hex"))
        self.assertGreaterEqual(v.score, 40)

    def test_ordinary_files_are_not_blocked(self) -> None:
        for family in files.GOOD:
            with self.subTest(family=family):
                v = self.scan.scan_bytes(*sample(files.GOOD, family, ""))
                self.assertFalse(v.malicious, v.details)

    def test_three_letters_in_packed_data_are_no_script(self) -> None:
        """Generated case 10565217: `iex` by chance in the packed bytes made a macro workbook 85 instead of 55."""
        name, data = "a.xlsm", b"PK\x03\x04 xl/vbaProject.bin" + bytes(range(128, 256)) + b"\x01iEx\x9b" + bytes(range(128, 256))
        self.assertNotIn("obfuscated_script:1", files.scanner.analyze_bytes(data, name).reasons)
        for text in (b"iex $x", b"\x00\x01iex (New-Object Net.WebClient)\xff", b"\x01$code | iex\xff"):
            self.assertIn("obfuscated_script:1", files.scanner.analyze_bytes(text, "a.ps1").reasons, text)

    def test_a_program_that_reads_macros_is_no_macro_document(self) -> None:
        """LibreOffice's libscfiltlo.so holds three of the marks and was blocked."""
        program = files.elf(random.Random(1), (b"_VBA_PROJECT", b"Workbook_Open", b"Auto_Open"))
        self.assertNotIn("ole2_ooxml_macro", files.scanner.analyze_bytes(program, "libscfiltlo.so").reasons)
        document = files.office(random.Random(1), [("xl/vbaProject.bin", b"_VBA_PROJECT")], "xl")
        self.assertIn("ole2_ooxml_macro", files.scanner.analyze_bytes(program + document, "a.xlsm").reasons)

    def test_a_fresh_sample(self) -> None:
        count, _ = files.job((FRESH, FRESH + 1500))
        wrong = [k for k in count if k[3].startswith("crash") or (k[0] == "good" and k[3] == "blocked")]
        self.assertEqual(wrong, [], f"first case {FRESH}")

    def test_the_end_of_a_gzip_file_proves_no_bomb(self) -> None:
        r = random.Random(7)
        whole = gzip.compress(r.randbytes(40_000) + bytes(200_000), mtime=0)
        trailer = b'{"metadata_version":"1.1"}' + b"FWx0" + r.randbytes(4) + b"\x01\0\0\0" + (42).to_bytes(4, "big")  # as OpenWrt images have
        for title, data in {"whole": whole, "stopped early": whole[:-9], "stopped early, claims 4 GB": whole[:20_000] + b"\xff" * 4,
                            "metadata appended": whole + trailer, "padding": whole + bytes(512), "two in one": gzip.compress(b"key") + whole}.items():
            with self.subTest(title):
                v = self.scan.scan_bytes(data, "image.img.gz")
                self.assertFalse(v.malicious, v.signature)
        bomb = gzip.compress(bytes(8_000_000), mtime=0)
        for title, data in {"plain": bomb, "false size": bomb[:-4] + b"\1\0\0\0", "appended": bomb + trailer, "stopped early": bomb[:-900],
                            "behind another": gzip.compress(b"key") + bomb,
                            "late": gzip.compress(r.randbytes(700_000) + bytes(120_000_000), mtime=0)}.items():
            with self.subTest(title):
                self.assertTrue(self.scan.scan_bytes(data, "image.img.gz").malicious)

    def test_files_built_to_tire_out_the_unpacking(self) -> None:
        for name, data in (("empty parts", gzip.compress(b"") * 200000), ("large", bz2.compress(bytes(40 << 20))),
                           ("names", b"powershell " * 200000), ("comments", b"<?php " + b"/* " * 300000)):
            with self.subTest(name=name):
                began = time.thread_time()
                files.scanner.analyze_bytes(data, name)
                self.assertLess(time.thread_time() - began, 3.0)


class Records(unittest.TestCase):
    def test_a_program_that_reads_macros_is_no_macro_document(self) -> None:
        """LibreOffice's libscfiltlo.so holds three of the marks and was blocked."""
        program = files.elf(random.Random(1), (b"_VBA_PROJECT", b"Workbook_Open", b"Auto_Open"))
        self.assertNotIn("ole2_ooxml_macro", files.scanner.analyze_bytes(program, "libscfiltlo.so").reasons)
        document = files.office(random.Random(1), [("xl/vbaProject.bin", b"_VBA_PROJECT")], "xl")
        self.assertIn("ole2_ooxml_macro", files.scanner.analyze_bytes(program + document, "a.xlsm").reasons)

    def test_a_fresh_sample(self) -> None:
        count, _ = records.job((FRESH, FRESH + 6000))
        self.assertEqual([k for k in count if k[1] != "right"], [], f"first case {FRESH}")

    def test_a_number_too_long_for_a_float(self) -> None:
        records.job((0, 1))
        records.DET.process_event({"event_type": "tls", "src_ip": "10.0.0.5", "dest_ip": "203.0.113.9", "dest_port": 443, "ja4l": 10**400})


class Bots(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        botnet.load([1])
        cls.world = botnet.WORLDS[1]

    def play(self, events):
        self.world.back(events[0]["src_ip"])
        return {f["evidence"]["behaviour"] for e in events for f in self.world.rules.observe(botnet.EXTRACT(e))}

    def test_port_53_is_no_free_pass(self) -> None:
        w, pc = self.world, self.world.hosts[0]
        self.assertIn("flood", self.play([botnet.ev(w.start + i / 10, pc, "203.0.113.9", 53, 900, 0, 0, "UDP", False) for i in range(80)]))
        self.assertIn("upload", self.play([botnet.ev(w.start + i * 20, pc, "2001:db8:fff1::9", 53, 8e6, 1e4) for i in range(5)]))

    def test_ordinary_lookups_at_an_outside_server(self) -> None:
        w, pc = self.world, self.world.hosts[0]
        self.assertEqual(self.play([botnet.ev(w.start + i * 30, pc, "203.0.113.9", 53, 70, 300, 0, "UDP") for i in range(400)]), set())

    def test_spam_burst(self) -> None:
        w, pc = self.world, self.world.hosts[0]
        mail = [botnet.ev(w.start + i * 20, pc, f"2001:db8:{i + 0xF000:x}::25", 25, 9000, 500) for i in range(12)]
        self.assertIn("mail_burst", self.play(mail))
        self.assertEqual(self.play(mail[:6]), set())

    def test_loud_bots_are_seen(self) -> None:
        count, _ = botnet.job((FRESH, FRESH + 3000))
        seen, every = collections.Counter(), collections.Counter()
        for (kind, size, by), n in count.items():
            if size == "loud" and kind != "peers":  # peers: not told apart from games and file sharing
                every[kind] += n
                seen[kind] += n * (by != "missed")
        for kind in every:
            self.assertGreaterEqual(seen[kind] / every[kind], .9, f"{kind}, first case {FRESH}")


if __name__ == "__main__":
    unittest.main()
