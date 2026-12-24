import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import random
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent
AVD_DIR = REPO_ROOT / "daemon" / "karamazov-avd"
ML_DIR = REPO_ROOT / "daemon" / "karamazov-ml"
ENFORCER_DIR = REPO_ROOT / "daemon" / "karamazov-enforcer"
for p in (AVD_DIR, ML_DIR, ENFORCER_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from karamazov_enforcer import KaramazovEnforcer  # noqa: E402
from clamd_client import ClamAVClient, parse_clamd_response  # noqa: E402
from file_heuristics import MAX_HEURISTIC_BYTES, analyze_bytes  # noqa: E402
from quarantine import (  # noqa: E402
    QUARANTINE_XOR_KEY,
    QuarantineVault,
    sanitize_display_filename,
)
from scanner import (  # noqa: E402
    FilestoreWatcher,
    PipelineScanner,
    compute_structural_tlsh,
    tlsh_distance,
)
from icap_server import KaramazovICAPServer, _cdr_lite_reason, detect_reqmod_exploit  # noqa: E402
from train_karamazov_ml import (  # noqa: E402
    build_factory_default,
    load_and_verify_karamazovml,
    score_gbdt,
)

_EICAR_BYTES = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR"
    b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


def _build_synthetic_pe(section_payload: bytes, extra_imports: bytes = b"", w_exec: bool = False) -> bytes:
    """Build a valid minimal PE32 binary with a single .text section for testing."""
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
    padded_header = header.ljust(raw_ptr, b"\x00")
    return padded_header + body


class _MockClamdTCPServer:
    """Minimal loopback TCP clamd mock implementing zINSTREAM\\0 framing."""

    def __init__(self, detect_token: bytes = _EICAR_BYTES, sig_name: str = "Win.Test.EICAR_HDB-1") -> None:
        self.detect_token = detect_token
        self.sig_name = sig_name
        self.received_payloads: list[bytes] = []
        self.received_chunks: list[int] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            part = conn.recv(n - len(buf))
            if not part:
                raise EOFError("unexpected EOF")
            buf.extend(part)
        return bytes(buf)

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                cmd = bytearray()
                while len(cmd) < 32:
                    b = conn.recv(1)
                    if not b:
                        break
                    cmd.extend(b)
                    if b == b"\x00":
                        break
                if bytes(cmd) != b"zINSTREAM\x00":
                    conn.sendall(b"UNKNOWN COMMAND\x00")
                    continue
                payload = bytearray()
                while True:
                    hdr = self._recv_exact(conn, 4)
                    (chunk_len,) = struct.unpack("!I", hdr)
                    if chunk_len == 0:
                        break
                    self.received_chunks.append(chunk_len)
                    payload.extend(self._recv_exact(conn, chunk_len))
                data = bytes(payload)
                self.received_payloads.append(data)
                if self.detect_token in data:
                    conn.sendall(f"stream: {self.sig_name} FOUND\x00".encode("utf-8"))
                else:
                    conn.sendall(b"stream: OK\x00")


class TestScannerInputs(unittest.TestCase):
    def test_invalid_scan_budget_rejected_before_initializing_watcher(self) -> None:
        import scanner
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "avd.json"
            for limit in [0, -1, "unlimited", 25 * 1024 * 1024 + 1, True, 1.25]:
                cfg.write_text(json.dumps({"max_scan_bytes": limit}), encoding="utf-8")
                with patch.object(scanner, "build_scanner_from_config", side_effect=AssertionError("budget accepted")):
                    with self.assertLogs(level="ERROR"):
                        self.assertEqual(scanner.main(["--config", str(cfg), "--once"]), 1)

    def test_filename_star_is_limited_to_a_single_parameter(self) -> None:
        from icap_server import _extract_filename_and_mime
        for params, expected in [
            ("filename*=UTF-8'en'report%20file.pdf; size=7", "report file.pdf"),
            ("filename*=note.txt; description='abc'other", "note.txt"),
        ]:
            header = ("HTTP/1.1 200 OK\r\nContent-Disposition: attachment; " + params + "\r\n\r\n").encode()
            self.assertEqual(_extract_filename_and_mime(b"", header)[0], expected)


class TestActiveAVPipeline(unittest.TestCase):
    def test_01_sha256_cache_hit_and_benign_miss(self) -> None:
        malware = b"evil-dropper-payload-" + b"\x90" * 64
        mal_sha = hashlib.sha256(malware).hexdigest()
        benign = b"Hello Karamazov NGFW benign document content."

        scanner = PipelineScanner(sha256_cache={mal_sha})
        hit = scanner.scan_bytes(malware, filename="update.bin")
        self.assertTrue(hit.malicious)
        self.assertEqual(hit.stage, "sha256")
        self.assertEqual(hit.sha256, mal_sha)
        self.assertEqual(hit.score, 100)

        clean = scanner.scan_bytes(benign, filename="readme.txt", declared_mime="text/plain")
        self.assertFalse(clean.malicious)
        self.assertEqual(clean.stage, "clean")

    def test_02_tlsh_fuzzy_match_on_mutated_variant(self) -> None:
        rng = random.Random(1337)
        base_payload = bytes(rng.randrange(256) for _ in range(2048))
        mutated = bytearray(base_payload)
        for idx in range(100, 124):
            mutated[idx] ^= 0xFF
        unrelated = bytes((i * 29 + 7) & 0xFF for i in range(2048))

        base_tlsh = compute_structural_tlsh(base_payload)
        mut_tlsh = compute_structural_tlsh(bytes(mutated))
        unrel_tlsh = compute_structural_tlsh(unrelated)

        self.assertTrue(base_tlsh)
        self.assertLessEqual(tlsh_distance(base_tlsh, mut_tlsh), 35)
        self.assertGreater(tlsh_distance(base_tlsh, unrel_tlsh), 35)

        scanner = PipelineScanner(tlsh_cache={base_tlsh: "Trojan.Polymorphic.Gen"})
        verdict = scanner.scan_bytes(bytes(mutated), filename="mutated.bin")
        self.assertTrue(verdict.malicious)
        self.assertEqual(verdict.stage, "tlsh")
        self.assertEqual(verdict.signature, "Trojan.Polymorphic.Gen")

        clean_verdict = scanner.scan_bytes(unrelated, filename="unrelated.bin")
        self.assertFalse(clean_verdict.malicious)

    def test_03_pe_high_entropy_imports_and_karamazovml_gbdt_fusion(self) -> None:
        rng = random.Random(99)
        packed_bytes = bytes(rng.randrange(256) for _ in range(8192))
        imports = b"\x00VirtualAllocEx\x00WriteProcessMemory\x00CreateRemoteThread\x00"
        mal_pe = _build_synthetic_pe(packed_bytes, extra_imports=imports, w_exec=True)

        benign_text = (b"Karamazov benign helper binary string table.\n" * 120)
        benign_pe = _build_synthetic_pe(benign_text, extra_imports=b"\x00printf\x00exit\x00", w_exec=False)

        with tempfile.TemporaryDirectory() as tmpdir:
            model_path = Path(tmpdir) / "factory-default.karamazovml"
            build_factory_default(model_path)
            model = load_and_verify_karamazovml(model_path)

            rep_mal = analyze_bytes(mal_pe, filename="svchost.exe")
            self.assertEqual(rep_mal.detected_type, "pe")
            self.assertGreater(rep_mal.max_section_entropy, 7.2)
            self.assertIn("high_section_entropy", rep_mal.reasons)
            self.assertTrue(any(r.startswith("suspicious_pe_imports") for r in rep_mal.reasons))

            rep_ben = analyze_bytes(benign_pe, filename="hello.exe")
            self.assertEqual(rep_ben.detected_type, "pe")
            self.assertLess(rep_ben.max_section_entropy, 6.0)

            fused_mal_features = list(rep_mal.features_16)
            fused_mal_features[15] = 0.60
            gbdt_mal = score_gbdt(model, fused_mal_features)
            gbdt_ben = score_gbdt(model, rep_ben.features_16)
            self.assertGreater(gbdt_mal, 0.70)
            self.assertLess(gbdt_ben, 0.40)

            # Near-miss TLSH entry (distance > 35 so Stage 2 passes to Stage 3 fusion)
            mal_tlsh = compute_structural_tlsh(mal_pe)
            mutated_pe = bytearray(mal_pe)
            for idx in range(512, 768):
                mutated_pe[idx] ^= 0x55
            mut_tlsh = compute_structural_tlsh(bytes(mutated_pe))
            scanner = PipelineScanner(
                tlsh_cache={mut_tlsh: "Packed.Variant"},
                tlsh_threshold=0,
                ml_gbdt_scorer=lambda feats: score_gbdt(model, feats),
            )
            self.assertTrue(mal_tlsh)
            v_mal = scanner.scan_bytes(mal_pe, filename="svchost.exe")
            v_ben = scanner.scan_bytes(benign_pe, filename="hello.exe")
            self.assertTrue(v_mal.malicious)
            self.assertEqual(v_mal.stage, "heuristics")
            self.assertIn("ml_gbdt_prob", v_mal.details)
            self.assertGreater(v_mal.details["ml_gbdt_prob"], 0.70)
            self.assertFalse(v_ben.malicious)

    def test_04_office_macro_pdf_active_actions_and_mime_masquerade(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", "<Types></Types>")
            zf.writestr("word/vbaProject.bin", b"AutoOpen\x00Document_Open\x00Shell")
        macro_doc = buf.getvalue()
        rep_macro = analyze_bytes(macro_doc, filename="report.docm")
        self.assertIn("ole2_ooxml_macro", rep_macro.reasons)
        self.assertGreaterEqual(rep_macro.score, 55)

        ole2_macro = (
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
            + b"_VBA_PROJECT\x00vbaProject.bin\x00AutoOpen\x00Document_Open\x00"
        )
        rep_ole2 = analyze_bytes(ole2_macro, filename="invoice.doc")
        self.assertEqual(rep_ole2.detected_type, "ole2")
        self.assertIn("ole2_ooxml_macro", rep_ole2.reasons)
        self.assertGreaterEqual(rep_ole2.score, 75)

        weaponized_pdf = (
            b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n"
            b"2 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n%%EOF\n"
        )
        rep_pdf = analyze_bytes(weaponized_pdf, filename="statement.pdf", declared_mime="application/pdf")
        self.assertEqual(rep_pdf.detected_type, "pdf")
        self.assertFalse(rep_pdf.mime_mismatch)
        self.assertTrue(any(r.startswith("pdf_active_actions") for r in rep_pdf.reasons))
        self.assertGreaterEqual(rep_pdf.score, 50)

        benign_pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"
        rep_ben_pdf = analyze_bytes(benign_pdf, filename="manual.pdf", declared_mime="application/pdf")
        self.assertEqual(rep_ben_pdf.score, 0)
        self.assertFalse(rep_ben_pdf.mime_mismatch)

        disguised_pe = _build_synthetic_pe(b"MZ disguised payload" * 16)
        rep_masq = analyze_bytes(disguised_pe, filename="invoice.pdf", declared_mime="application/pdf")
        self.assertTrue(rep_masq.mime_mismatch)
        self.assertIn("mime_extension_masquerade", rep_masq.reasons)

    def test_05_zero_extraction_zip_gzip_bombs_and_path_traversal_defense(self) -> None:
        # 1) High-ratio ZIP bomb (> 100:1) verified in-memory without touching disk.
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("bomb.bin", b"\x00" * (2 * 1024 * 1024))
        zip_bomb_bytes = zip_buf.getvalue()
        self.assertLess(len(zip_bomb_bytes), 20000)

        rep_zip = analyze_bytes(zip_bomb_bytes, filename="archive.zip")
        self.assertTrue(rep_zip.zip_bomb)
        self.assertGreaterEqual(rep_zip.score, 90)

        # Benign normal ZIP negative test
        normal_zip_buf = io.BytesIO()
        with zipfile.ZipFile(normal_zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("notes.txt", os.urandom(512))
        rep_ok_zip = analyze_bytes(normal_zip_buf.getvalue(), filename="notes.zip")
        self.assertFalse(rep_ok_zip.zip_bomb)

        # 2) Nested ZIP depth > 3 guard
        inner = io.BytesIO()
        with zipfile.ZipFile(inner, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("leaf.txt", b"hello")
        cur_bytes = inner.getvalue()
        for lvl in range(3):
            outer = io.BytesIO()
            with zipfile.ZipFile(outer, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr(f"layer_{lvl}.zip", cur_bytes)
            cur_bytes = outer.getvalue()
        rep_nested = analyze_bytes(cur_bytes, filename="nested.zip")
        self.assertGreater(rep_nested.archive_depth, 3)
        self.assertTrue(rep_nested.zip_bomb)

        # 3) GZIP bomb bounded probe (> 100:1)
        gz_buf = io.BytesIO()
        with gzip.GzipFile(fileobj=gz_buf, mode="wb") as gf:
            gf.write(b"\x00" * (2 * 1024 * 1024))
        gz_bomb_bytes = gz_buf.getvalue()
        rep_gz = analyze_bytes(gz_bomb_bytes, filename="bomb.gz")
        self.assertTrue(rep_gz.zip_bomb)
        self.assertGreaterEqual(rep_gz.score, 90)

        # Benign GZIP negative test
        ok_gz = io.BytesIO()
        with gzip.GzipFile(fileobj=ok_gz, mode="wb") as gf:
            gf.write(b"Small benign text file content for gzip test.")
        rep_ok_gz = analyze_bytes(ok_gz.getvalue(), filename="ok.gz")
        self.assertFalse(rep_ok_gz.zip_bomb)

        # 4) Oversized guard (> 25 MiB)
        oversized = b"A" * (MAX_HEURISTIC_BYTES + 1)
        rep_over = analyze_bytes(oversized, filename="huge.bin")
        self.assertIn("exceeds_max_heuristic_bytes", rep_over.reasons)

        # 5) Path-traversal filename neutralization in quarantine
        with tempfile.TemporaryDirectory() as tmpdir:
            vault = QuarantineVault(tmpdir)
            evil_name = "../../etc/passwd\x00<script>alert(1)</script>"
            sanitized = sanitize_display_filename(evil_name)
            self.assertNotIn("..", sanitized)
            self.assertNotIn("/", sanitized)
            self.assertNotIn("\\", sanitized)
            self.assertNotIn("\x00", sanitized)
            self.assertNotIn("<", sanitized)

            meta = vault.quarantine_bytes(
                zip_bomb_bytes,
                filename=evil_name,
                reason="zip_bomb",
                stage="heuristics",
                score=95,
            )
            sha = meta["sha256"]
            disk_files = sorted(p.name for p in Path(tmpdir).iterdir())
            self.assertEqual(sorted(disk_files), sorted([f"{sha}.karamazovq", f"{sha}.json"]))
            stored_q = (Path(tmpdir) / f"{sha}.karamazovq").read_bytes()
            self.assertNotEqual(stored_q, zip_bomb_bytes)
            self.assertEqual(
                bytes(b ^ QUARANTINE_XOR_KEY for b in stored_q),
                zip_bomb_bytes,
            )

    def test_06_eicar_yara_stage4_and_clamd_zinstream_tcp_stage5(self) -> None:
        # Stage 4 YARA hit on EICAR (built-in rule + injectable YARA callback)
        yara_scanner = PipelineScanner(
            yara_scanner=lambda data: ["Custom_Test_Rule"] if b"MAGIC_CUSTOM_RULE" in data else []
        )
        v_eicar = yara_scanner.scan_bytes(_EICAR_BYTES, filename="eicar.com")
        self.assertTrue(v_eicar.malicious)
        self.assertEqual(v_eicar.stage, "yara")
        self.assertEqual(v_eicar.signature, "Karamazov_EICAR_Test_File")

        v_custom = yara_scanner.scan_bytes(b"payload MAGIC_CUSTOM_RULE bytes", filename="custom.bin")
        self.assertTrue(v_custom.malicious)
        self.assertEqual(v_custom.stage, "yara")
        self.assertEqual(v_custom.signature, "Custom_Test_Rule")

        # Stage 5 live loopback TCP mocked clamd zINSTREAM server
        clam_token = b"CLAM_MOCK_SIGNATURE_TRIGGER_9911"
        server = _MockClamdTCPServer(detect_token=clam_token, sig_name="Unix.Trojan.Mock-1")
        server.start()
        try:
            client = ClamAVClient(
                tcp_host="127.0.0.1",
                tcp_port=server.port,
                max_bytes=1024 * 1024,
                timeout=5.0,
                chunk_size=16,
            )
            scanner = PipelineScanner(clamd_client=client)

            v_clam = scanner.scan_bytes(b"header-" + clam_token + b"-trailer", filename="sample.bin")
            self.assertTrue(v_clam.malicious)
            self.assertEqual(v_clam.stage, "clamav")
            self.assertEqual(v_clam.signature, "Unix.Trojan.Mock-1")
            self.assertTrue(len(server.received_chunks) >= 2)

            v_clean = scanner.scan_bytes(b"completely benign payload buffer", filename="benign.bin")
            self.assertFalse(v_clean.malicious)
            self.assertEqual(v_clean.stage, "clean")

            # Enforce max_bytes client guard before streaming
            oversize_res = client.scan_bytes(b"X" * (1024 * 1024 + 1))
            self.assertFalse(oversize_res.clean)
            self.assertIsNotNone(oversize_res.error)
        finally:
            server.stop()

        # Parser edge cases
        self.assertTrue(parse_clamd_response(b"stream: OK\x00").clean)
        self.assertEqual(parse_clamd_response(b"stream: Win.Test.EICAR FOUND\x00").signature, "Win.Test.EICAR")
        self.assertIsNotNone(parse_clamd_response(b"stream: Size limit reached ERROR\x00").error)

    def test_07_gray_zone_vt_hash_only_lookup(self) -> None:
        # Score 55 gray-zone payload: PDF with /JavaScript + /OpenAction
        gray_pdf = (
            b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R >> endobj\n"
            b"2 0 obj << /S /JavaScript /JS (1) >> endobj\n%%EOF\n"
        )
        expected_sha = hashlib.sha256(gray_pdf).hexdigest()
        observed_args: list[object] = []

        def fake_vt_lookup(arg: str) -> dict[str, object]:
            observed_args.append(arg)
            return {"malicious": True, "positives": 18}

        scanner = PipelineScanner(vt_hash_lookup=fake_vt_lookup)
        verdict = scanner.scan_bytes(gray_pdf, filename="gray.pdf", declared_mime="application/pdf")

        self.assertEqual(len(observed_args), 1)
        passed = observed_args[0]
        self.assertIsInstance(passed, str)
        self.assertEqual(passed, expected_sha)
        self.assertEqual(len(str(passed)), 64)
        self.assertTrue(verdict.malicious)
        self.assertEqual(verdict.stage, "heuristics")

    def test_08_quarantine_permissions_validation_eviction_and_watcher_enforcer(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            vault_dir = Path(tmpdir) / "quarantine"
            spool_dir = Path(tmpdir) / "filestore" / "ab"
            spool_dir.mkdir(parents=True, exist_ok=True)

            # Cap at 250 bytes so 3 x 100-byte payloads trigger oldest eviction
            vault = QuarantineVault(vault_dir, max_vault_bytes=250)
            p1 = b"A" * 100
            p2 = b"B" * 100
            p3 = b"C" * 100
            m1 = vault.quarantine_bytes(p1, filename="one.bin", reason="test1", stage="sha256", score=100)
            m2 = vault.quarantine_bytes(p2, filename="two.bin", reason="test2", stage="sha256", score=100)
            m3 = vault.quarantine_bytes(p3, filename="three.bin", reason="test3", stage="sha256", score=100)

            items = vault.list_items()
            remaining_shas = {it["sha256"] for it in items}
            self.assertNotIn(m1["sha256"], remaining_shas)
            self.assertEqual(remaining_shas, {m2["sha256"], m3["sha256"]})

            if os.name != "nt":
                q_mode = stat.S_IMODE((vault_dir / f"{m2['sha256']}.karamazovq").stat().st_mode)
                self.assertEqual(q_mode, 0o600)

            with self.assertRaises(ValueError):
                vault.delete_item("../../etc/passwd")
            with self.assertRaises(ValueError):
                vault.delete_item("ABCD" * 16)

            self.assertTrue(vault.delete_item(m2["sha256"]))
            self.assertFalse(vault.delete_item(m2["sha256"]))
            self.assertEqual(vault.purge_all(), 1)
            self.assertEqual(vault.list_items(), [])

            # FilestoreWatcher + KaramazovEnforcer IPC integration (RFC 5737 external IP ban)
            calls: list[list[str]] = []

            def fake_runner(argv: list[str]) -> object:
                calls.append(argv)
                return type("Proc", (), {"returncode": 0, "stderr": ""})()

            enforcer = KaramazovEnforcer(cmd_runner=fake_runner)
            mal_payload = _EICAR_BYTES + b"-extra"
            mal_sha = hashlib.sha256(mal_payload).hexdigest()
            spool_file = spool_dir / mal_sha
            spool_file.write_bytes(mal_payload)
            Path(f"{spool_file}.meta").write_text(
                json.dumps({
                    "filename": "../evil.exe",
                    "mimetype": "application/octet-stream",
                    "src_ip": "172.16.20.50",
                    "dst_ip": "203.0.113.77",
                }),
                encoding="utf-8",
            )

            watcher = FilestoreWatcher(
                filestore_dir=Path(tmpdir) / "filestore",
                scanner=PipelineScanner(),
                quarantine=vault,
                enforcer_sender=enforcer.handle_command,
            )
            verdicts = watcher.scan_once()
            self.assertEqual(len(verdicts), 1)
            self.assertTrue(verdicts[0].malicious)
            self.assertFalse(spool_file.exists())
            self.assertFalse(Path(f"{spool_file}.meta").exists())
            self.assertEqual(len(vault.list_items()), 1)

            # Verify kill_state on internal src_ip and ban on external RFC 5737 dst_ip
            self.assertIn(["pfctl", "-k", "172.16.20.50"], calls)
            self.assertIn(["pfctl", "-a", "karamazov", "-t", "karamazov_ban", "-T", "add", "203.0.113.77/32"], calls)
            self.assertEqual(len(enforcer.list_bans()), 1)

    def test_09_filestore_symlink_defense_and_oversize_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            spool_dir = root / "filestore"
            spool_dir.mkdir()
            vault_dir = root / "quarantine"
            vault = QuarantineVault(vault_dir)

            outside_secret = root / "outside_secret.txt"
            outside_secret.write_bytes(_EICAR_BYTES + b"SECRET_HOST_DATA")

            watcher = FilestoreWatcher(
                filestore_dir=spool_dir,
                scanner=PipelineScanner(),
                quarantine=vault,
                max_scan_bytes=128,
            )

            # Outside-root file must never be processed or deleted
            self.assertIsNone(watcher.process_file(outside_secret))
            self.assertTrue(outside_secret.exists())

            # Symlink defense (real symlink if permitted by OS, else mock is_symlink)
            link_path = spool_dir / ("a" * 64)
            try:
                os.symlink(outside_secret, link_path)
                verdicts = watcher.scan_once()
                self.assertEqual(verdicts, [])
                self.assertFalse(link_path.exists())
                self.assertTrue(outside_secret.exists())
                self.assertEqual(vault.list_items(), [])
            except OSError:
                link_path.write_bytes(b"decoy")
                with patch.object(Path, "is_symlink", return_value=True):
                    self.assertIsNone(watcher.process_file(link_path))
                self.assertEqual(vault.list_items(), [])

            # Meta sidecar symlink rejection
            payload_ok = spool_dir / ("b" * 64)
            payload_ok.write_bytes(b"benign")
            meta_link = Path(f"{payload_ok}.meta")
            meta_link.write_text('{"filename": "real.txt"}', encoding="utf-8")
            with patch.object(
                Path,
                "is_symlink",
                autospec=True,
                side_effect=lambda p: p.name.endswith(".meta"),
            ):
                loaded = watcher._load_sidecar_meta(payload_ok, spool_dir.resolve())
                self.assertEqual(loaded, {})
            payload_ok.unlink(missing_ok=True)
            meta_link.unlink(missing_ok=True)

            # Oversize file (> max_scan_bytes) skipped cleanly and unlinked from spool
            big_file = spool_dir / ("c" * 64)
            big_file.write_bytes(b"Z" * 256)
            with patch("scanner.RECORD_WAIT_SEC", 0.0):
                verdicts = watcher.scan_once()
            self.assertEqual(len(verdicts), 1)
            self.assertFalse(verdicts[0].malicious)
            self.assertEqual(verdicts[0].stage, "skipped_oversize")
            self.assertFalse(big_file.exists())

    def test_10_overlapping_zip_bound_tlsh_prox_and_vt_exception_resilience(self) -> None:
        # 1) Overlapping-offset ZIP Central Directory amplification test
        inner_buf = io.BytesIO()
        with zipfile.ZipFile(inner_buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("inner.txt", b"hello")
        inner_bytes = inner_buf.getvalue()

        base_buf = io.BytesIO()
        with zipfile.ZipFile(base_buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("nested.zip", inner_bytes)
        raw = bytearray(base_buf.getvalue())

        eocd_off = raw.rfind(b"PK\x05\x06")
        cd_count = struct.unpack_from("<H", raw, eocd_off + 8)[0]
        cd_size, cd_offset = struct.unpack_from("<II", raw, eocd_off + 12)
        single_cd = bytes(raw[cd_offset : cd_offset + cd_size])
        self.assertEqual(cd_count, 1)

        # Duplicate the same Central Directory entry 120 times pointing to offset 0
        dup_cds = single_cd * 120
        crafted = bytes(raw[:cd_offset]) + dup_cds + struct.pack(
            "<4sHHHHIIH",
            b"PK\x05\x06",
            0,
            0,
            120,
            120,
            len(dup_cds),
            cd_offset,
            0,
        )
        t0 = time.monotonic()
        rep = analyze_bytes(crafted, filename="overlap.zip")
        elapsed = time.monotonic() - t0
        self.assertEqual(rep.detected_type, "zip")
        self.assertLess(elapsed, 1.0)

        # 2) features_16[15] alignment in PipelineScanner before ml_gbdt_scorer
        seen_features: list[list[float]] = []

        def capture_ml(feats: list[float]) -> float:
            seen_features.append(list(feats))
            return 0.1

        rng = random.Random(77)
        sample_a = bytes(rng.randrange(256) for _ in range(1024))
        sample_b = bytearray(sample_a)
        for idx in range(40, 64):
            sample_b[idx] ^= 0xAA
        h_a = compute_structural_tlsh(sample_a)
        scanner_tlsh = PipelineScanner(
            tlsh_cache={h_a: "Known.Sample"},
            tlsh_threshold=-1,
            ml_gbdt_scorer=capture_ml,
        )
        scanner_tlsh.scan_bytes(bytes(sample_b), filename="variant.bin")
        self.assertEqual(len(seen_features), 1)
        self.assertGreater(seen_features[0][15], 0.5)

        # 3) VT exception in gray zone does not abort Stages 4-5
        clam_token = b"VT_RESILIENCE_CLAM_SIG"
        gray_clam_pdf = (
            b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R >> endobj\n"
            b"2 0 obj << /S /JavaScript /JS (1) >> endobj\n% "
            + clam_token
            + b"\n%%EOF\n"
        )
        server = _MockClamdTCPServer(detect_token=clam_token, sig_name="Pdf.Exploit.Resilience")
        server.start()
        try:
            def broken_vt(_sha: str) -> dict[str, object]:
                raise RuntimeError("VT network timeout")

            client = ClamAVClient(tcp_host="127.0.0.1", tcp_port=server.port, timeout=5.0)
            scanner = PipelineScanner(vt_hash_lookup=broken_vt, clamd_client=client)
            verdict = scanner.scan_bytes(gray_clam_pdf, filename="gray.pdf", declared_mime="application/pdf")
            self.assertTrue(verdict.malicious)
            self.assertEqual(verdict.stage, "clamav")
            self.assertEqual(verdict.signature, "Pdf.Exploit.Resilience")
            self.assertIn("vt_error", verdict.details)
        finally:
            server.stop()


def _recv_until(sock: socket.socket, delim: bytes, buf: bytearray) -> bytes:
    while True:
        idx = buf.find(delim)
        if idx != -1:
            end = idx + len(delim)
            out = bytes(buf[:end])
            del buf[:end]
            return out
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("socket closed before delimiter")
        buf.extend(chunk)


def _recv_exact(sock: socket.socket, n: int, buf: bytearray) -> bytes:
    while len(buf) < n:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("socket closed before expected bytes")
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out


def _decode_chunked(sock: socket.socket, buf: bytearray) -> bytes:
    out = bytearray()
    while True:
        line = _recv_until(sock, b"\r\n", buf)[:-2]
        size_part = line.split(b";", 1)[0].strip()
        size = int(size_part, 16)
        if size == 0:
            # Consume trailing CRLF after 0-chunk
            while True:
                trailer = _recv_until(sock, b"\r\n", buf)[:-2]
                if trailer == b"":
                    break
            return bytes(out)
        out.extend(_recv_exact(sock, size, buf))
        crlf = _recv_exact(sock, 2, buf)
        assert crlf == b"\r\n"


def _parse_icap_headers(raw_hdr: bytes) -> tuple[str, dict[str, str]]:
    lines = raw_hdr.decode("latin-1").split("\r\n")
    status_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_line, headers


def _parse_encapsulated(encap_val: str) -> dict[str, int]:
    parts: dict[str, int] = {}
    for item in encap_val.split(","):
        item = item.strip()
        if "=" in item:
            k, v = item.split("=", 1)
            parts[k.strip().lower()] = int(v.strip())
    return parts


class TestKaramazovICAPServer(unittest.TestCase):
    def _start_server(self, **kwargs: object) -> tuple[KaramazovICAPServer, threading.Thread]:
        server = KaramazovICAPServer(host="127.0.0.1", port=0, **kwargs)  # type: ignore[arg-type]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        return server, t

    def _stop_server(self, server: KaramazovICAPServer, thread: threading.Thread) -> None:
        server.shutdown()
        thread.join(timeout=3.0)

    def test_11_icap_options_advertises_preview_and_allow_204(self) -> None:
        server, thread = self._start_server(scanner=PipelineScanner())
        try:
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                req = (
                    f"OPTIONS icap://127.0.0.1:{server.server_port}/karamazov ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"User-Agent: Squid-Test/6.0\r\n"
                    f"\r\n"
                ).encode("ascii")
                sock.sendall(req)
                buf = bytearray()
                raw_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, hdrs = _parse_icap_headers(raw_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 200 OK")
                self.assertEqual(hdrs.get("methods"), "REQMOD, RESPMOD")
                self.assertEqual(hdrs.get("preview"), "4096")
                self.assertEqual(hdrs.get("allow"), "204")
                self.assertEqual(hdrs.get("istag"), '"KARAMAZOV-ICAP-1.0"')
                self.assertEqual(hdrs.get("encapsulated"), "null-body=0")
        finally:
            self._stop_server(server, thread)

    def test_12_icap_reqmod_clean_and_exploit_detection(self) -> None:
        self.assertIsNone(
            detect_reqmod_exploit(
                b"GET /docs/readme.txt HTTP/1.1\r\nHost: example.com\r\n\r\n",
                b"",
            )
        )
        self.assertIsNotNone(
            detect_reqmod_exploit(
                b"GET /?q=1 HTTP/1.1\r\nX-Api-Version: ${jndi:ldap://203.0.113.5/a}\r\n\r\n",
                b"",
            )
        )
        self.assertIsNotNone(
            detect_reqmod_exploit(
                b"POST /xml HTTP/1.1\r\nHost: example.com\r\n\r\n",
                b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
            )
        )
        self.assertIsNotNone(
            detect_reqmod_exploit(
                b"GET /fetch?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n\r\n",
                b"",
            )
        )
        self.assertIsNotNone(
            detect_reqmod_exploit(
                b"POST /run HTTP/1.1\r\n\r\n",
                b"cmd=ping; cat /etc/passwd",
            )
        )
        self.assertIsNotNone(
            detect_reqmod_exploit(
                b"GET /../../../../etc/passwd HTTP/1.1\r\n\r\n",
                b"",
            )
        )

        server, thread = self._start_server(scanner=PipelineScanner())
        try:
            # 1) Clean GET -> 204 No Content
            clean_http = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                icap_req = (
                    f"REQMOD icap://127.0.0.1:{server.server_port}/reqmod ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"Allow: 204\r\n"
                    f"Encapsulated: req-hdr=0, null-body={len(clean_http)}\r\n"
                    f"\r\n"
                ).encode("ascii") + clean_http
                sock.sendall(icap_req)
                buf = bytearray()
                raw_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, hdrs = _parse_icap_headers(raw_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 204 No Content")
                self.assertEqual(hdrs.get("encapsulated"), "null-body=0")

            # 2) JNDI + UNION SELECT -> 200 OK wrapping HTTP 403 with exact Encapsulated offset
            for attack_http in (
                b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: ${jndi:ldap://203.0.113.5/a}\r\n\r\n",
                b"GET /search?id=1%20UNION%20SELECT%201,2,3 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ):
                with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                    icap_req = (
                        f"REQMOD icap://127.0.0.1:{server.server_port}/reqmod ICAP/1.0\r\n"
                        f"Host: 127.0.0.1:{server.server_port}\r\n"
                        f"Allow: 204\r\n"
                        f"Encapsulated: req-hdr=0, null-body={len(attack_http)}\r\n"
                        f"\r\n"
                    ).encode("ascii") + attack_http
                    sock.sendall(icap_req)
                    buf = bytearray()
                    raw_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                    status, hdrs = _parse_icap_headers(raw_hdr[:-4])
                    self.assertEqual(status, "ICAP/1.0 200 OK")
                    encap = _parse_encapsulated(hdrs["encapsulated"])
                    self.assertEqual(encap["res-hdr"], 0)
                    body_offset = encap["res-body"]
                    http_hdr = _recv_exact(sock, body_offset, buf)
                    self.assertEqual(len(http_hdr), body_offset)
                    self.assertTrue(http_hdr.startswith(b"HTTP/1.1 403 Forbidden\r\n"))
                    self.assertTrue(http_hdr.endswith(b"\r\n\r\n"))
                    body_html = _decode_chunked(sock, buf)
                    self.assertIn(b"403", body_html)
                    self.assertIn(f"Content-Length: {len(body_html)}".encode("ascii"), http_hdr)
        finally:
            self._stop_server(server, thread)

    def test_13_icap_respmod_preview_ieof_never_sends_100_continue(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            vault = QuarantineVault(tmpdir)
            enforcer_calls: list[dict[str, object]] = []
            server, thread = self._start_server(
                scanner=PipelineScanner(),
                quarantine=vault,
                enforcer_sender=lambda msg: enforcer_calls.append(msg),
            )
            try:
                req_hdr = b"GET /files/sample.txt HTTP/1.1\r\nHost: example.com\r\n\r\n"
                res_hdr = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/plain\r\n"
                    b'Content-Disposition: attachment; filename="sample.txt"\r\n'
                    b"\r\n"
                )
                encap_res_hdr = len(req_hdr)
                encap_res_body = len(req_hdr) + len(res_hdr)

                # Case A: small clean payload ending with 0; ieof -> 204 No Content and NEVER 100 Continue
                clean_body = b"Small benign file delivered within preview."
                with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                    wire = (
                        f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                        f"Host: 127.0.0.1:{server.server_port}\r\n"
                        f"Allow: 204\r\n"
                        f"Preview: 4096\r\n"
                        f"Encapsulated: req-hdr=0, res-hdr={encap_res_hdr}, res-body={encap_res_body}\r\n"
                        f"\r\n"
                    ).encode("ascii") + req_hdr + res_hdr + (
                        f"{len(clean_body):x}\r\n".encode("ascii") + clean_body + b"\r\n0; ieof\r\n\r\n"
                    )
                    sock.sendall(wire)
                    sock.shutdown(socket.SHUT_WR)
                    raw_resp = bytearray()
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        raw_resp.extend(chunk)
                    self.assertNotIn(b"100 Continue", raw_resp)
                    self.assertTrue(bytes(raw_resp).startswith(b"ICAP/1.0 204 No Content\r\n"))

                # Case B: small EICAR payload ending with 0; ieof -> 200 OK + 403 and NEVER 100 Continue
                with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                    wire = (
                        f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                        f"Host: 127.0.0.1:{server.server_port}\r\n"
                        f"Allow: 204\r\n"
                        f"Preview: 4096\r\n"
                        f"X-Client-IP: 172.16.20.55\r\n"
                        f"Encapsulated: req-hdr=0, res-hdr={encap_res_hdr}, res-body={encap_res_body}\r\n"
                        f"\r\n"
                    ).encode("ascii") + req_hdr + res_hdr + (
                        f"{len(_EICAR_BYTES):x}\r\n".encode("ascii") + _EICAR_BYTES + b"\r\n0; ieof\r\n\r\n"
                    )
                    sock.sendall(wire)
                    sock.shutdown(socket.SHUT_WR)
                    raw_resp = bytearray()
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        raw_resp.extend(chunk)
                    self.assertNotIn(b"100 Continue", raw_resp)
                    sep = bytes(raw_resp).find(b"\r\n\r\n")
                    self.assertNotEqual(sep, -1)
                    status, hdrs = _parse_icap_headers(bytes(raw_resp[:sep]))
                    self.assertEqual(status, "ICAP/1.0 200 OK")
                    encap = _parse_encapsulated(hdrs["encapsulated"])
                    self.assertEqual(encap["res-hdr"], 0)
                    body_start = encap["res-body"]
                    after_icap = bytes(raw_resp[sep + 4 :])
                    http_hdr = after_icap[:body_start]
                    self.assertEqual(len(http_hdr), body_start)
                    self.assertTrue(http_hdr.startswith(b"HTTP/1.1 403 Forbidden\r\n"))
                    self.assertTrue(http_hdr.endswith(b"\r\n\r\n"))
                    chunk_buf = bytearray(after_icap[body_start:])
                    idx_line = chunk_buf.find(b"\r\n")
                    clen = int(bytes(chunk_buf[:idx_line]), 16)
                    html_body = bytes(chunk_buf[idx_line + 2 : idx_line + 2 + clen])
                    self.assertIn(b"Karamazov_EICAR_Test_File", html_body)

                self.assertEqual(len(vault.list_items()), 1)
                self.assertIn({"action": "kill_state", "ip": "172.16.20.55"}, enforcer_calls)
            finally:
                self._stop_server(server, thread)

    def test_pages_with_scripts_are_not_disguised_programs(self) -> None:
        scanner = PipelineScanner()
        page = b"<!doctype html><html><head><title>x</title><script src=/a.js></script></head><body>text</body></html>"
        sample = b"<!doctype html><p>In PHP you write <?php echo 1; ?></p>"

        def refused(data: bytes, name: str, mime: str) -> str | None:
            return _cdr_lite_reason(scanner.scan_bytes(data, filename=name, declared_mime=mime))

        for name in ("", "index.html", "File:cat.jpg", "notes.txt"):
            for mime in ("text/html", "Text/HTML; charset=utf-8", "text/plain"):
                self.assertIsNone(refused(page, name, mime), (name, mime))
                self.assertIsNone(refused(sample, name, mime), (name, mime))
        self.assertIsNotNone(refused(page, "cat.jpg", "image/jpeg"))
        self.assertIsNotNone(refused(page, "cat.jpg", ""))
        self.assertIsNotNone(refused(b"MZ" + bytes(58) + b"\x40\0\0\0PE\0\0" + bytes(400), "", "text/html"))

    def test_documents_and_libraries_that_run_nothing_are_not_refused(self) -> None:
        scanner = PipelineScanner()

        def refused(data: bytes, name: str, mime: str) -> str | None:
            return _cdr_lite_reason(scanner.scan_bytes(data, filename=name, declared_mime=mime))

        def pdf(entries: bytes) -> bytes:
            return b"%PDF-1.7\n1 0 obj<<" + entries + b">>endobj\n%%EOF"

        for entries in (b"/Type/Catalog/OpenAction[3 0 R/Fit]", b"/Type/Catalog/OpenAction 5 0 R", b"/Names<</EmbeddedFiles 7 0 R>>/Type/EmbeddedFile",
                        b"/AcroForm 4 0 R/AA<</F 6 0 R>>/S/JavaScript/JS(AFNumber_Format\\(2\\);)"):
            self.assertIsNone(refused(pdf(entries), "a.pdf", "application/pdf"), entries)
        for entries in (b"/OpenAction 2 0 R/S/JavaScript/JS(app.alert)", b"/S/J#61vaScript/JS(app.alert)", b"/AcroForm 4 0 R/S/Launch/F(a.exe)", b"/S/L#61unch/F(a.exe)"):
            self.assertIsNotNone(refused(pdf(entries), "a.pdf", "application/pdf"), entries)
        self.assertIsNone(refused(b"var x = window.ActiveXObject ? new ActiveXObject('Microsoft.XMLHTTP') : 0;", "a.js", "text/javascript"))
        self.assertIsNotNone(refused(b"$b = [Convert]::FromBase64String($a)\nInvoke-Expression $c", "a.ps1", "text/plain"))

    def test_14_icap_respmod_preview_without_ieof_100_continue_cdr_lite_and_xss_escape(self) -> None:
        docm_buf = io.BytesIO()
        with zipfile.ZipFile(docm_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("[Content_Types].xml", "<Types></Types>")
            zf.writestr("word/vbaProject.bin", b"AutoOpen\x00Document_Open\x00Shell")
        docm_bytes = docm_buf.getvalue()

        server, thread = self._start_server(
            scanner=PipelineScanner(),
            cdr_lite_block=True,
        )
        try:
            req_hdr = b"GET /download/report.docm HTTP/1.1\r\nHost: example.com\r\n\r\n"

            # Case A: Clean multi-chunk with Preview: 16 (no ieof) -> 100 Continue -> 204 No Content
            clean_payload = b"0123456789ABCDEF" + b"clean-continuation-part1-" + b"clean-continuation-part2"
            res_hdr_clean = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                head = (
                    f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"Allow: 204\r\n"
                    f"Preview: 16\r\n"
                    f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr_clean)}\r\n"
                    f"\r\n"
                ).encode("ascii") + req_hdr + res_hdr_clean + (
                    f"{16:x}\r\n".encode("ascii") + clean_payload[:16] + b"\r\n0\r\n\r\n"
                )
                sock.sendall(head)
                cont = _recv_until(sock, b"\r\n\r\n", buf)
                self.assertEqual(cont, b"ICAP/1.0 100 Continue\r\n\r\n")

                p1 = clean_payload[16:36]
                p2 = clean_payload[36:]
                sock.sendall(
                    f"{len(p1):x}\r\n".encode("ascii") + p1 + b"\r\n"
                    + f"{len(p2):x}\r\n".encode("ascii") + p2 + b"\r\n"
                    + b"0\r\n\r\n"
                )
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, _hdrs = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 204 No Content")

            # Case B: EICAR split across Preview: 16 (no ieof) -> 100 Continue -> 200 OK (403)
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                head = (
                    f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"Allow: 204\r\n"
                    f"Preview: 16\r\n"
                    f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr_clean)}\r\n"
                    f"\r\n"
                ).encode("ascii") + req_hdr + res_hdr_clean + (
                    f"{16:x}\r\n".encode("ascii") + _EICAR_BYTES[:16] + b"\r\n0\r\n\r\n"
                )
                sock.sendall(head)
                cont = _recv_until(sock, b"\r\n\r\n", buf)
                self.assertEqual(cont, b"ICAP/1.0 100 Continue\r\n\r\n")

                rem = _EICAR_BYTES[16:]
                sock.sendall(f"{len(rem):x}\r\n".encode("ascii") + rem + b"\r\n0\r\n\r\n")
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, hdrs = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 200 OK")
                encap = _parse_encapsulated(hdrs["encapsulated"])
                http_hdr = _recv_exact(sock, encap["res-body"], buf)
                self.assertTrue(http_hdr.startswith(b"HTTP/1.1 403 Forbidden\r\n"))
                html_body = _decode_chunked(sock, buf)
                self.assertIn(b"Karamazov_EICAR_Test_File", html_body)

            # Case C: CDR-Lite macro Office payload + XSS filename escaped in HTML
            xss_res_hdr = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/vnd.ms-word.document.macroEnabled.12\r\n"
                b'Content-Disposition: attachment; filename="<script>alert(1)</script>.docm"\r\n'
                b"\r\n"
            )
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                head = (
                    f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"Allow: 204\r\n"
                    f"Preview: 16\r\n"
                    f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(xss_res_hdr)}\r\n"
                    f"\r\n"
                ).encode("ascii") + req_hdr + xss_res_hdr + (
                    f"{16:x}\r\n".encode("ascii") + docm_bytes[:16] + b"\r\n0\r\n\r\n"
                )
                sock.sendall(head)
                cont = _recv_until(sock, b"\r\n\r\n", buf)
                self.assertEqual(cont, b"ICAP/1.0 100 Continue\r\n\r\n")

                rem = docm_bytes[16:]
                sock.sendall(f"{len(rem):x}\r\n".encode("ascii") + rem + b"\r\n0\r\n\r\n")
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, hdrs = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 200 OK")
                encap = _parse_encapsulated(hdrs["encapsulated"])
                http_hdr = _recv_exact(sock, encap["res-body"], buf)
                self.assertEqual(len(http_hdr), encap["res-body"])
                self.assertTrue(http_hdr.startswith(b"HTTP/1.1 403 Forbidden\r\n"))
                html_body = _decode_chunked(sock, buf)
                self.assertNotIn(b"<script>", html_body)
                self.assertIn(b"&lt;script&gt;alert(1)&lt;/script&gt;.docm", html_body)
                self.assertIn(b"CDR-Lite", html_body)

            # Case D: Clean RESPMOD without Allow: 204 -> 200 OK re-emitting original headers+body
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                orig_body = b"Plain clean response without Allow 204."
                wire = (
                    f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr_clean)}\r\n"
                    f"\r\n"
                ).encode("ascii") + req_hdr + res_hdr_clean + (
                    f"{len(orig_body):x}\r\n".encode("ascii") + orig_body + b"\r\n0\r\n\r\n"
                )
                sock.sendall(wire)
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, hdrs = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 200 OK")
                encap = _parse_encapsulated(hdrs["encapsulated"])
                self.assertEqual(encap["res-hdr"], 0)
                self.assertEqual(encap["res-body"], len(res_hdr_clean))
                echoed_hdr = _recv_exact(sock, encap["res-body"], buf)
                self.assertEqual(echoed_hdr, res_hdr_clean)
                echoed_body = _decode_chunked(sock, buf)
                self.assertEqual(echoed_body, orig_body)
        finally:
            self._stop_server(server, thread)

    def test_15_icap_respmod_oversize_gets_a_page_without_oom(self) -> None:
        server, thread = self._start_server(
            scanner=PipelineScanner(),
            max_body_bytes=1024,
        )
        try:
            req_hdr = b"GET /big.bin HTTP/1.1\r\nHost: example.com\r\n\r\n"
            res_hdr = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n"
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                # Advertise a 4096-byte chunk (> 1024 max_body_bytes) without needing to allocate gigabytes
                wire = (
                    f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"Allow: 204\r\n"
                    f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr)}\r\n"
                    f"\r\n"
                ).encode("ascii") + req_hdr + res_hdr + b"1000\r\n"
                sock.sendall(wire)
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, _hdrs = _parse_icap_headers(resp_hdr[:-4])
                # A page, not an ICAP error: after ten of those Squid stops asking the scanner.
                self.assertEqual(status, "ICAP/1.0 200 OK")
                self.assertTrue(_recv_until(sock, b"\r\n\r\n", buf).startswith(b"HTTP/1.1 403 "))

            # Verify server remains responsive after the refusal
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                sock.sendall(
                    f"OPTIONS icap://127.0.0.1:{server.server_port}/karamazov ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n\r\n".encode("ascii")
                )
                buf = bytearray()
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, _hdrs = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 200 OK")
        finally:
            self._stop_server(server, thread)

    def test_16_icap_reqmod_without_allow_204_and_preview_with_body(self) -> None:
        server, thread = self._start_server(scanner=PipelineScanner())
        try:
            clean_http = b"GET /plain.txt HTTP/1.1\r\nHost: example.com\r\n\r\n"
            # 1) REQMOD without Allow: 204 -> 200 OK echo (never 204)
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                wire = (
                    f"REQMOD icap://127.0.0.1:{server.server_port}/reqmod ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"Encapsulated: req-hdr=0, null-body={len(clean_http)}\r\n"
                    f"\r\n"
                ).encode("ascii") + clean_http
                sock.sendall(wire)
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, hdrs = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 200 OK")
                encap = _parse_encapsulated(hdrs["encapsulated"])
                self.assertEqual(encap["req-hdr"], 0)
                self.assertEqual(encap["null-body"], len(clean_http))
                echoed_hdr = _recv_exact(sock, len(clean_http), buf)
                self.assertEqual(echoed_hdr, clean_http)

            # 2) REQMOD with Preview: 4096 + 0; ieof -> no 100 Continue, clean -> 204
            post_hdr = b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\n\r\n"
            post_body = b"name=karamazov1"
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                wire = (
                    f"REQMOD icap://127.0.0.1:{server.server_port}/reqmod ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"Allow: 204\r\n"
                    f"Preview: 4096\r\n"
                    f"Encapsulated: req-hdr=0, req-body={len(post_hdr)}\r\n"
                    f"\r\n"
                ).encode("ascii") + post_hdr + (
                    f"{len(post_body):x}\r\n".encode("ascii") + post_body + b"\r\n0; ieof\r\n\r\n"
                )
                sock.sendall(wire)
                sock.shutdown(socket.SHUT_WR)
                raw_resp = bytearray()
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw_resp.extend(chunk)
                self.assertNotIn(b"100 Continue", raw_resp)
                self.assertTrue(bytes(raw_resp).startswith(b"ICAP/1.0 204 No Content\r\n"))

            # 3) REQMOD with Preview: 8 without ieof -> 100 Continue -> exploit in body -> 403
            exploit_body = b"payload=1&cmd=; cat /etc/passwd"
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                head = (
                    f"REQMOD icap://127.0.0.1:{server.server_port}/reqmod ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"Allow: 204\r\n"
                    f"Preview: 8\r\n"
                    f"Encapsulated: req-hdr=0, req-body={len(post_hdr)}\r\n"
                    f"\r\n"
                ).encode("ascii") + post_hdr + (
                    f"{8:x}\r\n".encode("ascii") + exploit_body[:8] + b"\r\n0\r\n\r\n"
                )
                sock.sendall(head)
                cont = _recv_until(sock, b"\r\n\r\n", buf)
                self.assertEqual(cont, b"ICAP/1.0 100 Continue\r\n\r\n")
                rem = exploit_body[8:]
                sock.sendall(f"{len(rem):x}\r\n".encode("ascii") + rem + b"\r\n0\r\n\r\n")
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, hdrs = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 200 OK")
                encap = _parse_encapsulated(hdrs["encapsulated"])
                http_hdr = _recv_exact(sock, encap["res-body"], buf)
                self.assertTrue(http_hdr.startswith(b"HTTP/1.1 403 Forbidden\r\n"))
                html_body = _decode_chunked(sock, buf)
                self.assertIn(b"reqmod_cmd_injection", html_body)
        finally:
            self._stop_server(server, thread)

    def test_17_icap_malformed_framing_chunk_hex_trailers_and_extensions(self) -> None:
        server, thread = self._start_server(scanner=PipelineScanner())
        try:
            req_hdr = b"GET /test.txt HTTP/1.1\r\nHost: example.com\r\n\r\n"
            res_hdr = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"

            # 1) Missing terminal Encapsulated section (bare req-hdr=0) -> 400 Bad Request
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                sock.sendall(
                    (
                        f"REQMOD icap://127.0.0.1:{server.server_port}/reqmod ICAP/1.0\r\n"
                        f"Host: 127.0.0.1:{server.server_port}\r\n"
                        f"Encapsulated: req-hdr=0\r\n"
                        f"\r\n"
                    ).encode("ascii") + req_hdr
                )
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, _ = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 400 Bad Request")

            # 2) Malformed chunk hex ("0x10", "+10", "1_0") -> 400 Bad Request
            for bad_hex in (b"0x10\r\n", b"+10\r\n", b"1_0\r\n"):
                with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                    buf = bytearray()
                    sock.sendall(
                        (
                            f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                            f"Host: 127.0.0.1:{server.server_port}\r\n"
                            f"Allow: 204\r\n"
                            f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr)}\r\n"
                            f"\r\n"
                        ).encode("ascii") + req_hdr + res_hdr + bad_hex
                    )
                    resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                    status, _ = _parse_icap_headers(resp_hdr[:-4])
                    self.assertEqual(status, "ICAP/1.0 400 Bad Request")

            # 3) Excessive chunk trailers (> 16 lines) -> 400 Bad Request
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                trailers = "".join(f"X-T{i}: val\r\n" for i in range(20)).encode("ascii")
                sock.sendall(
                    (
                        f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                        f"Host: 127.0.0.1:{server.server_port}\r\n"
                        f"Allow: 204\r\n"
                        f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr)}\r\n"
                        f"\r\n"
                    ).encode("ascii") + req_hdr + res_hdr + b"5\r\nhello\r\n0\r\n" + trailers + b"\r\n"
                )
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, _ = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 400 Bad Request")

            # 4) Non-zero chunk with extension ("5;ext=1") -> accepted cleanly (204)
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                sock.sendall(
                    (
                        f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                        f"Host: 127.0.0.1:{server.server_port}\r\n"
                        f"Allow: 204\r\n"
                        f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr)}\r\n"
                        f"\r\n"
                    ).encode("ascii") + req_hdr + res_hdr + b"5;ext=1\r\nhello\r\n0\r\n\r\n"
                )
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, _ = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 204 No Content")
        finally:
            self._stop_server(server, thread)

    def test_18_icap_slowloris_request_and_conn_deadlines_and_fast_shutdown(self) -> None:
        # 1) Short request_deadline enforces timeout well under long idle_timeout
        server, thread = self._start_server(
            scanner=PipelineScanner(),
            idle_timeout=5.0,
            request_deadline=0.15,
            conn_deadline=1.0,
        )
        try:
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=3.0) as sock:
                t0 = time.monotonic()
                sock.sendall(b"OPTIONS icap://127.0.0.1/karamazov ICAP/1.0\r\nHost: ")
                data = sock.recv(1024)
                elapsed = time.monotonic() - t0
                self.assertEqual(data, b"")
                self.assertLess(elapsed, 1.5)
        finally:
            self._stop_server(server, thread)

        # 2) Short conn_deadline closes idle keep-alive socket + fast shutdown
        server2, thread2 = self._start_server(
            scanner=PipelineScanner(),
            idle_timeout=5.0,
            request_deadline=5.0,
            conn_deadline=0.2,
        )
        try:
            with socket.create_connection(("127.0.0.1", server2.server_port), timeout=3.0) as sock:
                buf = bytearray()
                sock.sendall(
                    f"OPTIONS icap://127.0.0.1:{server2.server_port}/karamazov ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server2.server_port}\r\n\r\n".encode("ascii")
                )
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, _ = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 200 OK")
                t0 = time.monotonic()
                eof_data = sock.recv(1024)
                elapsed = time.monotonic() - t0
                self.assertEqual(eof_data, b"")
                self.assertLess(elapsed, 1.5)
        finally:
            self._stop_server(server2, thread2)

        # 3) shutdown() tears down idle client sockets immediately
        server3, thread3 = self._start_server(
            scanner=PipelineScanner(),
            idle_timeout=10.0,
            request_deadline=10.0,
            conn_deadline=10.0,
        )
        idle_sock = socket.create_connection(("127.0.0.1", server3.server_port), timeout=3.0)
        try:
            idle_sock.sendall(
                f"OPTIONS icap://127.0.0.1:{server3.server_port}/karamazov ICAP/1.0\r\n"
                f"Host: 127.0.0.1:{server3.server_port}\r\n\r\n".encode("ascii")
            )
            buf = bytearray()
            _recv_until(idle_sock, b"\r\n\r\n", buf)
            t0 = time.monotonic()
            self._stop_server(server3, thread3)
            self.assertLess(time.monotonic() - t0, 1.5)
        finally:
            idle_sock.close()

    def test_19_icap_client_ip_zone_id_rejected_and_quarantine_oserror_fail_closed(self) -> None:
        class _FailingVault:
            def quarantine_bytes(self, *_args: object, **_kwargs: object) -> dict[str, object]:
                raise OSError("disk full")

        enforcer_calls: list[dict[str, object]] = []
        server, thread = self._start_server(
            scanner=PipelineScanner(),
            quarantine=_FailingVault(),  # type: ignore[arg-type]
            enforcer_sender=lambda msg: enforcer_calls.append(msg),
        )
        try:
            req_hdr = b"GET /eicar.com HTTP/1.1\r\nHost: example.com\r\n\r\n"
            res_hdr = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n"

            # 1) IPv6 zone ID (fe80::1%eth0) and garbage IP are rejected; quarantine OSError still blocks with 403
            for bad_ip in ("fe80::1%eth0", "not-an-ip"):
                with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                    buf = bytearray()
                    wire = (
                        f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                        f"Host: 127.0.0.1:{server.server_port}\r\n"
                        f"Allow: 204\r\n"
                        f"X-Client-IP: {bad_ip}\r\n"
                        f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr)}\r\n"
                        f"\r\n"
                    ).encode("ascii") + req_hdr + res_hdr + (
                        f"{len(_EICAR_BYTES):x}\r\n".encode("ascii") + _EICAR_BYTES + b"\r\n0\r\n\r\n"
                    )
                    sock.sendall(wire)
                    resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                    status, hdrs = _parse_icap_headers(resp_hdr[:-4])
                    self.assertEqual(status, "ICAP/1.0 200 OK")
                    encap = _parse_encapsulated(hdrs["encapsulated"])
                    http_hdr = _recv_exact(sock, encap["res-body"], buf)
                    self.assertTrue(http_hdr.startswith(b"HTTP/1.1 403 Forbidden\r\n"))
                    _decode_chunked(sock, buf)

            self.assertEqual(enforcer_calls, [])

            # 2) Valid IPv6 is normalized and forwarded to enforcer
            with socket.create_connection(("127.0.0.1", server.server_port), timeout=5.0) as sock:
                buf = bytearray()
                wire = (
                    f"RESPMOD icap://127.0.0.1:{server.server_port}/respmod ICAP/1.0\r\n"
                    f"Host: 127.0.0.1:{server.server_port}\r\n"
                    f"Allow: 204\r\n"
                    f"X-Client-IP: 2001:0db8:0000:0000::1\r\n"
                    f"Encapsulated: req-hdr=0, res-hdr={len(req_hdr)}, res-body={len(req_hdr) + len(res_hdr)}\r\n"
                    f"\r\n"
                ).encode("ascii") + req_hdr + res_hdr + (
                    f"{len(_EICAR_BYTES):x}\r\n".encode("ascii") + _EICAR_BYTES + b"\r\n0\r\n\r\n"
                )
                sock.sendall(wire)
                resp_hdr = _recv_until(sock, b"\r\n\r\n", buf)
                status, hdrs = _parse_icap_headers(resp_hdr[:-4])
                self.assertEqual(status, "ICAP/1.0 200 OK")
                encap = _parse_encapsulated(hdrs["encapsulated"])
                _recv_exact(sock, encap["res-body"], buf)
                _decode_chunked(sock, buf)

            self.assertEqual(enforcer_calls, [{"action": "kill_state", "ip": "2001:db8::1"}])
        finally:
            self._stop_server(server, thread)


if __name__ == "__main__":
    unittest.main()
