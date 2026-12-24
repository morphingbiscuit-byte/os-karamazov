import hashlib
import math
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
KARAMAZOV_ML_DIR = REPO_ROOT / "daemon" / "karamazov-ml"
if str(KARAMAZOV_ML_DIR) not in sys.path:
    sys.path.insert(0, str(KARAMAZOV_ML_DIR))

from model_manager import ModelManager  # noqa: E402
from train_karamazov_ml import (  # noqa: E402
    build_factory_default,
    export_karamazovml,
    fit_iforest,
    load_and_verify_karamazovml,
    score_iforest,
)


class TestKaramazovML(unittest.TestCase):
    def setUp(self) -> None:
        self.benign_flow = [
            0.14, 0.16, 0.40, 0.44, 0.24, 0.56, 0.08, 0.08,
            0.05, 0.04, 0.04, 0.30, 0.03, 0.05, 0.00, 0.02,
        ]
        # Zero-day exfil / C2 / DGA anomaly vector
        self.anomalous_flow = [
            0.94, 0.96, 0.88, 0.97, 0.96, 0.03, 0.82, 0.78,
            0.92, 0.88, 0.85, 0.94, 0.86, 0.91, 1.00, 0.95,
        ]

    def test_float32_training_and_inference_boundaries(self) -> None:
        # Midpoint ties round up to the right value unless the split is adjusted.
        lo, hi = 1 + 2**-23, 1 + 2**-22
        rows = [[lo] * 16] * 4 + [[hi] * 16] * 4
        forest = {"c_norm": 1.0, "trees": [[[0, 1, 2, 0, lo, 0.0],
                                             [-1, -1, -1, 0, 0.0, 2.0],
                                             [-1, -1, -1, 0, 0.0, 0.0]]]}
        with tempfile.TemporaryDirectory() as tmp:
            path = export_karamazovml(forest, Path(tmp) / "boundary.karamazovml")
            model = load_and_verify_karamazovml(path)
            self.assertLess(score_iforest(model, rows[0]), 0.5)
            self.assertGreater(score_iforest(model, rows[-1]), 0.5)
            for value in (lo + 2**-26, 1e100, 10**400):
                self.assertEqual(score_iforest(model, [value] * 16), score_iforest(model, rows[0]))

    def test_training_and_canary_require_valid_samples(self) -> None:
        with self.assertRaises(ValueError):
            fit_iforest([[1e100] * 16], num_trees=1)
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ModelManager(tmp)
            with self.assertRaises(ValueError):
                mgr.promote_candidate(mgr.active_path, [[math.nan] * 16], [self.anomalous_flow])
            with self.assertRaises(ValueError):
                mgr.promote_candidate(mgr.active_path, [self.benign_flow], [])
            self.assertFalse(mgr.previous_path.exists())

    def test_negative_path_length_rejected_before_publish_and_on_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "active.karamazovml"
            leaf = [-1, -1, -1, 0, 0.0, 1.0]
            forest = {"c_norm": 1.0, "trees": [[leaf]]}
            export_karamazovml(forest, path)
            original = path.read_bytes()
            raw = bytearray(original)
            struct.pack_into("<f", raw, 80 + 12, -1e30)
            raw[48:80] = hashlib.sha256(raw[:48] + raw[80:]).digest()
            candidate = Path(tmp) / "invalid.karamazovml"
            candidate.write_bytes(raw)
            with self.assertRaises(ValueError):
                load_and_verify_karamazovml(candidate)
            leaf[-1] = -1e30
            with self.assertRaises(ValueError):
                export_karamazovml(forest, path)
            self.assertEqual(path.read_bytes(), original)

    def test_promotion_uses_canary_bytes_and_restart_recovers_previous(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ModelManager(tmp)
            original = mgr.active_path.read_bytes()
            candidate = Path(tmp) / "candidate.karamazovml"
            export_karamazovml(fit_iforest([self.benign_flow] * 64, num_trees=2), candidate)
            verified = candidate.read_bytes()

            class SwappingSamples(list):
                def __iter__(self):
                    candidate.write_bytes(original)
                    return super().__iter__()

            mgr.promote_candidate(candidate, SwappingSamples([self.benign_flow]), [self.anomalous_flow])
            self.assertEqual(mgr.active_path.read_bytes(), verified)
            mgr.previous_path.write_bytes(verified)
            mgr.active_path.write_bytes(b"truncated")
            self.assertEqual(ModelManager(tmp).active_path.read_bytes(), verified)
            mgr.active_path.write_bytes(b"truncated")
            mgr.previous_path.write_bytes(b"truncated")
            self.assertEqual(ModelManager(tmp).active_path.read_bytes(), original)

    def test_recovery_distinguishes_read_and_write_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ModelManager(tmp)
            original = mgr.active_path.read_bytes()
            mgr.previous_path.write_bytes(original)
            mgr.active_path.write_bytes(b"broken")
            real_open = Path.open

            def blocked(path, *args, **kwargs):
                if path in (mgr.previous_path, mgr.active_path):
                    raise PermissionError("unreadable model")
                return real_open(path, *args, **kwargs)

            with patch.object(Path, "open", blocked):
                recovered = ModelManager(tmp)
                self.assertEqual(recovered.rollback("factory-default")["target_used"], "factory-default")
            self.assertEqual(mgr.active_path.read_bytes(), original)
            with patch("model_manager._atomic_write_bytes", side_effect=OSError("write failed")) as writer:
                with self.assertRaises(OSError):
                    mgr.rollback("previous")
                self.assertEqual(writer.call_count, 1)

    def test_cli_verification_reports_failure_without_traceback(self) -> None:
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "bad.karamazovml"
            broken.write_bytes(b"incomplete")
            proc = subprocess.run([sys.executable, "-B", str(KARAMAZOV_ML_DIR / "train_karamazov_ml.py"),
                                   "--verify", str(broken)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Model verification failed", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_factory_default_build_verify_and_scores(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            model_path = Path(tmp) / "factory-default.karamazovml"
            built = build_factory_default(model_path)
            self.assertEqual(built, model_path)
            self.assertTrue(model_path.is_file())

            model = load_and_verify_karamazovml(model_path)
            self.assertEqual(model["header"]["num_features"], 16)
            self.assertEqual(model["header"]["iforest_max_nodes"], 511)

            if_benign = score_iforest(model, self.benign_flow)
            if_anom = score_iforest(model, self.anomalous_flow)
            self.assertLess(if_benign, 0.30, f"Expected benign iForest < 0.30, got {if_benign}")
            self.assertGreater(if_anom, 0.75, f"Expected anomalous iForest > 0.75, got {if_anom}")

            # Non-finite input sanitization must produce valid bounded scores.
            dirty = list(self.benign_flow)
            dirty[0] = math.nan
            dirty[4] = math.inf
            s_dirty_if = score_iforest(model, dirty)
            self.assertTrue(0.0 <= s_dirty_if <= 1.0)

    def test_a_model_of_an_older_release_is_still_read(self) -> None:
        # Up to 2.6.0 the trees of a file model followed those of the flow model.
        with tempfile.TemporaryDirectory() as tmp:
            path = build_factory_default(Path(tmp) / "new.karamazovml")
            raw = bytearray(path.read_bytes())
            split = struct.pack("<hhhHff", 15, 1, 2, 0, 0.28, 0.0)
            raw += (split + raw[-62 * 16:]) * 23
            struct.pack_into("<I", raw, 24, 24)
            struct.pack_into("<Q", raw, 40, len(raw) - 80)
            raw[48:80] = hashlib.sha256(raw[:48] + raw[80:]).digest()
            old = Path(tmp) / "old.karamazovml"
            old.write_bytes(raw)
            self.assertEqual(load_and_verify_karamazovml(old)["iforest_trees"], load_and_verify_karamazovml(path)["iforest_trees"])

    def test_tampered_karamazovml_rejected_by_loader_and_manager(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ModelManager(tmp)
            active_before = mgr.active_path.read_bytes()
            active_sha_before = hashlib.sha256(active_before).hexdigest()

            candidate = Path(tmp) / "candidate.karamazovml"
            build_factory_default(candidate)

            # Flip 1 byte in payload -> ValueError and active.karamazovml untouched.
            raw = bytearray(candidate.read_bytes())
            raw[80 + 16] ^= 0x01
            tampered_payload = Path(tmp) / "tampered-payload.karamazovml"
            tampered_payload.write_bytes(bytes(raw))

            with self.assertRaises(ValueError):
                load_and_verify_karamazovml(tampered_payload)

            with self.assertRaises(ValueError):
                mgr.promote_candidate(
                    tampered_payload,
                    [self.benign_flow] * 5,
                    [self.anomalous_flow] * 5,
                )

            self.assertEqual(
                hashlib.sha256(mgr.active_path.read_bytes()).hexdigest(),
                active_sha_before,
            )

            # Flip 1 byte in header -> ValueError.
            raw_hdr = bytearray(candidate.read_bytes())
            raw_hdr[8] ^= 0x01
            tampered_hdr = Path(tmp) / "tampered-header.karamazovml"
            tampered_hdr.write_bytes(bytes(raw_hdr))
            with self.assertRaises(ValueError):
                load_and_verify_karamazovml(tampered_hdr)

    def test_shadow_canary_rejects_broken_candidate_and_promotes_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ModelManager(tmp)
            active_before = mgr.active_path.read_bytes()

            benign_shadow = [self.benign_flow for _ in range(25)]
            anomalous_shadow = [self.anomalous_flow for _ in range(25)]

            # 1) A model that learned the attack as normal, and 2) one that finds nothing, both fail the gate.
            leaf = [-1, -1, -1, 0, 0.0, 8.0]
            for name, forest in (
                ("poisoned", fit_iforest(anomalous_shadow * 3, num_trees=8, seed=7)),
                ("blind", {"c_norm": 1.0, "trees": [[leaf]]}),
            ):
                bad_path = Path(tmp) / f"{name}.karamazovml"
                export_karamazovml(forest, bad_path)
                with self.assertRaises(ValueError):
                    mgr.promote_candidate(bad_path, benign_shadow, anomalous_shadow)
                self.assertEqual(mgr.active_path.read_bytes(), active_before)
                self.assertFalse(mgr.previous_path.exists())

            # 3) A valid candidate passes, and the active model becomes the previous one.
            good_path = Path(tmp) / "good-candidate.karamazovml"
            export_karamazovml(fit_iforest([self.benign_flow for _ in range(64)], num_trees=8, seed=7), good_path)

            res = mgr.promote_candidate(good_path, benign_shadow, anomalous_shadow)
            self.assertTrue(res["promoted"])
            self.assertLess(res["benign_fp_rate"], 0.05)
            self.assertGreaterEqual(res["malicious_recall"], 0.80)
            self.assertEqual(mgr.active_path.read_bytes(), good_path.read_bytes())
            self.assertEqual(mgr.previous_path.read_bytes(), active_before)

    def test_fp_spike_triggers_auto_rollback_and_factory_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ModelManager(
                tmp,
                fp_baseline_rate=2.0,
                fp_spike_mult=3.0,
                fp_hard_cap_per_min=50,
                protected_zones=("SERVERS", "DMZ"),
            )
            factory_bytes = mgr.factory_default_path.read_bytes()

            # Promote a distinct valid candidate so previous != active != factory-default.
            good_if = fit_iforest([self.benign_flow for _ in range(64)], num_trees=12, seed=11)
            cand_path = Path(tmp) / "cand-v2.karamazovml"
            export_karamazovml(good_if, cand_path)
            mgr.promote_candidate(
                cand_path,
                [self.benign_flow] * 10,
                [self.anomalous_flow] * 10,
            )
            self.assertEqual(mgr.active_path.read_bytes(), cand_path.read_bytes())
            self.assertEqual(mgr.previous_path.read_bytes(), factory_bytes)

            # Promote a third model so previous.karamazovml == cand-v2 (distinct from factory-default).
            good_if3 = fit_iforest([self.benign_flow for _ in range(64)], num_trees=16, seed=22)
            cand3_path = Path(tmp) / "cand-v3.karamazovml"
            export_karamazovml(good_if3, cand3_path)
            mgr.promote_candidate(
                cand3_path,
                [self.benign_flow] * 10,
                [self.anomalous_flow] * 10,
            )
            self.assertEqual(mgr.previous_path.read_bytes(), cand_path.read_bytes())

            # Normal window on SERVERS -> no rollback.
            ok_ev = mgr.record_window_metrics("SERVERS", alerts_per_min=10.0, confirmed_fp_rate=2.5)
            self.assertFalse(ok_ev["rollback_triggered"])

            # A zone outside the chosen protected set does not trip the breaker.
            lab_ev = mgr.record_window_metrics("LAB", alerts_per_min=80.0, confirmed_fp_rate=12.0)
            self.assertFalse(lab_ev["rollback_triggered"])

            # Hard cap breach (> 50/min) on SERVERS -> auto-rollback active -> previous (< 1s).
            rb1 = mgr.record_window_metrics("SERVERS", alerts_per_min=55.0, confirmed_fp_rate=2.0)
            self.assertTrue(rb1["rollback_triggered"])
            self.assertEqual(rb1["target_used"], "previous")
            self.assertLess(rb1["duration_ms"], 1000.0)
            self.assertEqual(mgr.active_path.read_bytes(), cand_path.read_bytes())

            # Corrupt previous.karamazovml and trigger > 3x baseline FP spike on DMZ -> falls back to factory-default.
            prev_raw = bytearray(mgr.previous_path.read_bytes())
            prev_raw[100] ^= 0xFF
            mgr.previous_path.write_bytes(bytes(prev_raw))

            rb2 = mgr.record_window_metrics("DMZ", alerts_per_min=12.0, confirmed_fp_rate=7.5)
            self.assertTrue(rb2["rollback_triggered"])
            self.assertEqual(rb2["target_used"], "factory-default")
            self.assertLess(rb2["duration_ms"], 1000.0)
            self.assertEqual(mgr.active_path.read_bytes(), factory_bytes)

            # Remove previous.karamazovml completely and trigger manual rollback -> factory-default.
            mgr.previous_path.unlink()
            rb3 = mgr.rollback("previous")
            self.assertTrue(rb3["rolled_back"])
            self.assertEqual(rb3["target_used"], "factory-default")
            self.assertEqual(mgr.active_path.read_bytes(), factory_bytes)


class TestRollbackZonesDefaultToAll(unittest.TestCase):
    def test_every_zone_is_protected_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ModelManager(tmp, fp_hard_cap_per_min=50)
            self.assertIsNone(mgr.protected_zones)
            ev = mgr.record_window_metrics("HOME", alerts_per_min=80.0, confirmed_fp_rate=1.0)
            self.assertTrue(ev["rollback_triggered"])


if __name__ == "__main__":
    unittest.main()
