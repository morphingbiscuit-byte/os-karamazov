import hashlib
import math
from pathlib import Path
import random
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
    fit_gbdt,
    fit_iforest,
    load_and_verify_karamazovml,
    score_gbdt,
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
        self.benign_file = [
            0.44, 0.41, 0.02, 0.00, 0.00, 0.04, 0.37, 0.00,
            0.00, 0.00, 0.04, 0.08, 0.06, 0.00, 0.08, 0.03,
        ]
        # Packed executable with suspicious injection APIs + W^X sections
        self.malicious_file = [
            0.95, 0.91, 0.88, 0.80, 0.95, 0.40, 0.87, 0.00,
            0.00, 0.10, 0.15, 0.00, 0.00, 0.90, 0.85, 0.82,
        ]

    def test_float32_training_and_inference_boundaries(self) -> None:
        # Midpoint ties round up to the right value unless the split is adjusted.
        lo, hi = 1 + 2**-23, 1 + 2**-22
        rows = [[lo] * 16] * 4 + [[hi] * 16] * 4
        gb = fit_gbdt(rows, [0] * 4 + [1] * 4, num_trees=1)
        forest = {"c_norm": 1.0, "trees": [[[0, 1, 2, 0, lo, 0.0],
                                             [-1, -1, -1, 0, 0.0, 2.0],
                                             [-1, -1, -1, 0, 0.0, 0.0]]]}
        with tempfile.TemporaryDirectory() as tmp:
            path = export_karamazovml(forest, gb, Path(tmp) / "boundary.karamazovml")
            model = load_and_verify_karamazovml(path)
            self.assertLess(score_gbdt(model, rows[0]), 0.5)
            self.assertGreater(score_gbdt(model, rows[-1]), 0.5)
            for score in (score_gbdt, score_iforest):
                for value in (lo + 2**-26, 1e100, 10**400):
                    self.assertEqual(score(model, [value] * 16), score(model, rows[0]))

    def test_training_and_canary_require_valid_samples(self) -> None:
        with self.assertRaises(ValueError):
            fit_iforest([[1e100] * 16], num_trees=1)
        with self.assertRaises(ValueError):
            fit_gbdt([self.benign_file], [2])
        with self.assertRaises(ValueError):
            fit_gbdt([self.benign_file], [0], learning_rate=math.nan)
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ModelManager(tmp)
            with self.assertRaises(ValueError):
                mgr.promote_candidate(mgr.active_path, [[math.nan] * 16], [self.malicious_file])
            with self.assertRaises(ValueError):
                mgr.promote_candidate(mgr.active_path, [self.benign_file], [self.malicious_file],
                                      iforest_benign_vectors=[self.benign_flow])
            self.assertFalse(mgr.previous_path.exists())

    def test_negative_path_length_rejected_before_publish_and_on_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "active.karamazovml"
            leaf = [-1, -1, -1, 0, 0.0, 1.0]
            forest = {"c_norm": 1.0, "trees": [[leaf]]}
            gb = {"base_score": 0.0, "trees": [[[-1, -1, -1, 0, 0.0, -1.0]]]}
            export_karamazovml(forest, gb, path)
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
                export_karamazovml(forest, gb, path)
            self.assertEqual(path.read_bytes(), original)

    def test_promotion_uses_canary_bytes_and_restart_recovers_previous(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = ModelManager(tmp)
            original = mgr.active_path.read_bytes()
            candidate = Path(tmp) / "candidate.karamazovml"
            forest = fit_iforest([self.benign_flow], num_trees=2)
            gb = fit_gbdt([self.benign_file] * 5 + [self.malicious_file] * 5, [0] * 5 + [1] * 5)
            export_karamazovml(forest, gb, candidate)
            verified = candidate.read_bytes()

            class SwappingSamples(list):
                def __iter__(self):
                    candidate.write_bytes(original)
                    return super().__iter__()

            mgr.promote_candidate(candidate, SwappingSamples([self.benign_file]), [self.malicious_file])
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
            self.assertEqual(model["header"]["gbdt_max_nodes"], 63)

            if_benign = score_iforest(model, self.benign_flow)
            if_anom = score_iforest(model, self.anomalous_flow)
            self.assertLess(if_benign, 0.30, f"Expected benign iForest < 0.30, got {if_benign}")
            self.assertGreater(if_anom, 0.75, f"Expected anomalous iForest > 0.75, got {if_anom}")

            gb_benign = score_gbdt(model, self.benign_file)
            gb_mal = score_gbdt(model, self.malicious_file)
            self.assertLess(gb_benign, 0.30, f"Expected benign GBDT < 0.30, got {gb_benign}")
            self.assertGreater(gb_mal, 0.75, f"Expected malicious GBDT > 0.75, got {gb_mal}")

            # Non-finite input sanitization must produce valid bounded scores.
            dirty = list(self.benign_flow)
            dirty[0] = math.nan
            dirty[4] = math.inf
            s_dirty_if = score_iforest(model, dirty)
            s_dirty_gb = score_gbdt(model, dirty)
            self.assertTrue(0.0 <= s_dirty_if <= 1.0)
            self.assertTrue(0.0 <= s_dirty_gb <= 1.0)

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
                    [self.benign_file] * 5,
                    [self.malicious_file] * 5,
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

            rng = random.Random(99)
            benign_shadow = [self.benign_file for _ in range(25)]
            malicious_shadow = [self.malicious_file for _ in range(25)]

            # 1) Inverted/poisoned GBDT (labels flipped) must fail shadow-canary.
            poison_vecs = benign_shadow + malicious_shadow
            poison_labels = [1] * len(benign_shadow) + [0] * len(malicious_shadow)
            good_if = fit_iforest([self.benign_flow for _ in range(64)], num_trees=8, seed=7)
            bad_gb = fit_gbdt(poison_vecs, poison_labels, num_trees=8, max_depth=3)
            bad_path = Path(tmp) / "poisoned.karamazovml"
            export_karamazovml(good_if, bad_gb, bad_path)

            with self.assertRaises(ValueError):
                mgr.promote_candidate(bad_path, benign_shadow, malicious_shadow)
            self.assertEqual(mgr.active_path.read_bytes(), active_before)
            self.assertFalse(mgr.previous_path.exists())

            # 2) All-benign degenerate GBDT (0% malicious recall) must also be rejected.
            zero_recall_gb = fit_gbdt(
                benign_shadow + [[0.45] * 16 for _ in range(25)],
                [0] * 50,
                num_trees=4,
                max_depth=2,
            )
            zero_recall_path = Path(tmp) / "zero-recall.karamazovml"
            export_karamazovml(good_if, zero_recall_gb, zero_recall_path)
            with self.assertRaises(ValueError):
                mgr.promote_candidate(zero_recall_path, benign_shadow, malicious_shadow)
            self.assertEqual(mgr.active_path.read_bytes(), active_before)

            # 3) Valid retrained candidate passes shadow-canary and backs up active -> previous.
            valid_vecs = []
            valid_labels = []
            for _ in range(60):
                valid_vecs.append(
                    [min(1.0, max(0.0, v + rng.gauss(0.0, 0.03))) for v in self.benign_file]
                )
                valid_labels.append(0)
                valid_vecs.append(
                    [min(1.0, max(0.0, v + rng.gauss(0.0, 0.03))) for v in self.malicious_file]
                )
                valid_labels.append(1)

            good_gb = fit_gbdt(valid_vecs, valid_labels, num_trees=16, max_depth=4)
            good_path = Path(tmp) / "good-candidate.karamazovml"
            export_karamazovml(good_if, good_gb, good_path)

            res = mgr.promote_candidate(good_path, benign_shadow, malicious_shadow)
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
            good_gb = fit_gbdt(
                [self.benign_file] * 30 + [self.malicious_file] * 30,
                [0] * 30 + [1] * 30,
                num_trees=12,
                max_depth=3,
            )
            cand_path = Path(tmp) / "cand-v2.karamazovml"
            export_karamazovml(good_if, good_gb, cand_path)
            mgr.promote_candidate(
                cand_path,
                [self.benign_file] * 10,
                [self.malicious_file] * 10,
            )
            self.assertEqual(mgr.active_path.read_bytes(), cand_path.read_bytes())
            self.assertEqual(mgr.previous_path.read_bytes(), factory_bytes)

            # Promote a third model so previous.karamazovml == cand-v2 (distinct from factory-default).
            good_if3 = fit_iforest([self.benign_flow for _ in range(64)], num_trees=16, seed=22)
            cand3_path = Path(tmp) / "cand-v3.karamazovml"
            export_karamazovml(good_if3, good_gb, cand3_path)
            mgr.promote_candidate(
                cand3_path,
                [self.benign_file] * 10,
                [self.malicious_file] * 10,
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
