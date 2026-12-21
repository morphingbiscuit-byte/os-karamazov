"""The Rust scorer bridge: opt-in, falls back to Python, and matches the Python scorer.

The library is built with `cargo build --release -p karamazov-ffi` under rust/. When it is not
built, the fallback assertions still run; the score comparison runs only when it is present.
"""

import os
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent
for p in (REPO_ROOT / "daemon" / "karamazov-heuristics", REPO_ROOT / "daemon" / "karamazov-ml"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import rust_backend  # noqa: E402
from detectors import load_karamazovml_iforest_scorer  # noqa: E402
from train_karamazov_ml import load_and_verify_karamazovml, score_iforest  # noqa: E402

GOLDEN = REPO_ROOT / "rust" / "crates" / "karamazov-ml" / "tests" / "golden"
MISSING = str(REPO_ROOT / "does-not-exist" / "karamazov_ml_rs.dll")


def _f32(bits: str) -> float:
    return struct.unpack("<f", struct.pack("<I", int(bits, 16)))[0]


def _golden_vectors(model_file: str) -> list[tuple[list[float], float]]:
    out: list[tuple[list[float], float]] = []
    current = None
    for line in (GOLDEN / "golden.txt").read_text().splitlines():
        parts = line.split()
        if parts and parts[0] == "model":
            current = parts[1]
        elif parts and parts[0] == "vec" and current == model_file:
            out.append(([_f32(b) for b in parts[1:17]], _f32(parts[17])))
    return out


class TestRustBackend(unittest.TestCase):
    def setUp(self) -> None:
        rust_backend._lib_cache = (False, None)

    def tearDown(self) -> None:
        rust_backend._lib_cache = (False, None)

    def test_default_backend_is_python(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(rust_backend.ENV_BACKEND, None)
            self.assertEqual(rust_backend.requested_backend(), "python")
        with patch.dict(os.environ, {rust_backend.ENV_BACKEND: "nonsense"}):
            self.assertEqual(rust_backend.requested_backend(), "python")
        with patch.dict(os.environ, {rust_backend.ENV_BACKEND: " Rust "}):
            self.assertEqual(rust_backend.requested_backend(), "rust")

    def test_missing_library_returns_none_and_scorer_falls_back(self) -> None:
        self.assertIsNone(rust_backend.load_library(MISSING))
        model_path = str(GOLDEN / "factory.karamazovml")
        python_model = load_and_verify_karamazovml(model_path)
        vec, _ = _golden_vectors("factory.karamazovml")[0]
        with patch.dict(os.environ, {rust_backend.ENV_BACKEND: "rust", rust_backend.ENV_LIB: MISSING}):
            scorer = load_karamazovml_iforest_scorer(model_path)
            self.assertEqual(scorer(vec), score_iforest(python_model, vec))

    def test_bad_model_is_rejected_before_any_backend_is_used(self) -> None:
        bad = REPO_ROOT / "tests" / "test_rust_backend.py"
        with patch.dict(os.environ, {rust_backend.ENV_BACKEND: "rust"}):
            with self.assertRaises(Exception):
                load_karamazovml_iforest_scorer(str(bad))

    def test_rust_scores_match_python_when_the_library_is_built(self) -> None:
        lib = rust_backend.load_library()
        if lib is None:
            self.assertIsNone(rust_backend.RustModel.from_file(GOLDEN / "factory.karamazovml"))
            return
        for name in ("factory.karamazovml", "single.karamazovml", "max.karamazovml"):
            rust = rust_backend.RustModel.from_file(GOLDEN / name, lib)
            self.assertIsNotNone(rust, name)
            python_model = load_and_verify_karamazovml(str(GOLDEN / name))
            vectors = _golden_vectors(name)
            self.assertGreater(len(vectors), 100)
            for vec, expected in vectors:
                got = rust.score_iforest(vec)
                self.assertAlmostEqual(got, expected, delta=1e-6)
                self.assertAlmostEqual(got, score_iforest(python_model, vec), delta=1e-5)
            with self.assertRaises(ValueError):
                rust.score_iforest(vectors[0][0][:15])
            rust.close()
            with self.assertRaises(RuntimeError):
                rust.score_iforest(vectors[0][0])

    def test_loader_returns_the_rust_scorer_when_the_library_is_built(self) -> None:
        if rust_backend.load_library() is None:
            self.assertIsNone(rust_backend.RustModel.from_file(GOLDEN / "factory.karamazovml"))
            return
        with patch.dict(os.environ, {rust_backend.ENV_BACKEND: "rust"}):
            scorer = load_karamazovml_iforest_scorer(str(GOLDEN / "factory.karamazovml"))
        self.assertEqual(scorer.__name__, "rust_scorer")

    def test_rust_rejects_a_corrupt_model_when_the_library_is_built(self) -> None:
        lib = rust_backend.load_library()
        if lib is None:
            return
        data = bytearray((GOLDEN / "factory.karamazovml").read_bytes())
        data[100] ^= 0xFF
        tmp = REPO_ROOT / "tests" / "_corrupt_rust_model.tmp"
        try:
            tmp.write_bytes(bytes(data))
            self.assertIsNone(rust_backend.RustModel.from_file(tmp, lib))
        finally:
            tmp.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
