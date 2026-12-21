"""Optional ctypes bridge to the Rust scorer (karamazov_ml_rs).

Python stays the default backend. The bridge is used only when KARAMAZOV_ML_BACKEND is "rust" or
"auto" and the shared library loads, matches ABI version 1 and accepts the model. Any failure
returns None so the caller keeps the Python scorer; nothing here can stop detection.
"""

from __future__ import annotations

import ctypes
import logging
import math
import os
from pathlib import Path
import sys
from typing import Sequence

ABI_VERSION = 1
NUM_FEATURES = 16
ENV_BACKEND = "KARAMAZOV_ML_BACKEND"
ENV_LIB = "KARAMAZOV_ML_RS_LIB"

_log = logging.getLogger("karamazov.ml.rust")
_REPO_RUST_TARGET = Path(__file__).resolve().parents[2] / "rust" / "target"


def _library_names() -> list[str]:
    if sys.platform.startswith("win"):
        return ["karamazov_ml_rs.dll"]
    if sys.platform == "darwin":
        return ["libkaramazov_ml_rs.dylib"]
    return ["libkaramazov_ml_rs.so"]


def _candidate_paths() -> list[Path]:
    explicit = os.environ.get(ENV_LIB)
    if explicit:
        # A relative name would be resolved against the working directory or the loader search path.
        return [Path(explicit)] if Path(explicit).is_absolute() else []
    here = Path(__file__).resolve().parent
    dirs = [here, here / "lib", Path("/usr/lib"), Path("/usr/local/lib"),
            _REPO_RUST_TARGET / "release"]
    return [d / n for d in dirs for n in _library_names()]


def _trusted(p: Path) -> bool:
    """On POSIX, refuse a library that a group or other user can write, or that a stranger owns."""
    if sys.platform.startswith("win"):
        return True
    st = p.stat()
    return not st.st_mode & 0o022 and st.st_uid in (0, os.geteuid())


_lib_cache: tuple[bool, ctypes.CDLL | None] = (False, None)


def load_library(path: str | os.PathLike[str] | None = None) -> ctypes.CDLL | None:
    """Return the loaded library, or None when it is absent or incompatible."""
    global _lib_cache
    if path is None and _lib_cache[0]:
        return _lib_cache[1]
    paths = [Path(path)] if path else _candidate_paths()
    lib = None
    for p in paths:
        if not p.is_file():
            continue
        if path is None and not _trusted(p):
            _log.warning("ignoring %s: writable by others or owned by another user", p)
            continue
        try:
            cand = ctypes.CDLL(str(p))
            cand.karamazov_rs_abi_version.restype = ctypes.c_uint32
            if cand.karamazov_rs_abi_version() != ABI_VERSION:
                _log.warning("ignoring %s: ABI version mismatch", p)
                continue
            cand.karamazov_rs_model_load_file.restype = ctypes.c_void_p
            cand.karamazov_rs_model_load_file.argtypes = [ctypes.c_char_p]
            cand.karamazov_rs_model_free.restype = None
            cand.karamazov_rs_model_free.argtypes = [ctypes.c_void_p]
            for fn in (cand.karamazov_rs_score_iforest, cand.karamazov_rs_score_gbdt):
                fn.restype = ctypes.c_float
                fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_float)]
            lib = cand
            break
        except (OSError, AttributeError) as exc:
            _log.warning("ignoring %s: %s", p, exc)
    if path is None:
        _lib_cache = (True, lib)
    return lib


class RustModel:
    """A verified model held by the Rust library. Scores match the Python scorer."""

    def __init__(self, lib: ctypes.CDLL, handle: int) -> None:
        self._lib = lib
        self._handle: int | None = handle

    @classmethod
    def from_file(cls, model_path: str | os.PathLike[str],
                  lib: ctypes.CDLL | None = None) -> RustModel | None:
        lib = lib or load_library()
        if lib is None:
            return None
        handle = lib.karamazov_rs_model_load_file(os.fsencode(str(model_path)))
        return cls(lib, handle) if handle else None

    def _vec(self, features: Sequence[float]):
        if len(features) != NUM_FEATURES:
            raise ValueError(f"expected {NUM_FEATURES} features, got {len(features)}")
        # Python floats beyond float32 range would become inf; the library maps non-finite to 0.
        vals = [float(v) if math.isfinite(v) else 0.0 for v in features]
        return (ctypes.c_float * NUM_FEATURES)(*vals)

    def _score(self, fn, features: Sequence[float]) -> float:
        if self._handle is None:
            raise RuntimeError("model is closed")
        out = fn(self._handle, self._vec(features))
        if out < 0.0:
            raise RuntimeError("Rust scorer rejected its arguments")
        return float(out)

    def score_iforest(self, features: Sequence[float]) -> float:
        return self._score(self._lib.karamazov_rs_score_iforest, features)

    def score_gbdt(self, features: Sequence[float]) -> float:
        return self._score(self._lib.karamazov_rs_score_gbdt, features)

    def close(self) -> None:
        if self._handle is not None:
            self._lib.karamazov_rs_model_free(self._handle)
            self._handle = None

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # interpreter shutdown
            pass


def requested_backend() -> str:
    value = os.environ.get(ENV_BACKEND, "python").strip().lower()
    return value if value in ("python", "rust", "auto") else "python"
