# Rust migration: release notes (unreleased, branch `feat/rust-migration`)

Nothing here is released, merged or deployed. These notes describe what the branch contains so a
maintainer can decide what to review first. `PROGRESS.md` in this folder holds the evidence and the
list of what was not verified.

## What is new

- A Rust workspace in `rust/` with two crates. `karamazov-ml` has no dependencies and forbids
  `unsafe`. `karamazov-ffi` is the only crate with `unsafe` and exposes a C ABI (version 1) as a
  shared and a static library.
- A Rust reader and scorer for `.karamazovml` v1 files. It applies the same checks as the C and
  Python loaders and returns the same scores on 1002 golden vectors (0 ulps difference against
  Python, and against the C scorer on Windows).
- Streaming anomaly detectors for 16-feature flow vectors: Adaptive, Online, Discretized and
  Streaming Isolation Forest. Adaptive is the intended primary detector. Each one has a fixed
  memory bound.
- Flow feature extraction, Count-Min and HyperLogLog sketches, EWMA and Page-Hinkley drift tests,
  and an admin feedback model that moves the alert cutoff within fixed bounds.
- A hardware profile, four memory tiers and a load controller that reduces ML work before it can
  slow packet forwarding.
- An opt-in Python bridge, `daemon/karamazov-ml/rust_backend.py`, used by
  `load_karamazovml_iforest_scorer`.

## What did not change

- The default backend is still Python. `KARAMAZOV_ML_BACKEND=rust` (or `auto`) affects only
  `detectors.load_karamazovml_iforest_scorer`, which the daemon does not call yet: it scores through
  `live_model.py`, so the variable changes nothing in a running daemon. If the library is missing,
  has a different ABI version or rejects the model, the Python scorer is used and a warning is logged.
- The Python loader always verifies the model file first, whichever backend scores it.
- No daemon, enforcer, plugin or package was rewritten. The C scorer remains in place.
- Model files, configuration, modes and packaging are unchanged.

## Known limits

- The detectors were compared on synthetic flows with one seed. The result does not say which one
  is best on real traffic, and the detectors are compact designs, not ports of the published code.
- No SIMD kernel exists. The CPU probe runs, but the scalar path is always selected.
- Nothing was run on OPNsense or OpenWrt, and no musl build was executed. CI runs the golden-vector tests under
  QEMU on glibc builds for aarch64, armv7, powerpc, mips and mipsel, and on Rust 1.70. Forwarding latency is
  unmeasured.

## Upgrade notes

None. A system that ignores the new environment variable behaves as before.
