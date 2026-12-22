# Release notes: Rust migration and adaptive model

`PROGRESS.md` in this folder holds the evidence and the list of what was not verified.

## After 1.3.0 (not released yet)

- New: a model that learns how each device on the network behaves and alerts when a device departs from its
  own past. It keeps learning, stays silent for the first 24 hours and then aims for about two alerts a day.
  Its findings never block or ban.
- It is on after the upgrade. To turn it off, clear "Watch every device for unusual behaviour" in the
  settings (OPNsense), or set `ml_adaptive` to `0` in `/etc/config/karamazov` or the same switch in LuCI
  (OpenWrt).
- The OPNsense Setup check and the LuCI overview have a new "Device behaviour" line.
- Fixed: an event with an absurdly large timestamp could stop the beacon check with an overflow error.
- The behaviour engine handles each event faster. In a development test on 28,885 simulated events the time
  per event fell from 789 to 76 microseconds with identical findings.
- Tested on simulated traffic only. It has not run on a real network or on an appliance.

## New in 1.3.0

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

## What did not change in 1.3.0

- The default backend is still Python. `KARAMAZOV_ML_BACKEND=rust` (or `auto`) affects only
  `detectors.load_karamazovml_iforest_scorer`, which the daemon does not call yet: it scores through
  `live_model.py`, so the variable changes nothing in a running daemon. If the library is missing,
  has a different ABI version or rejects the model, the Python scorer is used and a warning is logged.
- The Python loader always verifies the model file first, whichever backend scores it.
- No daemon, enforcer, plugin or package was rewritten. The C scorer remains in place.
- Model files, configuration, modes and packaging are unchanged.

## Known limits of the Rust code

- The detectors were compared on synthetic flows with one seed. The result does not say which one
  is best on real traffic, and the detectors are compact designs, not ports of the published code.
- No SIMD kernel exists. The CPU probe runs, but the scalar path is always selected.
- Nothing was run on OPNsense or OpenWrt, and no musl build was executed. CI runs the golden-vector tests under
  QEMU on glibc builds for aarch64, armv7, powerpc, mips and mipsel, and on Rust 1.70. Forwarding latency is
  unmeasured.

## Upgrade notes

1.3.0 needs no action: a system that ignores the new environment variable behaves as before. After the next
release, expect a few extra alerts from the device model in its first days.
