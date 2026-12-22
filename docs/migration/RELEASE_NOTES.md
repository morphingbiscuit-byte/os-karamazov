# Release notes

`PROGRESS.md` in this folder holds the evidence and the list of what was not verified.

## New in 1.5.0

- The behaviour rules now learn what each device normally talks to and judge only what is new. In 1.4.0 they
  raised about 29,700 findings a day on a simulated network of 20 devices with ordinary traffic. The rules and
  the model together now raise 1 to 2 notices on an ordinary simulated day.
- Findings about one device are put together into one incident. Repeats raise a counter instead of adding rows.
- **Changed: Enforce mode blocks less.** An automatic block needs two different kinds of evidence about the same
  address within a day, one of them a threat list, an exact virus match or a severe Suricata alert. Exceptions:
  a domain on your own list, and an outside address that touches a decoy. Addresses in use for more than a day
  are exempt. A high score that did not block shows the reason.
- Suricata alerts of severity 1, antivirus verdicts and high packet inspection risk join the incident. A single
  bad file no longer blocks the server it came from while the behaviour engine runs; the connection is still cut
  and the file quarantined.
- The False alarm button silences one check for one device and one destination, and can be taken back. It is new
  in LuCI and as `karamazov false-alarm` on OpenWrt.
- Fixed on OpenWrt: a changed mode, zone, threshold or protected network now takes effect when the settings are
  saved. Before, the running services kept the old settings until they were restarted by hand.
- New checks: an address that is called again and again and never answers, long contact on a port nothing else
  uses, new remote-administration targets, and connection floods.
- The device model aims for one alert a day instead of two. The isolation forest is skipped while the device model
  is on and self-learning is off, because it reported none of 78 simulated attacks.

How it was tested, and what is not known:

| Check | Result |
|---|---|
| Simulated attacks, seeds 41 to 44, not used for tuning | 52 of 52 reported; the model alone reported 48 |
| Slower and quieter versions of the attacks, seeds 51 to 54 | 46 of 52 reported |
| Ordinary simulated day, seeds 41 to 44 | 1.2 notices a day on average; 1.7 on seeds 41 to 43 after a last change to the model |
| Changed internet provider (simulated) | 2.8 to 3.0 notices on the first day |
| CTU-13 capture 44, a real recording: 2.4 million connections, 67 hours, one infected computer | Infected computer reported after 31 hours; nothing qualified for a block, against 325,226 findings with a blocking score in 1.4.0; one notice on day 1, about 140 on day 2 |
| Five IoT-23 connection logs, each shorter than the learning day | The infected device is in the start-up incident in all three infected captures; nothing qualified for a block |

- The number of notices on a real home or office network is not known. The CTU-13 recording is a university
  network with public addresses, peer-to-peer programs and constant scans.
- The simulated attacks and the rules were written by the same people.
- No attack in these tests met the bar for an automatic block. Without threat lists, file scanning or Suricata,
  expect alerts, not blocks.
- A device infected before or during the first day is learned as normal. Read the start-up incident.
- Not tested on a physical router or an OPNsense appliance.

Upgrade: nothing to do. The rules learn for 24 hours after the upgrade. The findings database gains three columns
and keeps its content.

## New in 1.4.0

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

1.3.0 needs no action: a system that ignores the new environment variable behaves as before. After the upgrade
to 1.4.0, expect a few extra alerts from the device model in its first days.
