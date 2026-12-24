# Rust migration and adaptive ML: progress

This file is the running record for the staged migration of Karamazov's native and Python runtime
components to Rust, and for the lightweight local adaptive ML that follows it. It states what is
done, what was verified and how, and what is still open. Compilation alone is never counted as
completion: each item below names the evidence behind it.

## Baseline

| Item | Value |
|------|-------|
| Baseline commit | `2f15b122b7c76cd822956d4b470f01f001164449` (`main`, "README figure: plain technical flowchart (#4)") |
| Working branch | `feat/rust-migration` |
| Rust toolchain used | stable 1.93.0, host `x86_64-pc-windows-msvc` |
| Minimum supported Rust | 1.70 (declared in `rust/Cargo.toml`; the `rust-msrv` CI job tests the workspace with exactly that toolchain and passes) |
| Python | 3.13.3 |

Nothing in the existing C, Python, PHP or packaging code was modified in this stage. The Rust
workspace lives in `rust/` and is additive.

## Phase status

| Phase | Scope | Status |
|-------|-------|--------|
| 0 | Baseline, platform feasibility, fixtures | Done for the build side. Baseline, golden fixtures and cross-compilation for five targets recorded. Nothing was run on a real or emulated target. |
| 1 | Rust workspace and compatibility layer | Done for `karamazov-ml` and `karamazov-ffi`. |
| 2 | Port current ML (`.karamazovml` v1 reader, verifier, scorer) | Done and verified against the Python reference and the existing C implementation. |
| 3 | Telemetry and features | Done as a library: `features.rs` maps a flow record to the 16 features. No collector feeds it yet. |
| 4 | Adaptive tree models | Done. Adaptive, Online, Discretized and Streaming Isolation Forest variants, compared on synthetic flows only. |
| 5 | Baselines and drift | Done as a library: EWMA baseline and Page-Hinkley test. The Rust version is not wired to a live feed; the live per-device baselines are in Python, see "Device behaviour model". |
| 6 | Graph and sketch | Partly done. Count-Min and HyperLogLog sketches exist. No flow-graph model was built. |
| 7 | Admin feedback learning | Done as a library (`feedback.rs`). No UI or daemon hook calls it yet. |
| 8 | Component migration | Started. The Python scorer can use the Rust library through `rust_backend.py`, opt-in. No daemon, enforcer or packaging component was rewritten. |
| 9 | Budgets, benchmarks, 9A, 9B, 9C | 9A and 9B done as a library with tests. 9C is only the run-time CPU probe: no SIMD kernel was written, so the scalar kernel always runs. Benchmarks ran on one Windows desktop only. |
| 10 | Release material | Done. 1.3.0 was merged, tagged and published with 38 release files. The device behaviour model ships in 1.4.0. |

## Phase 2 detail

`rust/crates/karamazov-ml` is a dependency-free crate with `#![forbid(unsafe_code)]`. It contains:

- an in-tree SHA-256 checked against the NIST vectors and block-boundary lengths;
- a `.karamazovml` v1 loader that applies every check of the C and Python loaders: magic, version,
  flags, dimensions, finite header floats, exact payload size, SHA-256 over header bytes `[0, 48)`
  plus payload, reserved fields, finite node values, non-negative iForest leaves, child ranges,
  self-loops, equal children, and a depth-bounded three-colour DFS that rejects cycles and shared
  nodes;
- iForest and GBDT scorers with the same semantics as the references (non-finite features score as
  `0.0`, fixed-depth traversal, a tree that never reaches a leaf contributes `0.0`, iForest score
  computed in `f64` and clamped, GBDT logit saturating at plus or minus 40);
- the Welford baseline with the anti-poisoning gate.

`rust/crates/karamazov-ffi` exposes a C ABI (`include/karamazov_ml_rs.h`, ABI version 1) as
`cdylib`, `staticlib` and `rlib`. It is the only crate that uses `unsafe`. Handles are opaque,
failed loads return null, and scorers return `-1.0` for null arguments.

### Verification evidence

| Check | Result |
|-------|--------|
| `cargo test --workspace` | 41 tests pass (4 FFI, 32 unit, 1 comparison, 4 golden) |
| Golden score parity against the Python trainer's scorers | 1002 vectors over three models (factory default, 1 tree, 64 trees at maximum depth): worst error 0 ulps. The test tolerance is 4 ulps. |
| Boundary inputs | Values exactly at each sampled split threshold and one float32 step either side, plus NaN, infinities, signed zero, `f32::MAX` and subnormals |
| Rejection set | 27 tampered variants of the maximum-size model, each required to fail with one specific error. The generator also checks that the Python verifier rejects every one. |
| C parity (`rust/tools/c_parity.c`) | `daemon/karamazov-ml/karamazov_ml.c` built with gcc 15.2 (MinGW, `-Wall -Wextra`, no warnings) scores the same 1002 vectors at 0 ulps and rejects all 27 tampered models. Run on Windows, and the CI step runs it under clang with ASan and UBSan on Ubuntu, where it passes. |
| Size limits | Truncated, extended, empty and over-2-MiB buffers; missing file |
| `cargo clippy --workspace --all-targets -D warnings` | Clean |
| `cargo fmt --all -- --check` | Clean (`rust/rustfmt.toml`, width 110) |
| Release build | Succeeds; `cdylib` and `staticlib` produced on Windows |

Fixtures are regenerated with `python3 rust/tools/gen_golden.py` from the repository root. Floats
are stored as hexadecimal bit patterns so NaN and infinities survive the round trip.

## Phases 3 to 9: what exists

All of it lives in `rust/crates/karamazov-ml` and is `#![forbid(unsafe_code)]`, dependency-free and
bounded in memory.

| Module | Purpose |
|--------|---------|
| `features.rs` | `FlowRecord` to the 16 model features. Every output is clamped to a finite value in `[0, 1]`. Missing optional inputs and the average packet size use neutral values like the Python default vector. An empty record still scores 0 for packet rate, SYN, RST/FIN, port novelty and unique ports and addresses, where Python uses small non-zero defaults. |
| `sketch.rs` | Count-Min sketch (never undercounts) and an 8-bit HyperLogLog. |
| `drift.rs` | EWMA mean and variance per feature, and a one-sided Page-Hinkley test. |
| `forest.rs` | `StreamDetector` trait and four detectors: `Aif` (primary), `OnlineIForest`, `DiscIForest`, `StreamingIForest`. |
| `feedback.rs` | Admin labels move one alert cutoff in steps of at most 0.01, inside `[0.60, 0.95]`. A source is suppressed after three false positives, but a score of 0.95 or more always alerts. |
| `resource.rs` | Hardware profile, four size tiers from `/proc/meminfo` and core count, the Full, Reduced, Minimal and Off controller, and the CPU feature probe. |
| `synth.rs` | Deterministic synthetic flow generator used by the comparison test and the benchmark. |

### Detector comparison (synthetic data, one seed)

`cargo test -p karamazov-ml --test compare --release -- --nocapture`. Four thousand normal flows,
then a benign shift of 0.25 on three features, then four thousand more. "Alarm level" is the 99th
percentile of normal scores before the shift.

| Detector | AUC before | AUC after shift | AUC late | False alarms right after shift | False alarms late | Bytes |
|----------|-----------|-----------------|----------|-------------------------------|-------------------|-------|
| AIF | 0.997 | 1.000 | 0.997 | 0.150 | 0.000 | 119168 |
| Online | 0.997 | 0.997 | 0.998 | 0.075 | 0.000 | 4229120 |
| Discretized | 1.000 | 1.000 | 1.000 | 0.999 | 0.000 | 147136 |
| Streaming | 0.991 | 0.994 | 0.999 | 0.049 | 0.002 | 115072 |

What this does and does not show. All four separate the planted anomalies well on this easy
generator, so AUC does not rank them. They differ in how they react to a benign shift: the
Discretized forest flags almost every shifted flow until its reference window swaps, the Adaptive
forest flags 15 percent, and the Streaming and Online forests flag fewer. The Online forest needs
about 35 times the memory of the others. The data is synthetic, one seed was used, and the four
detectors are compact re-implementations written for this project, not the reference code of the
papers they are named after. AIF is kept as the primary detector because of its bounded memory and
its explicit drift handling, not because this table shows it winning. A choice backed by real
traffic still has to be made.

### Benchmarks (release build, Windows desktop, single thread)

`cargo run --release -p karamazov-ml --example bench`.

| Operation | Time per call |
|-----------|---------------|
| File iForest score (factory model) | 601 ns |
| File GBDT score (factory model) | 107 ns |
| AIF score / update | 2398 ns / 2748 ns |
| Online score / update | 2996 ns / 5374 ns |
| Discretized score / update | 1759 ns / 1750 ns |
| Streaming score / update | 1550 ns / 101 ns |

### Tests added

`cargo test --workspace --locked`: 41 tests pass (4 FFI, 32 unit, 1 comparison, 4 golden). The
unit tests cover bounded memory over 24 000 updates for every detector, non-finite input, planted
anomaly separation, drift detection, feedback bounds, controller hysteresis and per-tier memory
ceilings. `tests/test_rust_backend.py` adds 5 Python tests: default backend, fallback when the
library is missing, rejection of a bad model, score parity on 1002 golden vectors, and rejection
of a corrupt model by the Rust loader. `tests/test_ml.py` and `tests/test_heuristics.py` still pass
(29 tests). `python -B tests/hygiene.py` passes.

## Not verified

These items are open and must not be read as passing.

1. ~~C versus Rust parity.~~ Resolved, see the C parity row above.
2. **Other targets, partly checked.** `karamazov-ml` and the `karamazov-ffi` staticlib compile in release mode for
   `x86_64-unknown-freebsd` (OPNsense), `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
   `armv7-unknown-linux-musleabihf` and `i686-unknown-linux-musl` (OpenWrt families). That proves the code is
   portable, not that it runs on an OpenWrt image: the OpenWrt SDK was not used and no musl binary was run.
   CI does run the golden-vector tests under QEMU user mode on glibc builds for aarch64, armv7, big-endian
   powerpc, mips and mipsel (see "CI results"). That checks endianness, word size and alignment, not the musl
   libc, the OpenWrt toolchain or the real CPUs. The legacy C backend stays the default everywhere until the
   Rust path is run on real targets. On this host a Chocolatey `rustc` shadows rustup on PATH, so cross builds
   need `~/.cargo/bin` first.
3. **Minimum Rust version.** Resolved: the `rust-msrv` CI job builds and tests with Rust 1.70 and passes.
4. **Appliances.** No OPNsense or OpenWrt device, VM or SDK container was available. No packaging
   (`.pkg`, `.ipk`, `.apk`) was built or installed, and no forwarding-path latency was measured.
5. **Python integration, partly done.** `detectors.load_karamazovml_iforest_scorer` can use the Rust
   library when `KARAMAZOV_ML_BACKEND` is `rust` or `auto`. `model_manager.py` and `live_model.py` still use
   the Python scorer, and the default is Python everywhere. The Rust library was only loaded on Windows.
6. **Benchmarks, one machine.** The numbers below come from a single Windows desktop in a release build.
   Nothing was measured on an OPNsense or OpenWrt device, and no forwarding-path latency was measured.
7. **Rust CI jobs.** Resolved, see "CI results".
8. **Existing suites on this host.** `python tests/run_all.py` reports 12 failures and 41 errors on Windows, identical at the baseline commit and with this branch applied, so they are not caused by the migration. They come from missing POSIX tooling and the missing C compiler. Ubuntu CI is the authoritative run. The hygiene check passes.

## CI results

Run on pull request 5 with the workflow in `.github/workflows/tests.yml`. Every job below passed on the
latest head that finished running.

| Job | What it runs | Result |
|---|---|---|
| `tests / tests` | Hygiene, XML, PHP, shell, C11 with ASan and UBSan, JavaScript and Python suites with `--strict`, plus the C scorer against the Rust golden vectors under clang ASan and UBSan | pass |
| `tests / rust` | `cargo fmt --check`, `clippy -D warnings`, `cargo test --workspace --locked` on stable | pass |
| `tests / rust-msrv` | `cargo +1.70 test --workspace --locked` | pass |
| `tests / rust-emulated` aarch64 | ffi and golden tests under `qemu-aarch64`, glibc | pass |
| `tests / rust-emulated` armv7 | same under `qemu-arm`, hard float, glibc | pass |
| `tests / rust-emulated` powerpc | same under `qemu-ppc`, 32-bit big endian, glibc | pass |
| `tests / rust-mips` | 29 unit and 4 golden tests for `mips` (big endian) and `mipsel` under QEMU, nightly with `-Zbuild-std`, in a Debian 11 container | pass |

Limits of these results:

- The QEMU jobs use glibc targets. OpenWrt uses musl, and its `mips_24kc` target is soft float, so a pass
  here does not prove the OpenWrt build.
- `rust-mips` depends on a nightly toolchain and on `archive.debian.org`, so it is marked
  `continue-on-error` and may start failing for reasons unrelated to the code. It needed three fixes to run:
  Debian 11 as the base image because Ubuntu runners no longer ship mips cross compilers, the Debian archive
  mirror because Debian 11 is end of life, and the unwinding panic strategy because the workspace release
  profile sets `panic = "abort"`.
- The OpenWrt LuCI and `karamazov-dpid` package jobs were still queued when this was written. They build the
  existing C and Lua packages and do not build the Rust crates.

## Audit results

Two read-only audits ran on this branch: one of the Rust crates, the FFI and the Python bridge, and
one of the CI pipeline and supply chain. A fuzz run of 20,000 mutated model files, each resealed
with a valid SHA-256, produced no panic and no out-of-range score.

Fixed on this branch:

- `FlowRecord::features` no longer wraps on huge packet or byte counters, and `Feedback::new`
  tolerates non-finite settings and clamps `hard_alert`. `StreamingIForest` caps its window, the
  discretized forest scores a maximum-depth leaf like the other detectors, and the online forest
  skips a split that would leave one side empty. Each has a regression test.
- The FFI rejects a buffer longer than the 2 MiB model limit, copies the features so alignment does
  not matter, and catches unwinds in the load and score entry points.
- The Python bridge accepts only an absolute `KARAMAZOV_ML_RS_LIB` and, on POSIX, ignores a library
  that others can write or that another user owns. Fallbacks to the Python scorer now log a warning.
- The `rust-mips` job pins its container image by digest, `rustup-init` by checksum and the nightly
  by date, and builds with `--locked`.
- Added `.github/dependabot.yml`, `.github/workflows/codeql.yml` (Python, JavaScript and C/C++
  without a build), `rust/deny.toml` with a `rust-deny` job, and a release gate that refuses a tag
  whose commit is not on `main`. The release workflow now attests build provenance for the tarballs
  and OpenWrt packages.

Not fixed or not verified:

- Resolved: CodeQL and `rust-deny` run and pass on `main`, and the 1.3.0 release workflow completed.
- The Python loader verifies a model and the Rust loader then reads the file again, so a file swapped
  between the two reads could pair different models. Passing the verified bytes to the buffer loader
  would close it.
- `rust_backend.py` is not packaged by `build_pkg.sh` or the OpenWrt Makefile, and the daemon does not
  call the bridge, so the Rust scorer is not reachable in a packaged install.
- The static checks in `tests/test_static_validation.py` for `shell=True` and `innerHTML` do not
  cover `daemon/` or `rust/tools`.
- Miri and `cargo-fuzz` were not run.
- Resolved: private vulnerability reporting is on, `main` requires `tests / tests` and `tests / rust`, and
  a ruleset blocks changing or deleting `v*` tags.

## Device behaviour model

`daemon/karamazov-ml/adaptive_model.py` is wired into the behaviour engine as an alert-only detector and
is on in the shipped OPNsense and OpenWrt settings. `docs/ARCHITECTURE.md` describes the design.

All results below come from the simulator in `tests/flow_sim.py`, run by `tests/bench_adaptive.py`. The
seeds were not used for tuning, but the attacks were written by the same people as the model.

| Check | Result |
|---|---|
| Simulated attacks, seeds 31 to 36, 64-device limit | 75 of 78 caught. Missed once each: slow upload, bulk upload, regular beacon |
| Steady network, same seeds, two days each | 17 false alarms in 12 days, about 1.4 a day |
| New devices on the network | 2 to 16 on the first day, 0 to 11 on the second |
| Changed internet provider | 7 to 17 on the first day, 0 or 1 on the second |
| New application, nightly backup or working from home | 0 to 7 a day |
| Slow poisoning ramps | All 12 raised an alert during the ramp |
| Unit suite in a Debian 13 container | 450 tests. 7 failed only because the container has no PHP or Node.js; 16 skipped |

Not verified:

- No real traffic, recorded or live, has been through it. The detection and false-alarm figures say nothing
  certain about a real network.
- It has not run on an OPNsense or OpenWrt device. Memory and time were measured on x86-64 only.
- The false-alarm target is a target. Ordinary changes on a network exceed it for a day.
- The blind spots listed in `docs/SECURITY-MODEL.md` section 8 have no fix in this design.

## Rules, model and incidents (1.5.0)

`flow_rules.py` and `incidents.py` are described in `docs/ARCHITECTURE.md` section 4, their limits in
`docs/SECURITY-MODEL.md` section 8. `tests/bench_rules_and_model.py SEED` repeats the simulated measurements;
the results and what they do not show are in `RELEASE_NOTES.md`.

- Tuning used seeds 1 to 4. Seeds 41 to 44 and the harder variants (51 to 54) were run afterwards.
- Real recordings changed the rules four times: time servers looked like beacons, a dead control server was not
  reported, peer-to-peer programs looked like port scans, and a slow name server made 37 devices look like
  password guessing. The simulator had shown none of these.
- One event cost 73 microseconds on the CTU-13 recording and 85 to 105 on simulated traffic, rules and model
  together, on x86-64.
- The worst case for the rules' memory, every device hostile and every table full, was 32 MB for 64 devices and
  119 MB for 256.

## Audit and larger networks (1.5.1)

`docs/SECURITY-AUDIT-1.5.1.md` holds the audit. `tests/office_sim.py` simulates a company of about 200 devices in
six zones with 16 attacks and ordinary events such as backups, a new application, new devices, work from home and a
change of internet provider. `tests/bench_office.py SEED [DEVICES]` repeats the measurements.

- Tuning used seeds 101, 102 and 202 to 204. Seeds 205 to 208 were run afterwards; `RELEASE_NOTES.md` has the results.
- The limit for a single upload follows the network only from 50 devices on. On a small network the busiest device
  would hide a slow theft, which the harder home variants (seeds 52 and 53) showed.
- One quiet DNS tunnel (seed 52) that 1.5.0 reported is no longer a notice. The finding is recorded, but a slow
  finding of the model no longer raises an incident that is already open.

## Second audit and long runs (1.5.2)

- `docs/SECURITY-AUDIT-1.5.2.md` lists twelve findings: nine fixed, three reduced. `docs/BENCHMARKS.md` describes the
  method.
- 13 simulated months with 60 devices, seeds 301 and 302, 1.5.1 against 1.5.2 on the same traffic: all 31 attacks reported
  by both, 1,216 and 1,346 false notices against 1,035 and 1,159. A first run with 200 devices was stopped before its end
  because it took too long, so no result for 13 months at that size exists.
- An address that was reported stays reported. Without an upper limit of devices this raised the notices about regular
  contact from 4 to 37 in 75 days (seed 401), because every further user of the same new service was reported. With the
  limit it is 17, and the total differs little (176 against 168 on seed 401, 217 against 224 on seed 402).
- Hostile traffic, damaged databases and a full disk: `tests/bench_worst.py` and `tests/test_review_fixes.py`.

## Decisions

- Zero runtime dependencies in `karamazov-ml`, so the audit surface stays small and the crate
  builds offline on the target SDKs.
- Release profile uses LTO, one codegen unit, `panic = "abort"` and `strip`. It does not set
  `target-cpu=native`, because one binary must run on every CPU of its architecture. CPU-specific
  paths (phase 9C) will be selected at run time with a scalar fallback.
- Golden vectors come from the Python trainer, not from Rust, so a shared bug cannot hide itself.
- The four tree detectors are simplified designs written for 16-feature vectors, with one shared
  score definition. They are not ports of the published implementations, and the notes say so.
- Feedback can only move a cutoff inside fixed bounds and cannot suppress a hard alert, so a
  compromised admin session cannot silence the sensor through labels alone.
- The ML controller degrades before the forwarding path and recovers one step at a time, so a
  loaded box does not flap.
- No SIMD kernel was written. The CPU probe and a selection function exist, and the selection
  always returns the scalar kernel, so no claim of CPU-specific acceleration is made.
- The default backend stays Python. The Rust scorer is opt-in and falls back silently on any
  failure, after the Python loader has already verified the model file.
- Rust and legacy backends coexist. The maintainer authorizes every merge and release.
- The live device model is Python, like the rest of the behaviour engine. The packages shipped no Rust before 2.0.0, which
  links the packet reader, and the measured cost per event does not call for it.
- Agreement between the rules and the device model does not allow a block, because both read the same connections.
- No pretrained network model is shipped. The published ones that were examined were trained on public benchmark
  sets or are too large for a router.
- Device behaviour findings only alert. Doing more than that would need at least 21 days on a real network
  with the alert target met 7 days in a row, reviewed alerts at least 80% correct, and a manual switch.
  Blocking on the anomaly score alone stays off the table.

## Joined version (2.0.0)

- Four lines of work were merged and tested together: less delay, the packet reader in Rust, rules that follow new contacts, and
  generated test cases with the fixes they led to. The first-day checks, the rule of three devices, false alarm marks that
  end and the memory of confirmed attacks came on top.
- 720 Python tests, the C tests with sanitizers, the PHP and the JavaScript checks pass.
- All figures of `README.md` were measured again on simulated traffic: 65 attacks at home (seeds 11 to 13, 61, 62), 52 slower and quieter
  ones (seeds 61 to 64), 32 in a company of 200 devices (seeds 205, 206) and 31 in 13 months with 60 devices (seeds 301, 302).
  The last run gives 12% and 20% more false notices than 1.5.2.
- The public recording CTU-13, capture 44, was replayed on 1.5.2 and 2.0.0.
- A review before the release found six faults, among them that a device with a public address could be blocked in place of its
  attacker, and a second code audit seven more in the web proxy scan, the file scanner, two sets of rules and the FreeBSD resets. All are fixed, with
  tests in `tests/test_own_addresses.py`, `tests/test_feeds.py`, `tests/test_scan_gaps.py` and `tests/test_rst_helper.c`.
- 11.6 million different generated cases (packets, log records, files, botnets, zone setups) were run on the candidate for this
  release or on parts that did not change afterwards. Nothing crashed, no ordinary file out of 300,658 and no own address was
  blocked. 85.9% of the harmful stand-in files were blocked and 8.1% called suspicious. 92.1% of loud and 24.9% of quiet botnet
  cases were noticed. Of 4,162 ordinary Linux programs, one was blocked, a LibreOffice library.
- The packages were installed over 1.5.2 on OpenWrt 23.05.6 (x86-64, emulated): settings kept, learning, block after a second kind of
  evidence, refusal to block own addresses, false alarm and real attack with undo, stop and start.
- The full and lite OPNsense packages build on FreeBSD 15, and `tests/freebsd_rst.sh` passes there.
- Not verified: a physical router, an OPNsense appliance, a real company network.

## Quiet botnets and fewer repeated notices (2.1.0)

- 783 Python tests, the C tests with sanitizers, the PHP and the JavaScript checks pass.
- Simulated: 65 of 65 attacks at home (seeds 11 to 13, 61, 62), 48 of 52 slower and quieter ones (seeds 61 to 64), 32 of 32 in a company
  of 200 devices (seeds 205, 206) and 31 of 31 in 13 months with 60 devices (seeds 301, 302), as with 2.0.0. The last run gave 974 and
  1,115 false notices instead of 1,160 and 1,395. No ordinary traffic qualified for a block.
- The simulator places whole services in one IPv6 /64, which favours the rule about neighbouring addresses. On the recording CTU-13,
  capture 44, that rule changed nothing (44 notices about regular contact with and without it). The gain there, 80, 103 and 70 notices
  instead of 71, 219 and 96, comes from joining the same behaviour of many devices. The first day got 9 notices more.
- Generated scenarios showed that the first form of that joining could hide a device behind three noisy ones for good. It was changed:
  it starts again after a day, repeated logins inside the network are always told, and the 8th, 16th, 32nd and 64th device is told.
- `tests/freebsd_services.sh` starts the behaviour engine, the file scanner, the ICAP server and the watchdog as `_karamazov` on FreeBSD 15.0
  and 15.1, and runs the jobs of the web UI, which give up root. The checks of files, owners and links pass on both.
  On 15.1 a real Suricata 8.0.9 loads all 65 supplied rules, its stored file is quarantined and its events reach the engine.
- Generated input: 11.45 million distinct packets, records and files without a crash; 0 of 300,126 ordinary generated files and none of
  4,162 real Linux programs blocked; 688 of 828 generated attack scenarios noticed.
- OpenWrt 23.05.6 (x86-64 image in QEMU, packages built with the official SDK): the upgrade from 2.0.0 keeps the settings, also without
  `python3-decimal`. Learning, detection, a block after a second kind of evidence, refusal of own addresses, the false alarm and real
  attack buttons, stop and start were tried.
- Feed update there with 59,308 addresses and 125,157 domains from a local server: ran out of memory before, afterwards every
  update finished; with the final code the lowest free memory was 30 MB.
- The upgrade, detection, blocking and feed update were repeated there with the final packages, and the FreeBSD 15.0 and 15.1 checks with
  the final state. File counts of the scanner rules, with the packages kept out of the tuning: docs/BENCHMARKS.md.
- `tests/freebsd_install.sh` installs the package on FreeBSD 15.0 and 15.1, installs it again over the files of a version that ran as
  root, and removes it. OPNsense's own programs are stand-ins there.
- Not verified: a physical router, an OPNsense appliance, a real company network.

## Late records, feeds without root and limits (2.2.0)

- 839 Python tests, the C tests with sanitizers, the PHP and the JavaScript checks pass.
- Simulated company with 60 devices, 75 days (seeds 401, 402): 160 and 179 false notices instead of 187 and 213 with 2.1.0. The five
  attacks were reported in the same minute, no ordinary traffic qualified for a block, and the engine took 144 to 148 MB as before. An
  event took 76 and 72 microseconds instead of 70 and 67.
- Generated scenarios on four new networks, with records in the order in which Suricata writes them: 798 of 976 attacks noticed
  instead of 725, and 218 of 448 harmless look-alikes instead of 229. None could cause a block. Two harmless cases became worse: a mail
  program that works overnight (16 of 16 noticed instead of 13) and the same new tool on two devices (4 of 16 instead of 2).
- Generated input: 12.6 million packets and 2.05 million records without a wrong answer, 1 million files without a crash. One of 299,662
  harmless generated files was blocked, a PDF with a script entry whose random content resembled a script.
- FreeBSD 15.0 and 15.1: the services, the feed process without root, large downloads through the ICAP server and the installer pass.
  The memory counter of the packet inspector was checked with nDPI 6.0 there and with 4.2 on Linux.
- OpenWrt 23.05.6 (x86-64 image in QEMU with 256 MB, packages built with the official SDK): the upgrade from 2.1.0 keeps the settings;
  feeds, a block and the refusal of own addresses work. A feed update left at least 39 MB free. 140,000 unfinished TLS connections left
  the packet inspector (nDPI 4.8) at 47 MB, and it was started again after each of eight kills. The feed and block tests were done
  before the limit of the packet inspector was added.
- Not verified: a physical router, an OPNsense appliance, Squid on OPNsense itself (Squid 6.14 on Linux was used), a real company network.

## Firewall service without root and changed name servers (2.3.0)

- 887 Python tests, the C tests with sanitizers, the PHP and the JavaScript checks pass.
- Generated scenarios on four new networks, with records in the order in which Suricata writes them: 1,012 of 1,248 attacks noticed
  instead of 973 with 2.2.0, and 274 of 640 harmless look-alikes instead of 281. None could cause a block.
- The two rules for name servers and pings after their security review, on four more networks: ways around them were noticed in 48 of
  48 cases instead of 18, and 18 instead of 37 of 192 harmless changes gave a notice.
- Simulated company with 60 devices, 75 days (seeds 401, 402): 152 and 186 false notices (2.2.0: 160 and 179). The same five attacks were
  reported and no ordinary traffic qualified for a block. Two runs of one version with the same seed also differ in single notices.
- Generated input: 17 million packets, records and files without a wrong answer for packets and records; 0 of 299,945 harmless generated
  files and none of 4,224 real Linux programs blocked.
- FreeBSD 15.0 and 15.1: the enforcer runs as `_karamazov_enf` with one helper that has root. Bans, refusals, a new feed list, a restart
  and the installer pass. The services were started through their own rc.d scripts.
- OpenWrt 23.05.6 (x86-64 image in QEMU, packages built with the official SDK): the upgrade from 2.2.0 keeps the settings; learning,
  detection and a block after a second kind of evidence work.
- Password guessing over a forwarded port on that router: 36 connections from one address are reported and not blocked with
  `block_behaviour` off, and block that address and no other with it on. An upgrade leaves it off. A review of the code and both
  strongest cases found no way from these findings to a block while it is off.
- Known gap: with nDPI 4.8, a client that chooses source port 53 or 5353 and splits the start of a TLS connection hides the site name
  from a name rule.
- Not verified: a physical router, an OPNsense appliance, a real company network.

## Website names in several packets and faster rules (2.4.0)

- 892 Python tests, the C tests with sanitizers, the Rust tests, the PHP and the JavaScript checks pass.
- Generated sequences with made-up packets: 60 million, and 320 million generated connections, without a name lost without notice. The C
  and the Rust reader gave the same answers under fuzzing.
- Ban rules on the emulated router: a connection with a made-up source address (two packets) caused no ban, and a real TLS connection to the
  listed name had its server's address banned.
- FreeBSD 15 with nDPI 6.0 and the Rust reader: the packet inspector's own tests and the services pass.
- OpenWrt 23.05.6 (x86-64 image in QEMU, nDPI 4.8, Rust reader): with a rule that resets one website, real TLS connections to it were
  reset when the first message came in one packet, in two packets cut inside the name, in five packets, in two TLS records, and from
  source ports 53 and 5353. The same connections to another name on the same address worked.
- The same router with 60,000 connections that begin a TLS message and never end it: the packet inspector stayed at 47 MB and went on
  resetting the website.
- Faster rules: findings and state files are byte for byte those of 2.3.0 on nine simulated recordings with 3.6 million events, with a
  save and a reload in the middle. `docs/BENCHMARKS.md` has the figures.
- Simulated company with 60 devices, 75 days (seeds 401, 402): 148 and 184 false notices (2.3.0: 152 and 186). The five attacks were
  reported and no ordinary traffic qualified for a block.
- The Rust packet and name reader's tests pass under emulation for MIPS and PowerPC (big-endian), MIPSel, ARMv7 and ARM64.
- Known gap: a connection that begins again on the same two ports and sends its first message in pieces is read only if its sequence
  number has risen by 1 MiB or more. Otherwise it is reported as `unreadable.invalid`.
- Not verified: ARM and MIPS devices, a physical router, an OPNsense appliance.

## Interfaces, packet inspection and file scanning (2.5.0)

- 924 Python tests, 106,527 checks of the C tests with sanitizers, the Rust tests, the PHP and the JavaScript checks pass.
- FreeBSD 15 with nDPI 6.0, the Rust reader and several interfaces: the packet inspector's own tests and the services pass.
- OpenWrt 23.05.6 (x86-64 image in QEMU, nDPI 4.8, Rust reader): two interfaces are read at once, rules on website names work for TCP,
  connections with a made-up source caused no ban, and a real TLS connection had its server banned.
- QUIC on the same router: the connection to a listed name was ended in 9 of 9 attempts with a server 20, 60 and 150 ms away, in 1 of 3
  at 5 ms, and in none of 5 with a server on the next network.
- Generated input, last run on the final code: 13.6 million packets (C and Rust reader, nDPI 4.8, 5.0 and 6.0) without a wrong name, 400,000
  QUIC openings without a hidden name, 10,000 ordinary QUIC connections (1 name not read, none wrong), 2 million connection records,
  1 million files and 60,000 files in the Suricata folder, of which no wrong address was blocked.
- Ban rules against 80 million generated connections: made-up packets caused a ban only where an innocent connection was open and the number
  in the packet was guessed, in 164 of 11.4 million cases (about 1 in 70,000). In all other made-up cases none did.
- The figures on applications, instructions, memory and files are in the release notes, with the data they come from.
- Not verified: ARM and MIPS devices, a physical router, an OPNsense appliance, real malware.

## Intrusion prevention for OpenWrt (2.6.0)

- 953 Python tests, the C tests with sanitizers, the Rust tests, the PHP and the JavaScript checks pass.
- OpenWrt 23.05.6 (x86-64 image in QEMU, packages built with the official SDK, the release's own kernel modules): the package installs over
  2.5.0 and its program runs as the user `karamazov` with 141 rules loaded.
- Requests through that router, from the internet to a forwarded port and from inside to a server outside: in `detect`, two ordinary and
  three attack requests pass and the attacks are reported. In `prevent`, the ordinary requests pass and the three attacks are cut off;
  the server behind the router received only the ordinary ones.
- That test showed the server outside being banned when a device inside attacked it. After the correction the attack is still cut off
  and reported, and no address is banned.
- `karamazov-dpid` and `karamazov-ips` build in the official OpenWrt 25.12.6 SDK container for `aarch64_cortex-a53`, the one processor that
  releases are built for. Under QEMU user emulation the C tests pass with the packaged nDPI 5.0 (106,527 checks), the Rust parser and
  intrusion rule tests pass, and the packaged programs start and load the 141 rules. One test of `karamazov-ipsd` that starts itself
  again could not run under that emulation.
- Review of unusual deliveries on 2026-12-24 (damaged, repeated, late, urgent and first packets with data): in 600,000 simulated
  deliveries `prevent` let no attack through unread. On the emulated 23.05.6 router with the real nftables rules, attacks over IPv4 and
  IPv6 were cut off in both directions, also inside first packets with data while 2,000 such packets a second arrived.
- `karamazov-ips` with the unpacker was built again in the official 25.12.6 SDK container for `aarch64_cortex-a53`. Under QEMU user
  emulation the packaged program gives the same alerts as the x86-64 one on the attack list and on 20,121 generated requests.
- The settings and overview pages were used in a browser on the emulated 23.05.6 router: the new lists accept addresses and rule
  numbers, refuse other text, and reach the program after saving.
- Hints of the device model (2026-12-24): the findings of 13 simulated networks (6 of 46 days without attacks, 7 of 30 days with 241 attacks,
  networks not used for tuning) were judged by the old and the new code. False notices without attacks: 1.49 and 0.71 a day. Attacks told: 219
  and 218, listed: 222 and 222. With each attack judged all alone: 222 and 221; 27 are told later, 16 of them by less than an hour, the longest by 94
  hours. In 6.3 million judged findings no block differed. A 14th network ended with a fault of the test script and is left out.
- `bench_rules_and_model.py`, seeds 411 to 414, old and new: 52 of 52 attacks reported by both; 42 and 28 notices on 24 simulated days.
- The overview page on the emulated 23.05.6 router, seen in a browser with one ordinary finding and one hint put into the database: the hint
  carries its label, and the counters show one finding.
- The packages were built again from the final code in the 25.12.6 SDK container. `luci-app-karamazov` was not built there, because it needs a
  feed that was not available offline.
- Not verified: ARM devices, a physical router, a running OpenWrt 25.12, traffic of a real network.

## Next steps

1. Build the packages on an OPNsense and an OpenWrt SDK and measure forwarding latency on a device.
2. Build the Rust library against musl for the OpenWrt targets and run it under QEMU or on a device.
3. Replay recorded traffic through the device behaviour model and the four Rust detectors, and judge both on that.
4. Write a vector kernel for the iForest scorer if a measurement shows the scalar one is too slow.
5. Feed `features.rs` from a real collector and call `feedback.rs` from the Web UI.
6. Decide whether `rust-mips` should become a required job once its toolchain dependencies are pinned.
