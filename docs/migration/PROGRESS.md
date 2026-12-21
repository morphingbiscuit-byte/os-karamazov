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
| Minimum supported Rust | 1.70 (declared in `rust/Cargo.toml`; not yet built with that exact toolchain) |
| Python | 3.13.3 |

Nothing in the existing C, Python, PHP or packaging code was modified in this stage. The Rust
workspace lives in `rust/` and is additive.

## Phase status

| Phase | Scope | Status |
|-------|-------|--------|
| 0 | Baseline, platform feasibility, fixtures | Partly done. Baseline and golden fixtures recorded. Cross-target feasibility is untested (see below). |
| 1 | Rust workspace and compatibility layer | Done for `karamazov-ml` and `karamazov-ffi`. No existing component is switched over yet. |
| 2 | Port current ML (`.karamazovml` v1 reader, verifier, scorer) | Done and verified against the Python reference and the existing C implementation. |
| 3 to 10 | Telemetry, adaptive trees, baselines, graph sketch, feedback learning, component migration, resource control, release material | Not started. |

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
| `cargo test --workspace` | 12 tests pass (4 FFI, 4 unit, 4 golden) |
| Golden score parity against the Python trainer's scorers | 1002 vectors over three models (factory default, 1 tree, 64 trees at maximum depth): worst error 0 ulps. The test tolerance is 4 ulps. |
| Boundary inputs | Values exactly at each sampled split threshold and one float32 step either side, plus NaN, infinities, signed zero, `f32::MAX` and subnormals |
| Rejection set | 27 tampered variants of the maximum-size model, each required to fail with one specific error. The generator also checks that the Python verifier rejects every one. |
| C parity (`rust/tools/c_parity.c`) | `daemon/karamazov-ml/karamazov_ml.c` built with gcc 15.2 (MinGW, `-Wall -Wextra`, no warnings) scores the same 1002 vectors at 0 ulps and rejects all 27 tampered models. Run on Windows only; the CI step also runs it under clang with ASan and UBSan, which has not happened yet. |
| Size limits | Truncated, extended, empty and over-2-MiB buffers; missing file |
| `cargo clippy --workspace --all-targets -D warnings` | Clean |
| `cargo fmt --all -- --check` | Clean (`rust/rustfmt.toml`, width 110) |
| Release build | Succeeds; `cdylib` and `staticlib` produced on Windows |

Fixtures are regenerated with `python3 rust/tools/gen_golden.py` from the repository root. Floats
are stored as hexadecimal bit patterns so NaN and infinities survive the round trip.

## Not verified

These items are open and must not be read as passing.

1. ~~C versus Rust parity.~~ Resolved, see the C parity row above.
2. **Other targets, partly checked.** `karamazov-ml` and the `karamazov-ffi` staticlib compile in release mode for
   `x86_64-unknown-freebsd` (OPNsense), `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
   `armv7-unknown-linux-musleabihf` and `i686-unknown-linux-musl` (OpenWrt families). That proves the code is
   portable, not that it runs: nothing was linked or executed on those targets, and the OpenWrt SDK was not
   used. `mips` and `mipsel` are tier 3 and need a nightly toolchain with `-Zbuild-std`; they were not
   attempted. The legacy C backend stays the default everywhere until the Rust path is run on real targets.
   On this host a Chocolatey `rustc` shadows rustup on PATH, so cross builds need `~/.cargo/bin` first.
3. **Minimum Rust version.** 1.70 is declared but was not tested with a 1.70 toolchain.
4. **Appliances.** No OPNsense or OpenWrt device, VM or SDK container was available. No packaging
   (`.pkg`, `.ipk`, `.apk`) was built or installed, and no forwarding-path latency was measured.
5. **Python integration.** `model_manager.py` and `live_model.py` still use the Python scorer. The
   Rust library is not yet loaded through `ctypes`.
6. **Benchmarks.** No performance, memory or latency numbers exist yet.
7. **Rust CI job.** The `rust` job added to `.github/workflows/tests.yml` has not run on GitHub.
8. **Existing suites on this host.** `python tests/run_all.py` reports 12 failures and 41 errors on Windows, identical at the baseline commit and with this branch applied, so they are not caused by the migration. They come from missing POSIX tooling and the missing C compiler. Ubuntu CI is the authoritative run. The hygiene check passes.

## Decisions

- Zero runtime dependencies in `karamazov-ml`, so the audit surface stays small and the crate
  builds offline on the target SDKs.
- Release profile uses LTO, one codegen unit, `panic = "abort"` and `strip`. It does not set
  `target-cpu=native`, because one binary must run on every CPU of its architecture. CPU-specific
  paths (phase 9C) will be selected at run time with a scalar fallback.
- Golden vectors come from the Python trainer, not from Rust, so a shared bug cannot hide itself.
- Rust and legacy backends coexist. Nothing is deployed, merged or released without maintainer
  authorization.

## Next steps

1. Confirm the C-parity CI step passes under clang with sanitizers.
2. Run the cross-built library under QEMU user mode (CI) and attempt `mips`/`mipsel` with nightly.
3. Load the Rust library from `model_manager.py` behind a feature flag, with the Python scorer as
   fallback, and compare outputs in the test suite.
4. Begin phase 3 (unified telemetry) and phase 4 (adaptive Isolation Forest with the alternatives
   compared on recorded traffic).
