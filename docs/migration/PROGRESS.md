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

## The first Rust library (1.3.0 to 2.6.0)

`karamazov-ml` and `karamazov-ffi` ported the reader and scorer of `.karamazovml` models to Rust and added four streaming
detectors as a library. No daemon ever called them, and the C scorer they were compared with was installed but never loaded.
All three were removed in 2.6.1, together with the file model of the download scanner. That model was fitted on made-up
files and decided only by a likeness value that nothing measured, so in use it could never score a file above 0.005.
Verdicts did not change without it. The code and the record of its tests are in the history at `v2.6.0`.

What runs in Rust today: the packet reader of `karamazov-dpid` and the intrusion prevention for OpenWrt.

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

## Review of the whole code (2.6.1)

Every source file was read by hand, and Ruff, Bandit, ShellCheck, cppcheck, the clang sanitizers and the fuzzers were run on it.

- All suites pass: 952 Python tests, the C suites with both packet parsers, the Rust workspace with the current compiler and with 1.70.
- The new handling of request bodies was compared with the old one on 40,000 random deliveries, and the changed search of regular expressions on
  about 79 million searches. The results were equal, apart from the crash that is fixed.
- The web pages were opened in Chromium with simulated answers of the firewall, and every button was pressed.
- Every feature of the OpenWrt package was used on an emulated router (23.05.6, x86-64, packages assembled by hand from the sources), with a client
  and servers on both sides: installation over an earlier build, DNS blocking, feeds over HTTPS, your own lists, intrusion prevention in both
  directions with exceptions and switched-off rules, detection of a port scan and of guessed passwords, an automatic ban and its removal, false alarm
  marks, a zone in Monitor, messages to a log server, a restart, a cleared firewall and removal. The faults listed in the release notes were found
  this way and tried again after the correction.
- In Monitor, a listed address reached the router's forwarded port and could be reached from inside; in Enforce both failed. The same change of the
  OPNsense rules was checked only by rendering the template, not with `pfctl`.
- The overview page took 8.7 s before and 2.4 s after the change on that router, which runs without hardware support for emulation.
- Not verified: a run on a physical firewall or router, a running OPNsense, and downloads from OTX and AbuseIPDB with a real key.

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
- Search for faults on 2026-12-25 in six areas (OPNsense, feeds and file scanner, web pages, packet programs, detection and blocking, OpenWrt
  package), each fault reproduced before it was fixed. On the emulated 23.05.6 router: seven unusual forms of web attacks were cut off, bans
  lasted through a restart, a full `/tmp` and a full flash did no lasting harm, and the overview page worked in a browser, also at phone width.
  The OPNsense pages were opened in a browser with simulated answers.
- Not verified: ARM devices, a running OPNsense (the pf rules were only rendered), a physical router, a running OpenWrt 25.12, traffic of a real network.

## Next steps

1. Build the packages on an OPNsense and an OpenWrt SDK and measure forwarding latency on a device.
2. Build the Rust library against musl for the OpenWrt targets and run it under QEMU or on a device.
3. Replay recorded traffic through the device behaviour model and the four Rust detectors, and judge both on that.
4. Write a vector kernel for the iForest scorer if a measurement shows the scalar one is too slow.
5. Feed `features.rs` from a real collector and call `feedback.rs` from the Web UI.
6. Decide whether `rust-mips` should become a required job once its toolchain dependencies are pinned.
