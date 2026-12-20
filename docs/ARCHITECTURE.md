# Architecture: Karamazov NGFW (`os-karamazov`)

This document describes the runtime architecture, packet/file dataflows, C11 and Python module boundaries, memory budget, and OPNsense 26.7 integration paths for `os-karamazov`.

## 1. Platform

- **Firewall:** OPNsense 26.7 (FreeBSD 15, amd64) with `pf`, `configd`, Phalcon MVC and Volt.
- **Interfaces:** any mix of physical, VLAN or VirtIO interfaces. You group interfaces into zones you name yourself under Services > Karamazov NGFW > Inspection; events are placed by Suricata's capture interface (`in_iface`), then by the zone interfaces' networks, else `UNZONED`; Active DPI listens on one interface you choose (typically a LAN trunk or a SPAN/mirror port).
- **CPU:** any amd64 CPU. Release builds use a baseline `-O2` (`--cpu=generic`); `--cpu=v2`, `--cpu=v3` (AVX2/FMA) and `--cpu=native` are available when you build from source.
- **Packages:** releases ship `os-karamazov` (every component) and `os-karamazov-lite` (no Active DPI or file scanning, so no nDPI, ClamAV or YARA). Build your own mix with `--components`/`--without`.
- **Memory:** see [section 6](#6-memory-budget).

## 2. Two-Path Hybrid Packet & File Pipeline

Karamazov intentionally avoids Netmap on `vtnet` (which stalls VirtIO rings under load) and avoids chaining dual `ipfw` + `pf` divert hooks (FreeBSD `pf` state tracks a single divert target and fails closed when no listener is bound). Instead, traffic flows through two decoupled paths:

```text
                       +-----------------------+
   LAN / VLANs   ---> | pf (karamazov anchor +    | ---> Suricata IPS (divert :8000, SO_REUSEPORT_LB)
   & WAN               | QUIC UDP/443 block)   |        |
                       +-----------------------+        +--> /var/run/karamazov/eve.sock (+ eve.json fallback)
                                  |                     +--> /var/spool/karamazov/filestore (tmpfs 256 MiB)
                                  | (zero-copy bpf(4))               |
                                  v                                  v
                       +-----------------------+        +-----------------------+
                       | karamazov-dpid (C11)      |        | karamazov-avd (Python)    |
                       | libndpi 4.x +         |        | 5-Stage + GBDT ML +   |
                       | karamazov-ml iForest      |        | YARA + clamd +        |
                       | [Capsicum Sandbox]    |        | 0600 .karamazovq Vault    |
                       +-----------------------+        +-----------------------+
                          |                |                         |
       dual TCP RST <-----+                +----> /var/run/karamazov/enforcer.sock <----+
                                                      |                              |
   Squid (zone opt-in) --> karamazov-icapd (127.0.0.1:1344)                              |
                                                      v                              |
                       +-----------------------+   +-----------------------+         |
                       | karamazov-heuristics      |   | karamazov-enforcer (root) | --------+
                       | 10 Detectors +        |-->| pfctl -a karamazov        |
                       | karamazov-ml + SQLite WAL |   | <karamazov_ban> + cscli   |
                       +-----------------------+   +-----------------------+
                                  |
                                  +--> RFC 5424 syslog (optional server)
```

### Path 1: Inline Suricata IPS & Protocol Normalization
- `opnsense-plugin/src/etc/inc/plugins.inc.d/karamazov.inc` registers the `karamazov` `pf` anchor (`/usr/local/etc/karamazov/pf-karamazov.conf`) at the head of the ruleset with `quick` (or at the tail when **Rule priority** is `last`), so its blocks win over every OPNsense pass rule, and optional per-interface Force-TCP `block drop quick proto udp to port 443` rules via `karamazov_firewall($fw)`.
- Suricata overrides are written to `/usr/local/etc/suricata/conf.d/karamazov.yaml` via OPNsense's Jinja2 `+TARGETS` template engine. `/usr/local/etc/suricata/suricata.yaml` is never modified.
- Custom Suricata rules are placed in `/usr/local/etc/suricata/rules.d/karamazov-custom.rules` (plus feed-synced `karamazov-feeds.rules`) and exposed to OPNsense via `/usr/local/opnsense/scripts/suricata/metadata/rules/karamazov.xml`.

### Path 2: Out-of-Band Zero-Copy Active DPI (`karamazov-dpid`)
- Implemented in C11 under `daemon/karamazov-dpid/` (`main.c`, `flow_table.c`, `packet_parse.c`, `dpi_engine.c`, `policy.c`, `rst_inject.c`) and installed to `/usr/local/sbin/karamazov-dpid`.
- Opens `bpf(4)` via `pcap_open_live()` and pre-connects `/var/run/karamazov/enforcer.sock` before dropping privileges to `_karamazov` and entering a Capsicum sandbox (`cap_enter(2)`, `cap_rights_limit()`, `cap_ioctls_limit()`).
- Maintains a fixed, pre-allocated 65,536-slot cache-aligned (`_Alignas(64)`) LRU flow table (zero hot-path `malloc`/`free`) and a 256-entry precomputed `log2` LUT for Shannon entropy.
- Parses L2 Ethernet / 802.1Q / IPv4 / IPv6 (`ext_depth <= 8`) / TCP / UDP headers with strict bounds checking, strips L2 headers before invoking `ndpi_detection_process_packet()`, and uses `ndpi_detection_get_sizeof_ndpi_flow_struct()`.
- Policy violations trigger `< 2 ms` dual-direction TCP RST injection and an IPC request to `karamazov-enforcer` for `pfctl -k` state kill and `<karamazov_ban>` insertion. Stopping or restarting `karamazov-dpid` never blackholes forwarded traffic.

## 3. Barebone Local Zero-Day ML (`karamazov-ml`)

- Implemented in `daemon/karamazov-ml/karamazov_ml.c` and `daemon/karamazov-ml/karamazov_ml.h` (zero PyTorch, TensorFlow, or NumPy dependencies), accompanied by `train_karamazov_ml.py` and `model_manager.py`.
- **Isolation Forest:** Up to 64 trees, `depth <= 8` (`KARAMAZOV_ML_IFOREST_MAX_NODES=511`, `64 * 511 * 16` bytes = `~511 KiB`), 16 `float32` flow features (`< 3 us/flow`).
- **Compact GBDT Ensemble:** Up to 64 trees, `depth <= 5` (`KARAMAZOV_ML_GBDT_MAX_NODES=63`, `64 * 63 * 16` bytes = `~63 KiB`), 16 `float32` file features (`< 2 us/file`). Total static `karamazov_ml_model_t` footprint is `~574 KiB` (`< 1 MiB`, zero hot-path `malloc`).
- **Welford Baseline Drift Guard:** Online running mean/variance tracks clean flows (`score < 20` only) to prevent adversarial baseline poisoning.
- **Model Integrity:** `.karamazovml` binary files contain an 80-byte little-endian header (`AGML`, version, tree/node bounds, embedded SHA-256 over `header[0:48] + payload`). Pure-C11 SHA-256 verification runs before any model is activated.

## 4. 4-Stage Telemetry & 10-Detector Heuristics (`karamazov-heuristics`)

- Installed at `/usr/local/libexec/karamazov/karamazov-heuristics/` (`engine.py`, `detectors.py`, `responder.py`).
- **Dual EVE Ingestion:** Primary non-blocking Unix stream socket (`/var/run/karamazov/eve.sock`) with automatic inode-tracked fallback tailing `/var/log/suricata/eve.json`, merged with `karamazov-dpid` telemetry on `/var/run/karamazov/dpi.sock`.
- **10 Detectors (`detectors.py`):**
  1. RITA-style C2 beaconing (inter-arrival CV `< 0.15` over `>= 10` callbacks).
  2. DGA & DNS tunneling (Shannon entropy `> 3.8`, consonant/vowel skew, long subdomains, NXDOMAIN/TXT/NULL bursts).
  3. Newly Registered / First-Seen Domain (NRD/NOD) elevation.
  4. JA4+ multi-layer correlation (`JA4`, `JA4S`, `JA4H`, `JA4X`, `JA4L`, `JA4SSH`, SNI-vs-Host fronting).
  5. Encrypted Client Hello (ECH) outer-SNI hiding & TLS 1.0/1.1 downgrade alerts.
  6. Port-protocol mismatch (`libndpi` classification vs destination port).
  7. Lateral movement & recon velocity (`>= 15` unique ports or `>= 8` internal IPs in 60s).
  8. Data exfiltration asymmetry (`> 5:1` upload/download with `> 10 MB` upload in 10 min).
  9. Rogue encrypted DNS bypass (DoH/DoT/DoQ bypassing the configured DNS resolver).
  10. Optional internal deception canary sensor (`+95` score on decoy access).
- **Graduated Responder (`responder.py`):** `40-69` Alert, `70-89` State Kill + 15m External Ban, `90-100` State Kill + 24h External Ban + optional CrowdSec push. Respects per-zone `disabled`/`monitor`/`enforce` modes, capped by the global mode: nothing is blocked unless the global mode is Enforce.
- **Storage & Forwarding:** Bounded SQLite WAL DB (`/var/db/karamazov/karamazov.db`, capped at 250 MiB with pruning) and optional structured RFC 5424 syslog export to the configured syslog server.

## 5. 5-Stage Active AV & Pre-Delivery ICAP (`karamazov-avd` + `karamazov-icapd`)

- Installed at `/usr/local/libexec/karamazov/karamazov-avd/` (`scanner.py`, `file_heuristics.py`, `clamd_client.py`, `quarantine.py`, `icap_server.py`).
- **5-Stage Pipeline (`scanner.py`, 25 MiB cap):**
  1. SHA-256 malware hash cache (MalwareBazaar + ThreatFox).
  2. TLSH fuzzy structural similarity hash (with pure-Python deterministic fallback).
  3. Deep static heuristics (`file_heuristics.py`): PE/ELF section entropy (`> 7.2`), suspicious API imports, OLE2/OOXML macros (`vbaProject.bin`), PDF active actions (`/JavaScript`, `/Launch`, `/OpenAction`, `/EmbeddedFile`), LNK/ISO/VHD/OneNote/HTA smuggling, script obfuscation, magic-vs-MIME mismatch, and zero-extraction ZIP/GZIP bomb guard (ratio `> 100:1` or depth `> 3`), fused with `karamazov-ml` GBDT.
  4. YARA scanner (`karamazov-compiled.yarc`, `timeout=5`, magic-anchored rules).
  5. ClamAV `clamd` (`zINSTREAM` over `/var/run/clamav/clamd.sock` or optional remote TCP host) configured with `OLE2BlockMacros yes`, `StreamMaxLength 25M`, `HeuristicScanPrecedence yes`, `AlertBrokenExecutables yes`, `AlertBrokenMedia yes`, `AlertEncrypted yes`, and `DetectPUA yes`.
- **RFC 3507 ICAP (`icap_server.py`):** Listens on `127.0.0.1:1344` for Squid `REQMOD` (exploit-class patterns: JNDI, SQLi, XXE, SSRF metadata, command injection, path traversal) and `RESPMOD` (5-stage AV + CDR-Lite active content blocking). Advertises `Preview: 4096` and `Allow: 204`, handles `0; ieof\r\n\r\n` without spurious `100 Continue`, drains post-`100 Continue` chunks, and computes exact `Encapsulated: res-hdr=0, res-body=<exact_len>` offsets.

## 6. Memory Budget

| Component | Budget | Notes |
|---|---|---|
| Suricata IPS (4 queues) | ~1.8 GiB | Inline `pf` divert port 8000 |
| ClamAV `clamd` | ~1.4 GiB | Local Unix socket (or remote TCP offload) |
| `karamazov-dpid` | < 128 MiB | 65,536-slot fixed LRU table, zero hot-path `malloc` |
| `karamazov-ml` | `~574 KiB` (`< 1 MiB`) | 64-tree iForest (`~511 KiB`) + 64-tree GBDT (`~63 KiB`) |
| `karamazov-avd`, `karamazov-icapd`, `karamazov-heuristics` | < 256 MiB | Combined Python daemons |
| `karamazov-enforcer` + `karamazov-watchdog` | < 64 MiB | Root IPC server + periodic self-test |
| `/var/spool/karamazov/filestore` (`tmpfs`) | 256 MiB | Hard `tmpfs` size cap, `noexec,nosuid,nodev` |
| **Total Peak Footprint** | **~4.1 GiB** | Comfortable on 8 GiB; offload or disable ClamAV on 4 GiB systems |

## 7. Installed File Layout on OPNsense 26.7

| Repo Source | Installed Target |
|---|---|
| `daemon/karamazov-dpid/karamazov-dpid` | `/usr/local/sbin/karamazov-dpid` |
| `daemon/karamazov-enforcer/karamazov_enforcer.py` | `/usr/local/libexec/karamazov/karamazov_enforcer.py` |
| `daemon/karamazov-heuristics/*.py` | `/usr/local/libexec/karamazov/karamazov-heuristics/` |
| `daemon/karamazov-avd/*.py` | `/usr/local/libexec/karamazov/karamazov-avd/` |
| `daemon/karamazov-ml/*.py`, `libkaramazov_ml.so` | `/usr/local/libexec/karamazov/karamazov-ml/` |
| `daemon/rules/suricata/karamazov-custom.rules` | `/usr/local/etc/suricata/rules.d/karamazov-custom.rules` |
| `daemon/rules/yara/karamazov-malware.yar` | `/usr/local/share/karamazov/yara/karamazov-malware.yar` |
| `opnsense-plugin/src/etc/inc/plugins.inc.d/karamazov.inc` | `/usr/local/etc/inc/plugins.inc.d/karamazov.inc` |
| `opnsense-plugin/src/etc/rc.d/karamazov_*` | `/usr/local/etc/rc.d/karamazov_*` |
| `opnsense-plugin/src/opnsense/*` | `/usr/local/opnsense/*` |
| Factory `.karamazovml` models | `/var/db/karamazov/models/{factory-default,active}.karamazovml` |
