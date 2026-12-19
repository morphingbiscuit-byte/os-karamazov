# os-karamazov: Karamazov NGFW plugin for OPNsense

`os-karamazov` adds next-generation firewall features to **OPNsense 26.7** (FreeBSD 15, amd64), all built from open-source components and managed from **Services > Karamazov NGFW**:

- **Active DPI** (`karamazov-dpid`, C11 + nDPI): application and TLS/QUIC SNI/JA4 classification on a mirror of your traffic, with per-rule alert, TCP reset or ban.
- **Local zero-day ML** (`karamazov-ml`): a small Isolation Forest for flows and a gradient-boosted model for files, signed with SHA-256 and rolled back automatically on false-positive spikes. No cloud, no GPU.
- **Behavioral heuristics** (`karamazov-heuristics`): C2 beaconing, DGA and DNS tunneling, newly registered domains, JA4+ mismatches, TLS downgrade and ECH hiding, port/protocol mismatch, lateral movement, exfiltration, rogue encrypted DNS and optional deception canaries, scored from Suricata EVE and DPI telemetry.
- **Active antivirus** (`karamazov-avd`, `karamazov-icapd`): a 5-stage scanner (hash cache, TLSH similarity, static PE/ELF/PDF/Office/archive heuristics, YARA, ClamAV) for Suricata file-store extracts and, optionally, Squid ICAP.
- **Threat intelligence**: 23 curated HTTPS feeds (17 on by default, 6 opt-in), verified and swapped in atomically.
- **Safe operation**: a privilege-separated enforcer is the only component that touches `pf`, your firewall's own addresses and private networks are never auto-banned, and four levels of rollback.

> **Status:** early release. It runs on a real OPNsense 26.7 firewall, but it has not been tested across many setups. Start in **Monitor** mode and read [Before you install](#before-you-install).

## Before you install

- **OPNsense 26.7 on amd64.** Other versions are untested; the package targets the FreeBSD 15 ABI.
- **Memory:** about 1 GiB for Karamazov itself, plus about 1.4 GiB if you use local ClamAV and about 1.8 GiB for Suricata. 8 GiB of RAM is comfortable; 4 GiB works with ClamAV offloaded or off.
- **Suricata (Services > Intrusion Detection)** should already be set up; Karamazov adds to it and never edits `suricata.yaml`.
- **Take a backup first:** System > Configuration > Backups, and a VM snapshot if your firewall is virtual.

Karamazov installs **disabled**, and its global mode starts at **Monitor**: it logs findings and blocks nothing until you choose **Enforce**.

## Install

On the firewall, as root (Console option 8, or SSH):

```sh
fetch -o /tmp/karamazov-install.sh https://raw.githubusercontent.com/morphingbiscuit-byte/os-karamazov/main/deploy/install.sh
sh /tmp/karamazov-install.sh
```

The script downloads the latest release, checks its SHA-256 against the release's `SHA256SUMS`, installs dependencies with `pkg`, creates the `_karamazov` service account and registers the plugin with OPNsense. Options: `--version X.Y.Z` for a specific release, `--file PATH` for a local build, `--no-deps` to skip `pkg install`. Read the script before running it: it is short.

Then, in the web UI:

1. Reload the page and open **Services > Karamazov NGFW**.
2. Under **Inspection**, add your zones: one row per network you want handled, with a name you choose (HOME, IOT, GUEST, SERVERS...), its interfaces and a mode. Add any address that must never be blocked to **Protected networks**, and pick the **DPI interface** if you want Active DPI (it stays off until you do).
3. Under **Dashboard > Modules**, turn off what your firewall does not need or cannot run: application detection (needs `ndpi`), behaviour checks (need Suricata) and file scanning (local ClamAV needs about 1.4 GiB of RAM).
4. On the **Dashboard**, enable Karamazov with the global mode on **Monitor** and choose **Apply**.
5. Under **Policy & Rollback**, run **Sync feeds**.
6. Watch **Threats** for a few days. When the findings look right, set the global mode to **Enforce**. Only zones set to enforce will then block.

### Fitting it to your network

Nothing in Karamazov assumes a particular layout:

- **Zones** are yours to define: any number, any names, one or more interfaces or VLANs each, each with its own mode (disabled, monitor, enforce) and an opt-in for web proxy scanning. Traffic is placed in a zone by the interface it arrives on, then by the networks on those interfaces. Traffic outside every zone shows as `UNZONED` and follows its own setting (monitor by default).
- **Modules** can be switched off one by one, so a small firewall can run only the parts it has room for.
- **Thresholds, detectors, feeds and file scanning** each have their own settings page.

Dependencies: `suricata` and `py313-sqlite3` are required. `ndpi` (Active DPI), `clamav` and `py313-yara` (antivirus stages) are optional: if your package mirror lacks one, the installer warns and that feature stays off.

## Upgrade and remove

Run the installer again to upgrade; feeds, the active ML model and your settings are kept.

```sh
sh /usr/local/share/karamazov/uninstall.sh          # remove the plugin, keep data in /var/db/karamazov
sh /usr/local/share/karamazov/uninstall.sh --purge  # also remove data, quarantine and the _karamazov account
```

## Build from source

You need a FreeBSD 15 (or OPNsense 26.7) build host with a C compiler for the native parts; the Python and PHP parts need nothing to build.

```sh
pkg install -y gmake python3 ndpi libpcap
gmake test                          # hygiene, C tests (ASan/UBSan when available), Python tests
HAVE_NDPI=1 OPT_FLAGS=-O2 bash deploy/build_pkg.sh
# -> dist/os-karamazov-<version>.tar.gz and dist/SHA256SUMS
sh deploy/install.sh --file dist/os-karamazov-1.0.tar.gz   # on the firewall
```

`OPT_FLAGS="-O3 -march=x86-64-v3 -flto"` gives a faster build for CPUs with AVX2 (not for Atom, Celeron J/N or other pre-AVX2 CPUs). On Linux, `make test` runs the full offline test suite without building the FreeBSD binaries.

## Documentation

- [Architecture](docs/ARCHITECTURE.md): pipeline, components, memory use and file layout.
- [Security model](docs/SECURITY-MODEL.md): trust boundaries, anti-lockout, feed and file handling.
- [Operations runbook](docs/OPERATIONS-RUNBOOK.md): monitor-to-enforce rollout, feeds, rollback and troubleshooting.
- [Web UI guide](docs/UI-GUIDE.md): every page under Services > Karamazov NGFW.
- [Development](docs/DEVELOPMENT.md): repository layout, tests and coding rules.

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md). Do not open public issues for them.

## License

BSD 2-Clause, the same license as OPNsense. See [LICENSE](LICENSE). Bundled rule files and feeds keep their own licenses; feed terms are listed in `feeds_manifest.json`.
