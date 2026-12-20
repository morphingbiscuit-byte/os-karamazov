# os-karamazov

Karamazov is a plugin that turns an OPNsense firewall into a next-generation firewall. It watches what is actually crossing your network (which apps, which servers, which files) and blocks what is known to be bad or behaves like an attack. Everything runs on the firewall itself, from open-source parts, with no cloud service and no subscription.

It works on **OPNsense 26.7** (amd64) and lives under **Services > Karamazov NGFW**.

## What it does

- Recognises applications and encrypted connections (for example Tor, BitTorrent or remote-desktop tools) and can log, reset or block them per rule.
- Spots attack behaviour in Suricata's events: malware calling home on a timer, data hidden in DNS, scans, lateral movement and unusually large uploads.
- Scans downloaded files in five steps, from a quick hash check through YARA rules to ClamAV, and quarantines what fails.
- Pulls in 27 public threat feeds over HTTPS (18 on by default, 8 you can opt into) and checks every download before using it.
- Runs a small machine-learning model locally to flag unusual traffic and files that no feed knows yet. It rolls itself back if a new model starts raising false alerts.
- Takes your own block lists, Suricata rules, YARA rules and feeds, and applies each one at the stage where it fits.

By default its blocks sit at the top of the firewall: they are checked before any of your own rules on every interface, so a pass rule cannot let a banned address back in. Your firewall's own addresses and any network you mark as protected are never blocked, whatever a feed, a rule or the model says.

> This is an early release. It runs on a real OPNsense 26.7 firewall but has not yet been tried on many different setups. It installs switched off and starts in Monitor mode, where it only logs.

## Before you install

- OPNsense 26.7 on amd64. Other versions are untested.
- Memory: about 1 GiB for Karamazov, plus about 1.4 GiB for local ClamAV and about 1.8 GiB for Suricata. 8 GiB of RAM is comfortable. On 4 GiB, use the lite package or point file scanning at a ClamAV server elsewhere.
- Suricata set up under Services > Intrusion Detection. Karamazov adds to it and never edits its main config.
- A backup: System > Configuration > Backups, and a VM snapshot if the firewall is virtual.

## Install

On the firewall, as root (console option 8, or SSH):

```sh
fetch -o /tmp/karamazov-install.sh https://raw.githubusercontent.com/morphingbiscuit-byte/os-karamazov/main/deploy/install.sh
sh /tmp/karamazov-install.sh          # full package
sh /tmp/karamazov-install.sh --lite   # or the lite package
```

There are two packages on each release:

| Package | Includes | Good for |
| --- | --- | --- |
| full | Everything above | Firewalls with 8 GiB of RAM or more |
| lite | Firewall blocking, feeds, your lists and behaviour checks; no app detection or file scanning | Small boxes and VMs |

The script downloads the release, checks it against the published SHA-256 sums, installs what it needs with `pkg` and registers the plugin. `--version X.Y.Z` picks a release, `--file PATH` installs a package you built, and `--no-deps` skips `pkg install`. The script is short; read it before you run it.

## First steps

1. Reload the web page and open **Services > Karamazov NGFW**.
2. On **Inspection**, add a zone for each network you want covered. You choose the names (HOME, IOT, GUEST...), the interfaces and the mode. Add anything that must never be blocked to **Protected networks**.
3. On the **Dashboard**, switch off any module your firewall does not need, turn Karamazov on with the mode left on **Monitor**, and choose **Apply**.
4. On **Policy & Rollback**, choose **Update now** to download the feeds.
5. Watch **Threats** for a few days. When the findings look right, set the zones you trust it with to **Enforce**.

Zones, modules, thresholds and feeds are all settings, so the same plugin fits a home network with one LAN or an office with a dozen VLANs. Traffic outside every zone shows as `UNZONED` and is only monitored unless you change that.

## Your own rules and feeds

The **Rules & Lists** page holds four lists you can type into or fill from a text file:

| List | Used by |
| --- | --- |
| IP addresses and ranges | The firewall, in both directions, before your other rules |
| Domains (subdomains included) | DNS, TLS and HTTP checks |
| SHA-256 file hashes | The first file-scanning step |
| Suricata rules | Intrusion detection, as the "Karamazov local" ruleset (enable it once under Intrusion Detection) |

Every line is checked when you save. Lines that are too broad, malformed or would hit a protected network are skipped, and the page tells you which ones and why.

You can also add up to 32 feeds of your own (IP, domain, hash, Suricata or YARA) by HTTPS address; they update with the built-in ones. To copy your setup to another firewall, export one rules file and import it there, either merged with what is already there or replacing it.

## Upgrade and remove

Run the installer again to upgrade. Settings, feeds and the active model are kept.

```sh
sh /usr/local/share/karamazov/uninstall.sh          # remove, keep data in /var/db/karamazov
sh /usr/local/share/karamazov/uninstall.sh --purge  # remove data, quarantine and the service account too
```

## Build it yourself

You need a FreeBSD 15 or OPNsense 26.7 machine with a C compiler.

```sh
pkg install -y gmake python3 ndpi libpcap
gmake test
bash deploy/build_pkg.sh --with-ndpi
sh deploy/install.sh --file dist/os-karamazov-1.0.0.tar.gz   # on the firewall
```

The build can be trimmed to what you need:

| Option | Effect |
| --- | --- |
| `--components=dpi,heuristics,av` | Build only these parts. Firewall blocking, feeds and your lists are always included. |
| `--without=dpi,av` | Leave parts out. |
| `--cpu=generic`, `v2`, `v3`, `native` | `generic` runs on any amd64 CPU. `v3` is faster on CPUs with AVX2 but will not run on Atom, Celeron J/N or older chips. |
| `--with-ndpi` | Include app detection (needs the `ndpi` package). |
| `--variant=NAME` | Add a suffix to the output file names. |

On Linux, `make test` runs the full test suite without building the FreeBSD binaries.

## More detail

- [Architecture](docs/ARCHITECTURE.md): how the parts fit together, memory use and file layout.
- [Security model](docs/SECURITY-MODEL.md): trust boundaries, rule order, lockout protection and feed handling.
- [Operations runbook](docs/OPERATIONS-RUNBOOK.md): going from Monitor to Enforce, feeds, rollback and troubleshooting.
- [Web UI guide](docs/UI-GUIDE.md): every page under Services > Karamazov NGFW.
- [Development](docs/DEVELOPMENT.md): repository layout, tests and coding rules.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

BSD 2-Clause, the same as OPNsense. See [LICENSE](LICENSE). Bundled rules and feeds keep their own licenses; feed terms are listed in `feeds_manifest.json`.
