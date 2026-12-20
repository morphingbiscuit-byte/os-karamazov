# os-karamazov

Karamazov is a plugin that turns an OPNsense firewall into a next-generation firewall. It watches what is actually crossing your network (which apps, which servers, which domains, which files) and blocks what is known to be bad or behaves like an attack. Everything runs on the firewall itself, from open-source parts, with no cloud service and no subscription.

It works on **OPNsense 26.7** (amd64) and lives under **Services > Karamazov NGFW**.

> This is an early release. It runs on a real OPNsense 26.7 firewall but has not yet been tried on many different setups. It installs switched off and starts in Monitor mode, where it only logs.

## What it protects against

| Threat | What Karamazov does |
| --- | --- |
| Known attackers, botnets and scanners | Drops their traffic in both directions using 11 public IP blocklists (Spamhaus, FireHOL, DShield, blocklist.de and others), checked before any of your own firewall rules. |
| Malware, phishing and scam domains | Optionally makes your DNS resolver answer "does not exist" for about 125,000 known-bad domains, so devices never connect. Lookups and TLS connections to those names are also reported. |
| Malware calling home | Spots devices contacting a server on a regular timer (command-and-control beaconing), cuts the connection and bans the server. |
| Data smuggled out | Flags data hidden in DNS lookups, random-looking generated domain names and unusually large uploads. |
| Attacks inside your network | Reports port scans and one device probing many others. It can also isolate an infected internal device if you allow that. |
| Malicious downloads | Scans files in five steps (hash lists, similarity to known malware, a static check of executables, documents and archives, YARA rules, ClamAV) and quarantines what fails. |
| Unwanted applications | Recognises apps such as Tor, BitTorrent or remote-desktop tools even on unusual ports, and can log, reset or ban them per rule. |
| Devices dodging your DNS | Reports devices that use their own encrypted DNS (DoH, DoT) instead of yours. |
| Attackers who keep coming back | Bans grow each time the same address returns: 15 minutes, then 1 hour, 4 hours, 16 hours, and up to 30 days. |
| Threats nobody has listed yet | A small machine-learning model on the firewall scores unusual traffic and files. Mark its wrong findings as false alarms and it switches back to the previous model once they pile up. |

## How it works

A connection meets the layers in this order:

1. **DNS** (optional). If the name is on a block list, the firewall's resolver answers that it does not exist and nothing else happens.
2. **Firewall blocks.** Banned addresses, the IP feeds and your own IP list are checked at the very top of the ruleset, so no pass rule can let them through.
3. **Suricata.** Your existing intrusion detection runs its rules inline, including Karamazov's feed rules and any Suricata rules you add.
4. **Watching in parallel.** Application detection, behaviour checks and file scanning look at copies of the traffic and Suricata's events, so a slow check never slows your connection.
5. **Response.** Depending on the score and the zone's mode, a finding is logged, its connection is cut, or the remote address is banned. Only one small privileged component, the enforcer, is allowed to change the firewall, and it refuses to ban anything protected.

Feeds update every few hours over HTTPS. Each download is checked before it replaces the current set, and the previous set is kept for rollback.

## Built-in safety

- It installs switched off, and the first mode is Monitor, which blocks nothing.
- The firewall's own addresses, any network you mark as protected, loopback, link-local and multicast can never be banned, whatever a feed, a rule or the model says. Feed entries that overlap them are removed before use.
- Addresses in private ranges are not banned automatically unless you turn on internal isolation.
- Bans are saved and come back after a restart or reboot. When the enforcer starts, it rebuilds the ban table from the saved list, so no ban outlives its time.
- The Dashboard's **Setup check** lists anything that is not working (feeds missing, Suricata not logging, no zones, DNS blocking without a running resolver, too little memory) with the fix for each.
- Four levels of rollback: the model, the feeds, Karamazov's config files, or the whole firewall from your own backup.

What it does not do: it does not decrypt HTTPS unless you set up web proxy scanning for chosen zones. DNS blocking only covers devices that use the firewall as their DNS server. It does not replace antivirus and updates on your devices; it adds a layer in front of them.

## Before you install

- OPNsense 26.7 on amd64. Other versions are untested.
- Memory: about 1 GiB for Karamazov, plus about 1.4 GiB for local ClamAV and about 1.8 GiB for Suricata. 8 GiB of RAM is comfortable. On 4 GiB, use the lite package or point file scanning at a ClamAV server elsewhere. DNS blocking adds roughly 50 MiB per 100,000 domains.
- Suricata set up under Services > Intrusion Detection, with EVE logging. Karamazov adds to it and never edits its main config.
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
| lite | Firewall blocking, feeds, DNS blocking, your lists and behaviour checks; no app detection or file scanning | Small boxes and VMs |

The script downloads the release, checks it against the published SHA-256 sums, installs what it needs with `pkg` and registers the plugin. `--version X.Y.Z` picks a release, `--file PATH` installs a package you built, and `--no-deps` skips `pkg install`. The script is short; read it before you run it.

## First steps

1. Reload the web page and open **Services > Karamazov NGFW**.
2. On **Inspection**, add a zone for each network you want covered. You choose the names (HOME, IOT, GUEST...), the interfaces and the mode. Add your admin network to **Protected networks**.
3. On the **Dashboard**, switch off any module your firewall does not need, turn Karamazov on with the mode left on **Monitor**, and choose **Apply**.
4. On **Policy & Rollback**, choose **Update now** to download the feeds.
5. Go back to the Dashboard and fix anything the **Setup check** marks as a problem.
6. Watch **Threats** for a few days. When the findings look right, set the global mode and the zones you trust it with to **Enforce**.
7. Optionally set **Block bad domains in DNS** to include the domain feeds. Add any domain that must keep working to the DNS allowlist on the Heuristics page.

Zones, modules, thresholds and feeds are all settings, so the same plugin fits a home network with one LAN or an office with a dozen VLANs. Traffic outside every zone shows as `UNZONED` and is only monitored unless you change that.

## Threat feeds

29 feeds are built in. 18 are on by default and 10 are opt-in (some need a free account key from the provider).

| Type | On by default | Opt-in |
| --- | --- | --- |
| IP blocklists | 11 | 4 (FireHOL level 2, Tor exit nodes, AbuseIPDB, HaGeZi IPs) |
| Suricata rules | 5 (ET Open, abuse.ch, OISF traffic ID) | |
| Domains | 1 (HaGeZi Threat Intelligence, about 125,000 domains) | 2 (HaGeZi medium, PhishTank) |
| YARA rules | 1 (YARA Forge core) | |
| File hashes and threat-intel platforms | | 4 (MalwareBazaar, VirusTotal lookups, MISP, AlienVault OTX) |

Since October 2026, abuse.ch serves URLhaus, ThreatFox and MalwareBazaar exports only to signed-in users, so those need your own key. The full list with licences is in `feeds_manifest.json`.

## Your own rules and feeds

The **Rules & Lists** page holds four lists you can type into or fill from a text file:

| List | Used by |
| --- | --- |
| IP addresses and ranges | The firewall, in both directions, before your other rules |
| Domains (subdomains included) | DNS blocking, and the DNS, TLS and HTTP checks |
| SHA-256 file hashes | The first file-scanning step |
| Suricata rules | Intrusion detection, as the "Karamazov local" ruleset (enable it once under Intrusion Detection) |

Every line is checked when you save. Lines that are too broad, malformed or would hit a protected network are skipped, and the page tells you which ones and why.

You can also add up to 32 feeds of your own (IP, domain, hash, Suricata or YARA) by HTTPS address; they update with the built-in ones. To copy your setup to another firewall, export one rules file and import it there, either merged with what is already there or replacing it.

## Upgrade and remove

Run the installer again to upgrade. Settings, feeds, bans and the active model are kept.

```sh
sh /usr/local/share/karamazov/uninstall.sh          # remove, keep data in /var/db/karamazov
sh /usr/local/share/karamazov/uninstall.sh --purge  # remove data, quarantine and the service account too
```

Removing the plugin also removes its DNS block list and restarts Unbound.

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
| `--components=dpi,heuristics,av` | Build only these parts. Firewall blocking, feeds, DNS blocking and your lists are always included. |
| `--without=dpi,av` | Leave parts out. |
| `--cpu=generic`, `v2`, `v3`, `native` | `generic` runs on any amd64 CPU. `v3` is faster on CPUs with AVX2 but will not run on Atom, Celeron J/N or older chips. |
| `--with-ndpi` | Include app detection (needs the `ndpi` package). |
| `--variant=NAME` | Add a suffix to the output file names. |

On Linux, `make test` runs the full test suite without building the FreeBSD binaries.

## More detail

- [Architecture](docs/ARCHITECTURE.md): how the parts fit together, with a diagram, memory use and file layout.
- [Security model](docs/SECURITY-MODEL.md): trust boundaries, rule order, DNS blocking, ban persistence and feed handling.
- [Operations runbook](docs/OPERATIONS-RUNBOOK.md): going from Monitor to Enforce, feeds, rollback and troubleshooting.
- [Web UI guide](docs/UI-GUIDE.md): every page under Services > Karamazov NGFW.
- [Development](docs/DEVELOPMENT.md): repository layout, tests and coding rules.

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

BSD 2-Clause, the same as OPNsense. See [LICENSE](LICENSE). Bundled rules and feeds keep their own licenses; feed terms are listed in `feeds_manifest.json`.
