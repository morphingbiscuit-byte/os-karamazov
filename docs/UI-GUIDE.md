# Web UI Guide: `Services -> Karamazov NGFW`

The Karamazov Web UI is implemented using native OPNsense Phalcon MVC controllers, Volt templates, Tabulator `UIBootgrid`, `configdStream` SSE, and a Lobby `BaseTableWidget` (`KaramazovStatus.js`). All untrusted network telemetry is rendered via DOM text nodes (`textContent`) with zero `innerHTML` sinks.

## 1. Lobby Dashboard Widget (`Karamazov NGFW Status`)

- Defined in `opnsense-plugin/src/opnsense/www/js/widgets/Metadata/Karamazov.xml` and `KaramazovStatus.js` (extending `BaseTableWidget`).
- Displays live **Service Status** (`Running` / `Stopped` from `/api/karamazov/service/status`), **Total Findings**, **High Severity**, **Blocked Actions**, and **Active Feeds** (from `/api/karamazov/threats/summary`), with a direct link to `/ui/karamazov/dashboard`.

## 2. Dashboard (`Services -> Karamazov NGFW -> Dashboard`)

- **Service Controls:** `Start All`, `Restart All`, `Stop All`, and `Save and apply` buttons. **Save and apply**, here and below each form, stores what is on the screen, runs the `karamazovctl.py validate` preflight, regenerates the templates and reloads the daemons. If a field is wrong, nothing is applied. **Save only** stores the settings for later.
- **Summary KPI Cards:** Total Findings, High Severity (`Score >= 70`), Blocked Actions, and Active Feeds.
- **Setup check:** read-only list of findings, problems first, each with the fix (Karamazov on/off and mode, zones, protected networks, rule priority, feed age, DNS blocking and Unbound, Suricata events, which DPI interfaces are watched and which are missing, nDPI, enforcer, the anomaly models, memory). **Check again** re-runs it (`GET /api/karamazov/service/health`).
- **Daemon Status Table:** Per-daemon status (`Running`/`Stopped`), PID, and single-service `Start` / `Restart` / `Stop` actions for `karamazov_dpid`, `karamazov_enforcer`, `karamazov_heuristics`, `karamazov_avd`, `karamazov_watchdog`, and `karamazov_icapd`.
- **Modules (`generalForm`):** switch off application detection (`dpiEnabled`), behaviour checks (`heuristicsEnabled`) or file scanning (`antivirusEnabled`, which also covers web proxy scanning). Switched-off daemons are stopped on Apply, skipped by Start All and hidden from the services list. DPI also stays stopped until at least one DPI interface is chosen.
- **Zones card:** read-only list of your zones with their mode and interfaces, plus `UNZONED`; **Edit zones** opens the Inspection page.
- **General Settings (`generalForm`):** Global Enable toggle, Global mode (`monitor` by default; zones set to enforce only block when this is `enforce`), ML Auto-Rollback toggle, and Memory estimate (MiB, default `4096`; a sizing estimate the Setup check and watchdog compare against, not an enforced limit). **Rule priority** (`first` by default) puts Karamazov's blocks ahead of every OPNsense rule; `last` lets your own rules match first. Protected networks are exempt either way. **Block bad domains in DNS** (`off` by default; `custom` = your Rules page domains, `all` = those plus the domain feeds) makes Unbound answer NXDOMAIN for listed domains in Enforce mode; **Most domains to block in DNS** caps the list (default 200,000).
- **Notifications:** an https address (ntfy as text, or Slack, Mattermost and Discord as JSON) that gets a message about new findings from a chosen score on, at most every five minutes; off without an address. `notifier.py` runs as the service user, follows no redirect and leaves addresses out unless **Include addresses** is on. **Send a test notification** uses the settings applied last.

## 3. Unified Threat Monitor (`Services -> Karamazov NGFW -> Threats`)

- **Live SSE Threat Stream:** Connects to `/api/karamazov/threats/stream` (`configdStream`) via browser `EventSource` with exponential reconnect backoff (`1s` to `30s`), pause/resume toggle, and a strict 200-row DOM FIFO cap (`MAX_STREAM_ROWS = 200`) plus bounded 1,000-entry deduplication (`MAX_SEEN_IDS = 1000`).
- **Historical Findings Grid (`Tabulator`):** Filterable by zone (the zones you defined, plus `UNZONED`), kind of check, and free-text search (backed by parameterized SQLite queries in `query_db.py`).
- **Incident, count and block reason:** repeats of a finding are counted on its row with the time last seen, findings of one device share an incident number, and a high score that did not block shows why.
- **Hint:** the device model found something unusual, and nothing else points to that device so far. Hints are listed and labelled, but the cards above do not count them.
- **False alarm:** silences this check for this device and destination for 7 days; marked again after it ended, for 30 and then 90 days. A finding more than twice as large is shown all the same. The **Silenced** list shows what is quiet and until when, also what several marks taught, with Undo. Marks on machine-learning findings also feed the automatic rollback.
- **Real attack:** confirms the finding. Similar behaviour is then reported earlier, on any device. This does not block anything. It ends a false alarm mark on the same finding, and can be taken back.
- **One-Click Actions:** **Block 15 min** and **Unblock** act on the address outside your networks, whichever side started the connection, via `/api/karamazov/threats/ban` and `/api/karamazov/threats/unban`.

## 4. Packet Inspection & Zones (`Services -> Karamazov NGFW -> Inspection`)

- **Zones table:** add, edit, toggle and delete your own zones. Each has a name (1 to 16 letters, digits or underscores; `UNZONED` is reserved), one or more interfaces (an interface belongs to one zone at most), a mode (`disabled`, `monitor` default, `enforce`, which only blocks once the global mode is Enforce), a web proxy scanning opt-in and a description. There are no built-in zones.
- **Traffic outside every zone** (`defaultMode`, default `monitor`): the mode for traffic that matches no zone, shown as `UNZONED`.
- `internalIsolationOptIn` (default off, so internal RFC 1918 hosts are never auto-banned).
- **Protected & Infrastructure Settings (`inspectionForm`):**
  - `dpiInterface` (the interfaces `karamazov-dpid` captures on, 16 at most; no default; each further one takes about 8 MB of memory).
  - `blockQuic`: Force-TCP Web toggle blocking outbound `UDP/443` on the interfaces of your zones in Enforce, while the global mode is Enforce too (internet-facing interfaces are skipped).
  - `enableIcap`: send web traffic from zones with web proxy scanning on through Squid to `karamazov-icapd`. Squid's ICAP rules are limited to the static networks of those zones; with none, ICAP stays off. The setup check warns when an interface of such a zone gets its IPv4 or IPv6 network from the provider, because its devices are then not scanned.
  - `clamdMode` (`local` Unix socket or `remote` TCP offload with `clamdHost` and `clamdPort`).
  - `dnsResolverIp`, `syslogServerIp`, and `protectedCidrs` (written to `/usr/local/etc/karamazov/protected-nets.conf`).

## 5. Applications (`Services -> Karamazov NGFW -> Applications`)

- **DPI Policy Rules Grid (`UIBootgrid`):** Add, edit, toggle, or delete Layer-7 `libndpi` policy rules (`dpiRule.xml` dialog):
  - `enabled` (`Enabled` checkbox)
  - `sid` (`Rule SID`, `9000000` to `9999999`)
  - `protocol` (`Application / Protocol`, `libndpi` protocol/category such as `TLS`, `QUIC`, `BitTorrent`, `SSH`, or `*`). In a Drop or Ban rule, the name of a protocol also means the applications that nDPI finds in it: a Drop rule for `TLS` covers Facebook over TLS. An Allow or Alert rule for `TLS` does not, so that it opens nothing that a later rule blocks.
  - `pattern` (`SNI / JA4 Match Pattern`, glob for TLS SNI / HTTP host, exact JA4 fingerprint, or `*`). `unreadable.invalid` matches connections whose server name cannot be told, for example because a part of it was sent twice with different content, or because its first packet came in IP fragments. In simulated web connections with 1 % packet loss this happened in about 1 of 1,500, and in about 1 of 200 connections that change from SMTP to TLS; use `alert` first.
  - `action` (`Action`: `allow`, `alert`, `drop_rst`, `ban`). `ban` blocks, for everybody and 15 minutes, whichever server a device reaches with that name. One device, or the owner of a listed domain, can thereby get an unrelated server blocked, so prefer `drop_rst`. An address of the firewall itself is never the target.
  - `priority` (`Priority`, `1` highest to `1000` lowest)
  - `vlanId` (`VLAN Tag Filter`, `1` to `4095`, or `0` for all VLANs)
  - `minRisk` (`Minimum nDPI Risk`, `0` to `65535`)
  - `description` (`Description`)
- Saving regenerates `/usr/local/etc/karamazov/dpi-policy.conf` via `karamazov-policy.rules` and validates rule syntax before reload.

## 6. Behaviour checks (`Services -> Karamazov NGFW -> Behaviour checks`)

- **Threshold Controls (`heuristicsForm`):** Alert Threshold (`40`), Short Ban Threshold (`70`, 15m TTL), and Long Ban Threshold (`90`, 24h TTL).
- **Per-Detector Enable & Sensitivity:** Independently tune Beaconing, DGA/DNS Tunneling, TLS checks, Domains New to the Network, Data Exfiltration Asymmetry, Rogue DoH/DoT/DoQ Bypass, and optional Internal Deception Canary sensors.

## 7. File scanning & Quarantine (`Services -> Karamazov NGFW -> File scanning`)

- **4-Stage Scanner Settings (`antivirusForm`):** Toggle YARA (`karamazov-compiled.yarc`), ClamAV (`clamd`) and CDR-Lite active content blocking. Configure `maxFileSizeMb` (`25` MiB cap) and `quarantineMaxMb` (`500` MiB ring buffer).
- **Quarantine Vault Table:** Displays SHA-256, filename, detection stage, heuristic score, timestamp, and file size. Supports **Delete** (single SHA-256 verified entry) and **Purge Vault**. Raw payload downloads are intentionally disabled in both UI and API.

## 8. Rules & Lists (`Services -> Karamazov NGFW -> Rules & Lists`)

- **Lists:** four text boxes, one entry per line: blocked IP addresses or CIDRs (pf table `karamazov_custom_ban`, both directions, ahead of your own rules), blocked domains (DNS, TLS SNI and HTTP host, subdomains included), blocked SHA-256 file hashes (file scanning stage 1) and local Suricata rules (sid 1000000 to 1999999, loaded as the "Karamazov local" ruleset). **Import file** appends the new lines of a text file to the selected list; **Download** saves it.
- **Save and check** saves, renders the lists into a folder of their own (`/usr/local/etc/karamazov/check`, which no service reads) and reports every skipped line with the reason (too broad, special-use range, protected network, bad syntax, duplicate sid). Nothing on the list ever overrides Protected networks.
- **Your feeds:** up to 32 HTTPS feeds of type IP, domain, SHA-256, Suricata or YARA. They download with the built-in feeds and pass the same size and format checks.
- **Move rules between firewalls:** export one JSON file with the lists, custom YARA rules, feeds and application rules; import it with **Merge** (adds only new entries; a YARA rule whose name you already have stays as it is) or **Replace** (swaps the parts that the file contains and leaves the others). An import is saved only if the whole file passes validation.

## 9. Policy, Feed Sync & 4-Level Rollback (`Services -> Karamazov NGFW -> Policy & Rollback`)

- **Level 1 (Local Zero-Day ML):** One-click rollback of `active.karamazovml` to `previous` or `factory-default`.
- **Level 2 (threat feeds, 20 on by default and 11 opt-in):** View active feed and Suricata rule counts, trigger an HTTPS-only atomic update with **Update now** (`/api/karamazov/policy/updateFeeds`), or **Rollback Feeds** (`/api/karamazov/policy/rollbackFeeds`).
- **Level 3 configuration snapshots**. Choose **Create snapshot** to save the following files when present: `karamazov.json`, `dpi-policy.conf`, `custom.yar`, `protected-nets.conf`, `pf-karamazov.conf`. Other rendered files are excluded. Only one restore can run at a time. The list keeps up to 20 entries, newest first. Select a UTC timestamp and inspect the file names before choosing **Restore files**. Cancel leaves the files unchanged. A restore checks every SHA-256 digest before replacing files individually. Files absent from the snapshot stay in place. Existing protected networks are never replaced. If their file differs, the restore stops before writing any files. Reconcile these protections before retrying.
- **After restoring**, run **Self-Test** and check the protected networks. Restore leaves running services and OPNsense `config.xml` unchanged. Applying settings regenerates files and can overwrite the restore. Reconcile the saved settings before applying them.
- **Level 4** is a whole-firewall restore from your hypervisor snapshot or an OPNsense configuration backup. See the [operations runbook](OPERATIONS-RUNBOOK.md).
- **Pre-Save Custom YARA Rule Validator:** Validates custom YARA source (`/api/karamazov/policy/validateYara`) against the 64 KiB cap, allowed imports (`pe`, `elf`, `hash`, `math`), balanced braces, no greedy `.*`/`.+` regexes, and required file-magic/`filesize`/offset or `>= 4`-byte literal guards. Changed rules are compiled when you apply, together with the feeds as last downloaded; Apply names the rules that could not be compiled.
- **Manual IP/CIDR Ban & Unban Form:** Client-side and server-side validated IPv4/IPv6 CIDR ban/unban controls with TTL and sanitized reason strings.

## 10. OpenWrt: `Services -> Karamazov` (LuCI)

- **Overview** says at the top when Karamazov is off, when its state cannot be read, and, under Setup check, which settings have no effect as they are (a package that is not installed, DNS questions without Log queries, blocking options in Monitor, entries of your lists that are left out, feeds that failed). It shows the mode, findings, high-severity findings, blocks, what it would have blocked in Monitor mode, and active bans; which services are running; whether the firewall table is loaded; the self-learning state (off, collecting with sample count and hours, learned model in use, or last attempt rejected); the device behaviour state (off, learning, or watching with the number of devices); and the number of active feeds and their last update. Below are the 50 most recent findings and up to 50 older ones with a score of 70 or more, with the names of your devices from the DHCP leases, how often each was seen, why it was not blocked and the buttons False alarm, Real attack and Block, and the blocked addresses, each with an Unblock button. The form above them blocks an address on the internet for an hour to 30 days, in Monitor too. False alarm marks are kept on flash and survive a reboot; the Silenced list shows them with their end date and Undo. Update feeds now starts a download in the background. The page refreshes every 10 seconds.
- **Settings** has seven tabs. General: enable, mode, "Watch every device for unusual behaviour" (on by default, alerts only) and "Learn what normal traffic looks like here". What to watch: finished connections, DNS questions (needs Log queries under Network -> DHCP and DNS), deep packet inspection and its interface. Blocking: the alert, short-block and long-block scores and lengths, internal blocking, and addresses never to block. DNS blocking: off, your list only, or your list and the domain feeds, an allowlist and a cap. Feeds and lists: update interval, opt-in feeds, feeds to turn off, and your own blocked addresses and domains. Notifications: as on OPNsense, with a test button. Training data: the question whether to share it (off by default), the next report, deleting what was sent, and an invitation code; see [TRAINING-DATA.md](TRAINING-DATA.md). Below the tabs, Zones sets a mode per network and My feeds adds HTTPS feeds of IP addresses or domains.

