# Architecture: Karamazov NGFW (`os-karamazov`)

This document describes the runtime architecture, packet/file dataflows, C11 and Python module boundaries, memory budget, and OPNsense 26.7 integration paths for `os-karamazov`.

## 1. Platform

- **Firewall:** OPNsense 26.7 (FreeBSD 15, amd64) with `pf`, `configd`, Phalcon MVC and Volt.
- **Interfaces:** any mix of physical, VLAN or VirtIO interfaces. You group interfaces into zones you name yourself under Services > Karamazov NGFW > Inspection; events are placed by Suricata's capture interface (`in_iface`), then by the zone interfaces' networks, else `UNZONED`; Active DPI listens on up to 16 interfaces you choose (typically the LAN interfaces, a trunk or a SPAN/mirror port). One that is missing or goes away does not stop the others. The choice limits what is inspected, not what is blocked: the block lists apply on every interface.
- **CPU:** any amd64 CPU. Release builds use a baseline `-O2` (`--cpu=generic`); `--cpu=v2`, `--cpu=v3` (AVX2/FMA) and `--cpu=native` are available when you build from source.
- **Packages:** releases ship `os-karamazov` (every component) and `os-karamazov-lite` (no Active DPI or file scanning, so no nDPI, ClamAV or YARA). Build your own mix with `--components`/`--without`.
- **Memory:** see [section 6](#6-memory-budget).

## 2. Two-Path Hybrid Packet & File Pipeline

Karamazov intentionally avoids Netmap on `vtnet` (which stalls VirtIO rings under load) and avoids chaining dual `ipfw` + `pf` divert hooks (FreeBSD `pf` state tracks a single divert target and fails closed when no listener is bound). Instead, traffic flows through two decoupled paths:

```mermaid
flowchart LR
    C[Devices on your networks] -->|DNS lookups| U[Unbound resolver<br/>Karamazov DNS block list]
    C --> PF[pf: karamazov anchor<br/>bans, feed and custom tables, QUIC block]
    PF --> S[Suricata IPS<br/>ET Open and other rule feeds, your rules]
    PF -. copy of traffic .-> D[karamazov-dpid<br/>nDPI + iForest]
    S -->|EVE events| H[karamazov-heuristics<br/>behaviour detectors + domain intel]
    S -->|carved files| A[karamazov-avd<br/>hash, static, YARA, ClamAV]
    Q[Squid, opt-in zones] --> I[karamazov-icapd]
    I --> A
    D --> H
    D -->|ban request| E[karamazov-enforcer<br/>only pfctl caller]
    H -->|ban request, escalating| E
    A -->|quarantine + ban| E
    E -->|add, kill states, restore| PF
    F[update_feeds.py<br/>31 HTTPS feeds] --> PF
    F --> S
    F --> U
    F --> A
```

The order a connection meets the layers: a name lookup is answered by Unbound first (NXDOMAIN for a blocked domain), then every packet meets the `karamazov` pf anchor (bans and blocklists, ahead of your own rules), then Suricata's inline rules. Application detection, behaviour checks and file scanning watch in parallel and send ban requests back through the enforcer, which is the only component allowed to change pf.

### Path 1: Inline Suricata IPS & Protocol Normalization
- `opnsense-plugin/src/etc/inc/plugins.inc.d/karamazov.inc` registers the `karamazov` `pf` anchor (`/usr/local/etc/karamazov/pf-karamazov.conf`) at the head of the ruleset with `quick` (or at the tail when **Rule priority** is `last`), so its blocks win over every OPNsense pass rule, and, for zones in Enforce, optional per-interface Force-TCP `block drop quick proto udp to port 443` rules via `karamazov_firewall($fw)`.
- Suricata overrides are written to `/usr/local/etc/suricata/conf.d/karamazov.yaml` via OPNsense's Jinja2 `+TARGETS` template engine. `/usr/local/etc/suricata/suricata.yaml` is never modified.
- Custom Suricata rules are placed in `/usr/local/etc/suricata/rules.d/karamazov-custom.rules` (plus feed-synced `karamazov-feeds.rules`) and exposed to OPNsense via `/usr/local/opnsense/scripts/suricata/metadata/rules/karamazov.xml`.

### Path 2: Out-of-Band Zero-Copy Active DPI (`karamazov-dpid`)
- Implemented in C11 under `daemon/karamazov-dpid/` (`main.c`, `flow_table.c`, `packet_parse.c`, `dpi_engine.c`, `policy.c`, `rst_inject.c`, `rst_helper.c`, `sandbox_linux.c`) and installed to `/usr/local/sbin/karamazov-dpid`.
- The packet parser exists twice with the same interface. The packages for x86-64 and ARM and the OPNsense package link the Rust version (`rust/crates/karamazov-packet`, no `unsafe` code; the thin C interface in `karamazov-packet-ffi` contains the only `unsafe` blocks). MIPS packages and builds without Rust use `packet_parse.c`. `tests/fuzz/fuzz_parity.c` requires the same answer from both for every generated frame.
- Opens `bpf(4)` via `pcap_open_live()` and pre-connects `/var/run/karamazov/enforcer.sock` before dropping privileges to `_karamazov` and entering a Capsicum sandbox (`cap_enter(2)`, `cap_rights_limit()`, `cap_ioctls_limit()`).
- FreeBSD refuses `sendto()` with an address in capability mode. On OPNsense a second process (`rst_helper.c`), which runs as `_karamazov` outside capability mode, therefore keeps the raw socket. It accepts from a pipe only 40-byte IPv4 TCP packets with exactly the RST and ACK flags and 148-byte IPv4 UDP packets that begin like a QUIC Initial packet, can open no files and start no processes, and ends with the daemon. Checked on FreeBSD 15 with `tests/freebsd_rst.sh`, which runs before every release build; not on an OPNsense appliance.
- Maintains a fixed, pre-allocated 65,536-slot cache-aligned (`_Alignas(64)`) LRU flow table (zero hot-path `malloc`/`free`) and a 256-entry precomputed `log2` LUT for Shannon entropy.
- Parses L2 Ethernet / 802.1Q / PPPoE / IPv4 / IPv6 (`ext_depth <= 8`) / TCP / UDP headers with strict bounds checking, also on interfaces without Ethernet frames (WireGuard, OpenVPN, PPP, Linux cooked capture; an interface of another kind is refused with a message), strips L2 headers before invoking `ndpi_detection_process_packet()`, and uses `ndpi_detection_get_sizeof_ndpi_flow_struct()`.
- Server names of TLS and HTTP connections over TCP are read by the daemon's own code (`read_name()`), also when the ClientHello or the request header comes in several packets, in several TLS records or out of order. It keeps up to 64 unfinished beginnings of 4 KiB each in one block of 296 KiB, which is taken off the memory limit for flows. Bytes are placed by sequence number. If a byte comes twice with different content, a gap stays open or the lengths are wrong, or an IP fragment leaves out a part, the name counts as `unreadable.invalid`, and a policy rule can match that name. The version of a TLS record may be anything below 0x1000, as for servers written in Go. An unfinished beginning is kept for two hours instead of two minutes if there is room.
- The two directions of a connection are two entries of the table that know each other and share one nDPI state, so nDPI sees requests and answers together. After 64 packets in both directions a connection that no rule is about is no longer inspected, except for packets that may begin another TLS, HTTP or QUIC message, and DNS.
- Names in QUIC versions 1 and 2 are read by code in the Rust parser (`quic.rs`, `initial.rs`), also when the ClientHello comes in many pieces, in several packets or after other packets. The first packets of QUIC are protected with keys that everybody on the way can derive (RFC 9001, RFC 9369). It keeps 128 messages, and the keys of 256 older ones, in 610 KiB, also taken off the memory limit. Without the Rust parser (MIPS) the names are those that nDPI finds.
- A QUIC connection that a rule blocks is ended with a protected CONNECTION_CLOSE packet to both sides, as TCP is ended with a reset. This works only while the connection begins: later packets have keys that nobody else knows. In a test with network namespaces and a real client and server, 30 of 30 connections were ended at each round trip time from 1 to 20 ms.
- IPv6 connections are ended too, on Linux only. FreeBSD does not send IPv6 packets with a foreign source address from a raw socket.
- Policy violations trigger dual-direction TCP RST injection, repeated for later packets of the same connection, and an IPC request to `karamazov-enforcer` for `pfctl -k` state kill and `<karamazov_ban>` insertion. Stopping or restarting `karamazov-dpid` never blackholes forwarded traffic.

### Path 0: DNS blocking (optional, `dns_blocklist.py`)
- With **Block bad domains in DNS** set and the global mode on Enforce, `karamazovctl reconfigure` and every successful feed update write `/usr/local/etc/unbound.opnsense.d/karamazov-dnsbl.conf`: your Rules page domains, then the domain feeds (HaGeZi Threat Intelligence Feeds by default), minus the DNS allowlist, capped at `dnsBlockMax`.
- The file is validated with `unbound-checkconf` and Unbound is restarted only when the content changed. It stops lookups before any connection starts, for every device that uses the firewall as its resolver.

## 3. Barebone Local Zero-Day ML (`karamazov-ml`)

- Implemented in `daemon/karamazov-ml/` with the Python standard library alone: `train_karamazov_ml.py` fits, writes, checks and scores models, `model_manager.py` promotes them and rolls them back.
- **Isolation Forest:** Up to 64 trees, `depth <= 8`, at most 511 nodes of 16 bytes each, 16 `float32` flow features.
- **Model Integrity:** `.karamazovml` binary files contain an 80-byte little-endian header (`AGML`, version, tree/node bounds, embedded SHA-256 over `header[0:48] + payload`). The SHA-256 and the shape of every tree are checked before a model is used.
- **Live scoring (1.2 and later):** `live_model.py` scores every finished flow with the active model. The cut-off comes from `calibration.json` for that model's SHA-256; without one, the factory default `0.78` applies. Findings (`ml_zeroday_flow`) score 50 to 65, so they alert and never ban on their own. Releases before 1.2 shipped the model without scoring live traffic. Since 1.5 this model is skipped while the device behaviour model is on and self-learning is off, because it reported none of 78 simulated attacks.
- **Self-learning (opt-in, `ml.self_learning`):** a reservoir of up to 4,096 unflagged flow vectors, sources kept as salted SHA-256 prefixes, each source capped at 2% of the reservoir. With at least 2,000 vectors spanning 24 hours, at most once a day: shuffle and split 70/15/15, fit a 32-tree isolation forest on the first part, set the cut-off at the 99.5th percentile of the second part plus 0.01, then call `ModelManager.promote_candidate()` with the last part as benign shadow traffic and planted anomalies as canaries. Promotion needs under 5% false positives and at least 80% recall; otherwise the active model stays and the reason is recorded in `self-learn.json`.
- **Device behaviour (`ml.adaptive`, on in the shipped OPNsense and OpenWrt settings):** `adaptive_model.py` keeps two sliding summaries per local device (600 s and 7,200 s) of 25 features in 10 families. Each value is compared with the device's own running mean and variance, shrunk towards a network baseline until the device has a history. The two most surprising families add up to the score. The cut-off is refitted continuously to a target of one alert a day, and a slow running total per device covers small departures that last for hours. Silent for 24 hours and until 200 windows are scored; the slow total also needs the device to have been seen for a day and in use for 6 hours. Findings (`ml_adaptive_device`) score 50 to 65, so they alert and never ban on their own. Repeats are muted per device and family for 1 to 6 hours, and similar alerts from many devices are folded into one, except scans.
- **Its bounds:** 512 devices on OPNsense; on OpenWrt 64 to 1,024 by the memory of the router (64 below 512 MB) or by `max_devices`; 256 known destinations per device. With every slot full on an x86-64 test container, 64 devices added 41 MB of memory and a 1.3 MB state file, and 512 devices added 212 MB and 8.6 MB. One event cost 47 to 87 microseconds there; nothing was measured on a router. State goes to `adaptive-state.json` in the model directory 10 minutes after start and then every 6 hours, to spare flash.

## 4. 4-Stage Telemetry & Heuristics (`karamazov-heuristics`)

- Installed at `/usr/local/libexec/karamazov/karamazov-heuristics/` (`engine.py`, `detectors.py`, `responder.py`).
- **Dual EVE Ingestion:** Primary non-blocking Unix stream socket (`/var/run/karamazov/eve.sock`) with automatic inode-tracked fallback tailing `/var/log/suricata/eve.json`, merged with `karamazov-dpid` telemetry on `/var/run/karamazov/dpi.sock`. Since 1.2 the engine always binds and reads `dpi.sock` (unless `dpi_sock` is set to an empty string); before that, the DPI daemon wrote to a socket that nothing listened on.
- **Detectors (`detectors.py`)**, led by a threat-intel domain match (your domain list scores 95, feed domains 88, parent domains included; a DNS-only hit never bans the resolver):
  1. Behaviour rules (`flow_rules.py`), which first learn what is usual. For 24 hours they note which destinations and ports each device uses, and report for a device only what points to an attack on any network (`_known_attack`); after that they judge contact with outside addresses until at least three devices have used the address and the first of them did so a day ago (since 2.0; before, one device was enough). A device that appeared after the learning day counts towards the three only when it is a week old. A beacon, upload or lasting contact that was only suspicious on the learning day is told once more if it goes on; other behaviour of that day is not reported again. Local destinations are judged until they are a day old, except for repeated logins, where the limit rises from 10 to 30 within ten minutes. Since 1.5.2 a destination reported for a beacon, an upload or a lasting contact does not become ordinary until 30 days after the last report, until it was reported for more than three devices, or until the finding is marked as a false alarm a second time, after the first mark ended. They cover:
     - regular contact (`>= 10` calls over 30 minutes, interval of 20 s or more, median deviation under 35% of the interval);
     - `> 10 MB` or many steady uploads within an hour with little coming back;
     - port scans and host sweeps, counted on connections without an answer where the source reports packets;
     - repeated logins and new remote-administration targets (`>= 4` in 2 hours);
     - the first use of an administration port (22, 135, 139, 445, 3389, 5985) from one zone to another, once per pair of zones; an attempt that is not answered does not become usual;
     - connections that stay open on a port that fewer than three devices use, floods, and an address that is tried 60 times and never answers;
     - a flood inside one connection (1 MB or more at 100 KB/s without any answer), and pings that carry far more than a check of the line needs (6 MB or 10,000 pings an hour);
     - many different long names under one domain.
     Three limits follow the network, because on a busy one the fixed limits report ordinary work (since 1.5.1). With 50 devices or more, a single upload is reported only when it is larger than what other devices here send to new addresses about once a day; that limit counts each device once a day and never exceeds 1 GB, and repeated uploads keep the fixed limit. A sweep to the internet needs more failed connections than recent answered ones on that port. When at least 5 devices, or 3% of them, get a new regular contact within an hour, the following ones join the network change incident, which never blocks.

     The watching rules (`stealth_rules.py`) read the same events after these. They keep only contacts that were new to the network and follow each for up to seven days, so they see what the hourly windows cannot: at least 6 visits of steady size over 6 hours or more, 16 even calls spread over 5 or more new addresses, a connection back within an hour of an inbound one, more new addresses than on the device's busiest of its last seven days, uploads of 2 MB in small parts or 10 MB over 4 or more addresses, and 20 long names a day under a new domain.

     Since 2.1 they also look for quiet botnet behaviour:
     - reaching for remote administration, file sharing or the maintenance ports of routers and cameras (2323, 5555, 7547, 8291, 37215) on more new local addresses in a day than usual for this device (at least 4 plus twice its busiest recent day), and many short, small connections to login services (at least 20 plus three times that day);
     - 12 even calls, at least 10 minutes apart, to at most 4 addresses that never answer; 8 ports of one local device that do not answer within a day; mail sent directly to 6 new mail servers in a day by a device that never did so before;
     - 16 calls of about the same size at even intervals to a service that is in use here, if the device began this within the last seven days and no other device calls the service like this;
     - calls of about the same size to such a service at any times, if they go on for 27 hours without a pause of more than 5 hours, under the same two conditions. After 24 hours the device counts as one that has this habit, so a program installed on several devices within three hours is not reported. A program that rests when its owner sleeps is not reported;
     - a connection to a new outside address within a minute of a TCP packet, or a UDP packet to a port below 1024, from it that this device did not answer, as a sleeping back door makes;
     - since 2.2, a connection to a new outside address within 10 seconds of a name lookup that a local device sent here and that was not answered, if this device answers no lookups, and a TCP connection within a minute of the first ping to an address nobody here had used, on a port that few devices use;
     - answers to pings that are together more than 100 bytes, and 22 bytes for each answer, larger than the pings, to or from an outside address, since 2.3. An honest answer repeats what was sent (RFC 792);
     - at least 500 MB and five times its busiest recent day sent to services in use. With 50 devices or more it must also exceed what every other device sent on any day of the past week.

     Their state goes to `stealth-rules.json` with the same hashes. With every slot full it added 6 MB of memory with 64 devices, 17 MB with 200 and 42 MB with 512, and state files of 0.9, 2.6 and 6.1 MB (x86-64 test container). The tables of 2.1 add up to 9, 27 and 70 MB of memory and 0.3, 0.9 and 2.1 MB of state to that. In a simulated company with 60 devices the whole process grew by 3 MB.

     Each table has a cap. At most 256 devices with 512 destinations each are kept unless the settings say otherwise (`ml.adaptive_max_hosts` sets the number of devices). State goes to `flow-rules.json` in the model directory as salted hashes.
  2. DGA & DNS tunneling (random-looking names that do not exist, at least 4 in 10 minutes; at least 3 long hexadecimal names under one domain in 10 minutes; NXDOMAIN/TXT/NULL bursts; on OpenWrt 20 names in 10 minutes that dnsmasq calls unprintable).
  3. First contact with a domain that nobody here has used, from a program that is no browser (by its JA4 fingerprint) or with several uploads at once. The first day only teaches which domains are ordinary, and since 2.6.1 they are remembered over a restart.
  4. Outside servers whose certificate names localhost and is signed by itself.
  5. Outdated encryption: TLS 1.1 and older.
  6. Port-protocol mismatch (`libndpi` classification vs destination port).
  7. Probing across zones and bursts of HTTP errors.
  8. Verdicts of the other parts: Suricata alerts of severity 1, antivirus verdicts, and nDPI risk of 150 or more.
  9. Rogue encrypted DNS bypass (DoH/DoT/DoQ bypassing the configured DNS resolver).
  10. Optional internal deception canary sensor (`+95` score on decoy access).
- **Incidents (`incidents.py`):** one incident per device, closed after 24 quiet hours. The same finding again within 7 days raises a counter instead of adding a row or a syslog message. Findings of the first day that ordinary services cause too, changes seen on most devices at once, and probes from the internet are each one incident. A finding of the device model alone is a hint: stored and labelled, not counted by the pages, and sent to the log server as information. It becomes an ordinary finding when a different kind of finding about the same device comes within 24 hours, when it was seen three times and goes on after a day, or when three devices show it within a day. Calls that go unanswered during an outage of the internet connection are one incident. Hints change nothing about blocks. An upload of up to 500 MB to one address, while the device exchanges data with addresses on ten or more other high ports within the hour, is also a hint, because file sharing programs do this. What several devices have done with neighbouring addresses since the first day is told once, and the others are hints. A false alarm mark (`marks.py`) silences one check for one device and one destination, up to twice its size, for 7, 30 or 90 days.
- **Attack memory (`attack_memory.py`):** remembers how confirmed attacks behaved: the kind of behaviour, the port where it matters, and rounded sizes or intervals, never an address. An attack is confirmed by the administrator (**Real attack**), or when an exact virus match, a threat list or a severe Suricata alert agrees with the rule that found it. Something that behaves alike is then reported with 40% of the usual evidence. A record can only make an alert earlier: it is no evidence of its own, never blocks and never hides anything. At most 256 records, each with at most three new early alerts a week, ending 180 days after the last match. A false alarm mark on an early alert removes the record behind it. Movement between local devices is left out, because it caused most of the extra alerts in the simulator.
- **What may block:** two different kinds of evidence about the same address within 24 hours, one of them a threat list, an exact antivirus match (hash, YARA, ClamAV) or a Suricata alert of severity 1. The behaviour rules and the model read the same connections and count as one kind. A protocol that does not fit the port does not confirm a threat list, because the list knows only the name and whoever owns a name can point it at any address. What forged packets can cause is no evidence: a port scan from outside counts only when the address was sent content over TCP here within a day, and a Suricata alert without a TCP connection (UDP, ICMP) about an outside address only when a device here called that address first. A domain on the administrator's own list needs no second kind, nor does a device of your own that touches a decoy, where blocking your own devices is switched on. Since 2.3 neither do two kinds of behaviour, if the administrator of an OpenWrt router switches on **Block password guessing and floods on behaviour alone** (`block_behaviour`, off by default; they are only reported then). Each leads to a block of 15 minutes at first, and only if the records come from the connection table of the Linux kernel, as on OpenWrt, and the router ends no tunnel without keys (GRE, IP in IP, 6in4, DS-Lite, VXLAN). OPNsense gets its records from Suricata, and there the same behaviour is reported and not blocked:
  - an outside address that guesses passwords (`login_rules.py`): at least 30 connections in ten minutes to SSH, FTP, Telnet, SMB, RDP or VNC, each no larger than a refused login. Looks at whether a port is open are smaller and do not count. It blocks only if the records prove that the service here sent content, because it does that for nobody who made up the source address: its answers have more than 140 bytes per packet, which no empty packet can have. Otherwise the finding is marked `unconfirmed`, is only reported, and does not count as evidence for another block. Ten such visits to 5 or more local addresses within an hour are reported and do not block, because somebody who looks after several servers does the same. IPv6 addresses of one /64 are counted together, but only an address with 30 visits of its own is blocked. An address to which the service sent much data before the short visits began is left alone, and so is one that already did this on the learning day; both are remembered over a restart. At FTP, whose files go over connections of their own, a connection to a high port of the same device excuses the next nine visits. Two slower ways are reported and never block by themselves. One is an address with 40 such visits within a day that this service of this device never sent more than a refusal in the last 30 days (SSH: 4,000 bytes of content). At SSH and FTP it is only a hint, because a script of the administrator can look the same. The other is 20 or more outside networks (/24, IPv6 /48) that each came to the same service at least four times within a day and were only refused, and that are at least three times as many as the networks that were served there. This is told after the service has been watched for a day. It names the last address and is no evidence against it. FTP is left out here, because its files go over connections of their own;
  - an outside address that a device here floods and that has never answered anybody here: 1,000 unanswered TCP connections to one port within a minute, by their start times. That is more than a web page can make a usual browser open. UDP does not count, because some programs send pictures or measurements without any answer.

  Neither looks at the kind of device, at a maker or at what the model learned. The finding records the reason as `block_reason`, and the attack memory learns nothing from such a block.

  Nothing blocks while learning, during a network-wide change, for resolvers, gateways and protected networks, for ports 53, 123 and 853, or for an address that three or more devices use, the first of them for more than a day, and that was not reported. The finding records the reason as `block_held`.
- **Graduated Responder (`responder.py`):** once the evidence allows a block, the score decides: `40-69` Alert, `70-89` State Kill + 15m External Ban, `90-100` State Kill + 24h External Ban + optional CrowdSec push. Respects per-zone `disabled`/`monitor`/`enforce` modes, capped by the global mode: nothing is blocked unless the global mode is Enforce. Its ban requests carry `escalate: true`, so the enforcer lengthens bans for repeat offenders (section 8).
- **Storage & Forwarding:** Bounded SQLite WAL DB (`/var/db/karamazov/karamazov.db`, capped at 250 MiB with pruning) and optional structured RFC 5424 syslog export to the configured syslog server.

## 5. 4-Stage Active AV & Pre-Delivery ICAP (`karamazov-avd` + `karamazov-icapd`)

- Installed at `/usr/local/libexec/karamazov/karamazov-avd/` (`scanner.py`, `file_heuristics.py`, `file_contents.py`, `clamd_client.py`, `quarantine.py`, `icap_server.py`, `scan_load.py`).
- **4-Stage Pipeline (`scanner.py`, 25 MiB cap):**
  1. SHA-256 lookup in your Rules page hash list and the hash feeds (opt-in MalwareBazaar); a hit is quarantined before any other stage runs. The files inside an archive or document are looked up too.
  2. Deep static heuristics (`file_heuristics.py`): PE/ELF section entropy (`> 7.2`), suspicious API imports, OLE2/OOXML macros (`vbaProject.bin`), PDF active actions (`/JavaScript`, `/Launch`, `/OpenAction`, `/EmbeddedFile`), LNK/ISO/OneNote/HTA smuggling, script obfuscation, magic-vs-MIME mismatch, and zero-extraction ZIP/GZIP bomb guard (ratio `> 100:1`, or more than 6 archives inside each other; more than 3 are suspicious), fused with `karamazov-ml` GBDT.
     Content that a format hides is read first (`file_contents.py`): the source of Office macros and what it does, old Excel macro sheets, links and fields that start something, files embedded in Office and RTF documents, PDF object streams (also with row filters, comments or misleading words in their description) and scripts, the files on ISO images, the arguments of shortcuts, and files that a web page or script carries as Base64. Embedded files are judged like files in an archive.
     Archives inside archives are followed by their content, whatever their names are. Files that can do harm come first, then small ones before large ones. Limits for one file: 512 files inside, the first 2 MB of each and 16 MB together, archives inside of up to 24 MB each and 64 MB together. What is beyond them is not looked at here; the log says so, and the other stages still judge the file, which is not refused for that. ZIP archives that only a tolerant program opens (bytes behind the end, a mark of a split archive in front, one odd entry) are read as well. Not read: 7z, RAR and CAB, ZIP files packed with Deflate64, Zstandard or PPMd, UTF-16 text without a byte order mark, VHD images (all of these are left to ClamAV and YARA).
  3. YARA scanner (`karamazov-compiled.yarc`, `timeout=5`, magic-anchored rules); a match blocks, so each rule needs several signs together and none that ordinary software also shows). The rules also read the files in an archive and what was packed in a document. Rules replaced by a feed update are taken up without a restart; rules that cannot be read do not replace good ones.
  4. ClamAV `clamd` (`zINSTREAM` over `/var/run/clamav/clamd.sock` or optional remote TCP host) configured with `OLE2BlockMacros yes`, `StreamMaxLength 25M`, `HeuristicScanPrecedence no`, `AlertBrokenExecutables yes`, `AlertBrokenMedia yes`, `AlertEncrypted yes`, and `DetectPUA yes`. An alert whose name begins with `Heuristics.` or `PUA.` (a password, a macro, a damaged picture, an unwanted program) is a suspicion with score 50: nothing is quarantined or blocked for it. If ClamAV hangs up, it is asked once more. If it fails, the verdict of the other three stages stands and the file passes unless they object; the log says so at most once a minute, and Setup check shows it for an hour.
- **Which files Suricata stores (no web proxy):** only unencrypted HTTP downloads that match a `filestore` rule in `karamazov-custom.rules`: programs, Office files, PDF, RTF, OneNote, shortcuts, archives (ZIP, gzip, bzip2, xz, tar, 7z, RAR, CAB), ISO images, scripts by name (`.ps1`, `.vbs`, `.vbe`, `.jse`, `.wsf`, `.hta`, `.bat`, `.cmd`), shell scripts that fetch and start a program, and pages that write a file. Other files are not scanned this way.
- **RFC 3507 ICAP (`icap_server.py`):** Listens on `127.0.0.1:1344` for Squid `REQMOD` (exploit-class patterns: JNDI, SQLi, XXE, SSRF metadata, command injection, path traversal; a hit refuses the request but cuts no connections, because any page can make its visitor send one) and `RESPMOD` (4-stage AV + CDR-Lite active content blocking). Advertises `Preview: 4096` and `Allow: 204`, handles `0; ieof\r\n\r\n` without spurious `100 Continue`, drains post-`100 Continue` chunks, and computes exact `Encapsulated: res-hdr=0, res-body=<exact_len>` offsets.
- **Pieces of files:** a piece cannot be judged, so Squid does not send `Range`, `If-Range` and `Request-Range` on for scanned clients. The server then answers with the whole file, which is scanned. An interrupted download then costs a whole transfer again; whether the client gets the rest from Squid or starts over depends on both. If a server sends a piece all the same (`206`), it is refused as unscanned. A video or download over plain HTTP that is larger than the limit is therefore refused also when the player asks for it in pieces.
- **Load limits (`scan_load.py`):** Up to 256 connections. One client gets at most a quarter of them, half of the memory for bodies (an eighth of the RAM, at most 512 MiB in all) and all but one of the scans at a time. Everything but plain text of up to 64 KiB is scanned in a process of its own (see `SECURITY-MODEL.md`, section 7), and small files have their own turn, so large ones do not hold them up. Of an upload the first 256 KiB are checked and the rest is passed on as it arrives. A download that is too large, too slow or cannot be scanned (also a ZIP archive that is damaged or cut off) gets a page that says so: Squid counts ICAP errors and would stop asking the scanner after ten of them. `tests/bench_icap.py` measures all this.

## 6. Memory Budget

| Component | Budget | Notes |
|---|---|---|
| Suricata IPS (4 queues) | ~1.8 GiB | Inline `pf` divert port 8000 |
| ClamAV `clamd` | ~1.4 GiB | Local Unix socket (or remote TCP offload) |
| `karamazov-dpid` | < 128 MiB | 65,536-slot fixed LRU table; the oldest connections are forgotten early when nDPI's data for them exceeds a sixteenth of the memory (8 to 64 MiB, including 296 KiB for unfinished server names) |
| `karamazov-ml` | < 1 MiB | The isolation forest; for the device behaviour model see section 3 |
| `karamazov-avd`, `karamazov-icapd`, `karamazov-heuristics` | < 256 MiB | Combined Python daemons; large downloads through the proxy add to it, see section 5 |
| `karamazov-enforcer` + `karamazov-watchdog` | < 64 MiB | IPC server without root and its root helper (OPNsense) + periodic self-test |
| `/var/spool/karamazov/filestore` (`tmpfs`) | 256 MiB | Hard `tmpfs` size cap, `noexec,nosuid,nodev` |
| Unbound DNS block list (optional) | ~50 MiB per 100,000 domains | Capped by `dnsBlockMax` (default 200,000) |
| **Total Peak Footprint** | **~4.1 GiB** | Comfortable on 8 GiB; offload or disable ClamAV on 4 GiB systems |

## 7. Installed File Layout on OPNsense 26.7

| Repo Source | Installed Target |
|---|---|
| `daemon/karamazov-dpid/karamazov-dpid` | `/usr/local/sbin/karamazov-dpid` |
| `daemon/karamazov-enforcer/karamazov_enforcer.py` | `/usr/local/libexec/karamazov/karamazov_enforcer.py` |
| `daemon/karamazov-enforcer/root_helper.py` | `/usr/local/libexec/karamazov/root_helper.py` |
| `daemon/karamazov-heuristics/*.py` | `/usr/local/libexec/karamazov/karamazov-heuristics/` |
| `daemon/karamazov-avd/*.py` | `/usr/local/libexec/karamazov/karamazov-avd/` |
| `daemon/karamazov-ml/*.py` | `/usr/local/libexec/karamazov/karamazov-ml/` |
| `daemon/rules/suricata/karamazov-custom.rules` | `/usr/local/etc/suricata/rules.d/karamazov-custom.rules` |
| `daemon/rules/yara/karamazov-malware.yar` | `/usr/local/share/karamazov/yara/karamazov-malware.yar` |
| `opnsense-plugin/src/etc/inc/plugins.inc.d/karamazov.inc` | `/usr/local/etc/inc/plugins.inc.d/karamazov.inc` |
| `opnsense-plugin/src/etc/rc.d/karamazov_*` | `/usr/local/etc/rc.d/karamazov_*` |
| `opnsense-plugin/src/opnsense/*` | `/usr/local/opnsense/*` |
| Factory `.karamazovml` models | `/var/db/karamazov/models/{factory-default,active}.karamazovml` |
| `scripts/OPNsense/Karamazov/dns_blocklist.py` output | `/usr/local/etc/unbound.opnsense.d/karamazov-dnsbl.conf` |
| Enforcer state (bans, repeat offenders) | `/var/db/karamazov/enforcer/bans.json` |
| Build choices | `/usr/local/share/karamazov/build.json` |

## 8. Enforcer State and Repeat Offenders

- The enforcer saves active bans and per-address escalation levels to `/var/db/karamazov/enforcer/bans.json` (atomic, `0600`, at most every 5 seconds and on shutdown).
- At start it restores unexpired bans, skips any address that is now protected, and makes `<karamazov_ban>` match exactly with one `pfctl -T replace`, so a crash or reboot neither loses bans nor leaves entries that never expire.
- Escalating bans: 15 minutes, 1 hour, 4 hours, 16 hours, 2.7 days, 10.7 days, then the 30-day cap, for an address that returns within 30 days of its last ban ending.

## 9. Setup Check

- `scripts/OPNsense/Karamazov/health.py` (configd `karamazov health`, API `GET /api/karamazov/service/health`, Dashboard card) reads the generated settings and the system and returns `ok`, `info`, `warn` or `fail` findings, each with a fix: on/off and mode, zones, protected networks, rule priority, feed age, DNS blocking and Unbound, Suricata EVE freshness, DPI prerequisites, enforcer socket and planned memory against RAM. It never changes anything.

## 10. OpenWrt port (22.03 and later)

The OpenWrt packages reuse the same Python daemons and the same C DPI engine. What differs:

| Part | OPNsense | OpenWrt |
| --- | --- | --- |
| Settings | `config.xml`, rendered by configd templates | `/etc/config/karamazov` (UCI), rendered by `karamazov render` into `/var/etc/karamazov/` |
| Firewall | pf tables in the `karamazov` anchor | nftables table `inet karamazov`, hooks before firewall4 (drops at priority -300, the rest at -100); sets `ban4/6`, `feed4/6` (networks), `feedip4/6` (single addresses), `custom4/6`, `protect4/6` |
| Events | Suricata EVE | `sources.py`: finished flows with byte counts, read from the kernel's conntrack events (or from `conntrack -E` when that socket is refused), `logread -f -e dnsmasq` (queries and NXDOMAIN answers), forwarded to `eve.sock` |
| DPI | `karamazov-dpid` on nDPI 4.8/5.0 | same binary from the `karamazov-dpid` package, OpenWrt 23.05 and later |
| Intrusion rules | Suricata | `karamazov-ips`, a program of its own in Rust that reads the first packets of each connection. Optional, OpenWrt 23.05 and later, not for MIPS. See [INTRUSION-PREVENTION.md](INTRUSION-PREVENTION.md) |
| DNS blocking | Unbound include file | `karamazov-dnsbl.conf` in dnsmasq's conf-dir (`local=/name/` lines packed to 1,000 characters), checked with `dnsmasq --test` before use |
| Feeds | every target | IP lists and domain lists only (`--targets pf_blocklist,domain_list`) |
| File scanning | `karamazov-avd`, ClamAV, YARA | not included |
| Services | rc.d scripts | one procd script with instances `enforcer` (root), `heuristics` (user `karamazov`), `collect`, `dpid`, `ips` and a one-shot first feed download. All but the enforcer run at nice 19: up to Linux 6.4 a busy kernel forwards packets in a process of normal priority, so analysis at that priority delays them |
| Web UI | Volt views | LuCI JavaScript views and an rpcd plugin (`luci.karamazov`) |

Storage: findings, feeds and the runtime ban list live in `/var` (RAM). The models, the learning reservoir and an hourly copy of the bans live in `/etc/karamazov/state` (flash), and the reservoir is saved at most hourly to limit flash writes.

Files: `/usr/libexec/karamazov/` (daemons and scripts), `/usr/share/karamazov/factory-default.karamazovml`, `/usr/sbin/karamazov` (command line), `/etc/init.d/karamazov`, `/etc/config/karamazov`, `/etc/karamazov/dpi-policy.conf`.

Builds: `.github/workflows/openwrt.yml` builds the packages in the official OpenWrt SDK containers for 22.03, 23.05 and 24.10 (`.ipk`) and 25.12 (`.apk`), and `karamazov-dpid` and `karamazov-ips` for one processor, `aarch64_cortex-a53`, on 25.12. Few compiled files keep the supply chain small. Other processors build them from source, see "Build the OPNsense and OpenWrt packages" in the [README](../README.md).

