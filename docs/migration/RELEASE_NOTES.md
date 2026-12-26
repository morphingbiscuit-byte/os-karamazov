# Release notes

`PROGRESS.md` in this folder holds the evidence and the list of what was not verified.

## New in the next version

This version fixes the faults that a search of the whole code found. Please update, above all OPNsense in Enforce with an internet address from
the provider (DHCP or PPPoE): there, somebody on the internet could make Karamazov block the firewall's own address.

**Blocking**

- The internet address of the router itself is never blocked, also when the provider changes it, whether a rule, a threat list or your own list asks for it.
- Devices with public IPv6 addresses are treated as your own devices. They are no longer blocked, and attacks from them are judged like those of others.
- A listed address can no longer open a connection to a device under "Never block". Answers to that device still pass.
- In Monitor nothing is closed: no connections, and no QUIC.
- What you stopped stays stopped.
- A Karamazov service can no longer push an address that you blocked out of a full table.

**Threat lists**

- A faulty or hostile list can no longer block large parts of the internet, push the other lists out or switch rules off, and a list that blocks
  its own downloads goes away when you switch it off.
- Undoing an update holds until the next update, also after Apply.
- Your YARA rules take effect with Apply. Importing settings no longer damages them.

**Files**

- More kinds of archives are read, and damaged or oddly built ones no longer hide what is in them. When something could not be looked at, the log says so.
- Archives built to keep the scanner busy are recognised.
- Downloads through the web proxy are always scanned whole, so a download that is resumed may begin again. Over plain HTTP, files larger than the
  scan limit are refused.
- Ordinary searches are no longer taken for attacks. Files with a password and damaged ones are no longer called known malware.

**Intrusion prevention**

- Blanks before a request, unknown methods, a missing slash and very long first lines no longer hide an attack.

**Behaviour checks**

- Names with unusual characters no longer stop a check, and made-up packets from outside no longer count as proof.
- Password guessing is remembered over a restart.

**Web pages and settings**

- The Block button blocks the attacker, not the device that was attacked. Users who may only look can open the settings page and do not see the
  notification address.
- Uninstalling keeps the learned model.

**Shared training data**

- "Delete my data" also removes what was not saved or was just being sent. The preview shows the router number.
- The receiver withstands clients that stall, forgets routers after a year, and applies a deletion within two days, or two weeks when unusually many ask at once.
  Whoever runs a receiver has to update it with the steps in `training-server/README.md`.

**Application rules**

- A blocked connection can no longer go on because its first message came in an unusual order, in IP fragments, with an odd version number, or
  slowly. Such a connection is ended, or reported as `unreadable.invalid` if its server name cannot be told. A rule for that name closes the rest.
- A Drop or Ban rule for a protocol such as TLS now also covers the applications in it, for example Facebook, so it matches more than before.
  An Allow or Alert rule still means only what is shown under that name.
- A Ban rule never blocks an address of the firewall itself. It still blocks whichever server a device reaches with a listed name; prefer Drop.
- OpenWrt: one wrong line in `dpi-policy.conf` no longer turns off all rules. It is left out, and the overview and `karamazov status` say so.
- Questions of DNS over TCP are read, also the second one of a connection.

**Not tested:** a running OPNsense, a real router, and upgrading either of them. The changes were checked with the test suite, simulated attacks
and random input on Linux.

## New in 2.7.0

**New**

- Karamazov asks once whether you want to share training data for the device model. Nothing is sent until you say yes, and you can change the
  answer, see the next report and delete what was sent at any time. A report has numbers about how devices behave, without addresses, names,
  domains or times, and goes to a server of the maintainer. What is in it, who gets it and how false data is handled:
  [TRAINING-DATA.md](../TRAINING-DATA.md).
- This version only collects. No model has been trained on shared data yet, so sharing does not change what your firewall finds.
- The receiver and the training tools are in `training-server/`.

**Finding attacks**

- Slow password guessing from the internet is reported: one address that is refused 40 times within a day, or many networks that share the work
  with a few tries each. It never blocks by itself. From one address at SSH or FTP it is only a hint, because an administrator's own script looks
  the same. Of 400 simulated cases 398 were reported, before it was 1. Fewer than 40 tries a day from one address are still not found.
- Fewer false notices: 61 instead of 74 on four simulated home networks without an attack, 20 days each, that were not used for tuning. On six
  other networks 978 attacks were noticed as before. An upload of up to 500 MB during file sharing is a hint, devices that have called the same
  neighbourhood since the first day are one notice, and a service that answered for a day is no longer called one that never answers.

**Documentation**

- The README explains the rules and the device model step by step, with figures and their limits.

Not tested: sharing from a real router or a running OPNsense. It was used on an emulated OpenWrt 23.05 router and against the real server.

## New in 2.6.1

A release after a review of the whole code, with easier settings pages and a few new features. Settings that are gone had no
effect, or belonged to parts that were removed; the others are kept.

**New**

- Notifications: a message to your phone (ntfy) or to Slack, Mattermost or Discord when something serious is found. Off until you enter an address.
  Without a further setting the message has no addresses of your network in it.
- OpenWrt: a setup check on the Overview page names settings that have no effect as they are.
- OpenWrt: block an address from the Overview page or with `karamazov ban`, and see the names of your devices beside their addresses.

**Easier to use**

- OPNsense: Apply is now **Save and apply**. It stored nothing before, so a changed form was reported as applied while the old settings stayed in use.
  A form that could not be loaded is never saved.
- OPNsense: the menu entries Active DPI, Heuristics and Active AV are now called Applications, Behaviour checks and File scanning, as in the settings.
- Findings name the check in plain words instead of its internal name, and the filter on the Threats page is a list to choose from.
- OPNsense: the feed table shows the ID that "Skip these feeds" asks for, and why a feed failed.
- OpenWrt: when the state cannot be read, the page says so. It showed "Off" and "Nothing found yet".
- OpenWrt: block scores in the wrong order are refused in the settings.
- Install steps for OpenWrt that can be copied, with a check of the files.

**Security**

The first four limit what an attacker could do after taking over one of the services. No way to take one over is known.

- OpenWrt: the web page and the `karamazov` command give up root before they open the findings, the marks and the models. OPNsense did so
  already. Files that an earlier version made as root are handed over at the first start.
- OpenWrt: the enforcer, the engine, the collector and `karamazov-ips` can no longer make system calls that they do not need and that attacks on
  the kernel often begin with. This needs `procd-ujail` and `procd-seccomp`, which OpenWrt images normally include.
- The enforcer checks which user asks. Only root can lift a ban or reload a list, and the services can ban your own devices only when that is
  allowed in the settings.
- OpenWrt: the default model is copied at the start without following a link that a service could have put in its place.
- OPNsense: a banned or listed address could still reach the firewall itself, such as its VPN or web interface, because the firewall's own
  addresses are protected. What comes from such an address is now dropped wherever it goes.
- `karamazov-ips` could miss a known attack in requests of an unusual form that common web servers accept: kilobytes of empty lines first, a target
  with an unknown scheme, or contradicting lengths of the body. The same was true for a UDP packet with bytes behind its end, an IPv6 packet with
  more than eight extension headers, and a request that waited while many other connections filled the memory. These are read now.
- `karamazov-ips`: a body in chunks of blanks no longer takes many times the usual work.
- Services that keep their connections to the enforcer open can no longer stop root from lifting a ban, and only root can read the bans.
- Unpacking a feed has a limit on memory.
- Intrusion prevention for OpenWrt (`karamazov-ips` 2.6.0): a crafted web request could end the program. It restarts by itself and packets pass in
  the meantime, so an attacker could avoid inspection. Update if you use this package.

**Blocking and finding attacks**

- OPNsense: the built-in YARA rules got lost with the first feed update, because the updater looked for them in the wrong folder.
- One damaged file in a ZIP archive no longer hides the others from the scanner.
- OPNsense: rules under Applications are used in the order of their priority, a JA4 fingerprint as the pattern works, and up to 1023 rules can be on.
  With more than 255 none was used. Too many are now refused with a message.
- OPNsense: a ban by hand follows the setting for devices inside the network.
- OpenWrt: a network can be banned while an address in it is banned, and the other way round.
- A ban lasts as long as it was meant to when the clock is set. Changes of the last seconds before a restart are no longer lost.
- A ban holds when CrowdSec cannot be told about it.
- The findings are kept when another program reads the database while it is at its size limit, and a database that gets damaged is replaced without a
  restart.
- Made-up sender addresses and very fast logs can no longer fill the memory of a router.
- OpenWrt: protection stayed off when `/tmp` was full for a moment while the connection came back. The services now go on with their last files, and
  a failed start is tried again within five minutes.
- OpenWrt: the DNS servers entered in dnsmasq can no longer be blocked by a list or a ban. Only those of the internet connection were protected.
- OpenWrt: a stopped Karamazov stays without effect. The regular download could put the DNS block list back.
- OpenWrt: a full flash no longer damages the saved bans, the anomaly model or the list of scheduled jobs.
- OpenWrt: bans, false alarm marks and what was learned are kept when the firmware is updated with "Keep settings".

**Threat lists**

- A download that ends early is refused. It counted as complete before, and a shorter list replaced the good one.
- A list that really became much shorter is accepted once the last good copy is too old to be used. It was refused for ever before.
- One feed with a broken Suricata or YARA rule no longer stops the updates of all others: it is left out, or its last good copy is used.
- Odd lines in a list of domains are skipped, lists in the form of a hosts file work, and a list in which nothing can be read is reported.
- Going back to the previous lists reaches the firewall and Suricata at once.
- Building the DNS block list needs about a quarter of the memory. When dnsmasq could not be restarted, the next run tries again.
- OpenWrt: every dnsmasq gets the DNS block list, a guest network's own one too, and the list is removed from a folder of your own (`confdir`) as well.
- OpenWrt: up to 200,000 domains are blocked unless you set another limit (100,000 before; an existing setting stays). The setup check says how many
  the limit leaves out, and names entries of your lists that cannot be used.
- Downloads try the other addresses of a server when the first one does not answer.

**Web pages**

- Findings, services and the quarantine that cannot be read are reported. They looked like "nothing found" or "stopped" before.
- OpenWrt: the overview warns when the firewall table is not loaded, and says when a network is too small for self-learning.
- New findings no longer move the rows while you are about to use a button, so a click cannot block the wrong address.
- A second click on a button does nothing twice, long actions say that they are at work, and Enter in the search field searches.
- A page in a hidden tab asks for nothing.
- OpenWrt: the tables name each value on a phone, and long names no longer push the buttons out of the page. OPNsense: readable in a dark theme.
- OPNsense: a failed action shows its own error instead of "Execute error", snapshots that you made outlive the automatic ones, and the self-test no
  longer misses YARA rules where files are not scanned.

**Scanning downloads**

- Large and slow downloads through the web proxy are no longer cut off after ten minutes or half a minute while data still arrives.

**Installing**

- OPNsense: installing over an earlier version starts the services again with your settings, and uninstalling removes the settings of ClamAV and the
  rule files that Karamazov made.

**Other faults that are fixed**

- The feeds of AlienVault OTX and AbuseIPDB read their keys from `/usr/local/etc/karamazov/keys/`, as documented. AbuseIPDB is asked for a plain
  list, because its usual answer could not be read.
- Domains with an international ending (`xn--...`) are no longer dropped from feeds, from your own lists and from DNS blocking.
- Connections with TLS 1.0 and self-signed certificates for `localhost` are reported. Both checks existed and never matched.
- Domains that were seen before are remembered over a restart of the behaviour checks.
- A finding of the file scanner no longer makes the behaviour checks skip events that Suricata wrote to its log file.
- The buttons Block and Unblock on the Threats page act on the address outside your networks. For a connection from outside they named your own
  device, which the firewall refuses to block.
- The feed table shows the new state after an update, and the counts on the dashboard are at most a minute old.
- A connection that fails while it is accepted no longer ends the enforcer or the web proxy scanner.
- OPNsense: the scheduled jobs are written again after each apply, so that turning feed updates or notifications on or off counts at once.
- Monitor blocks nothing, as documented. The threat lists and your own blocked addresses were applied in Monitor too, on OPNsense and on OpenWrt.
  **If you rely on these lists, set the mode to Enforce.** Addresses you ban by hand are blocked in both modes.
- Messages to a log server carry the name of the machine. They all said `opnsense`, on routers too.
- OpenWrt: a new or removed entry of your own blocked addresses is used within seconds. Before, it took a restart.
- OpenWrt: feeds you turn on, turn off or add are downloaded at once instead of up to 12 hours later, and a first download that fails is
  repeated after 5, 15 and 60 minutes.
- OpenWrt: when another program clears the firewall, the table and its blocks are loaded again within five minutes. Before, a reload brought back
  an empty table.
- OpenWrt: the package leaves no compiled Python files behind when it is removed.

**Speed**

- Intrusion prevention: the most expensive packet of the tests takes about 2.3 ms instead of 8.5 ms.
- OpenWrt: asking whether the block table is loaded takes 3 ms instead of 277 ms with 50,000 entries. The overview page starts one program instead of four and
  opened in 2.4 instead of 8.7 seconds on an emulated router. Feeds are chosen by name.
- Quarantine: a new file takes 4.4 ms instead of 58 ms when 2,000 are kept.
- The self-test reads the whole database of findings once an hour, or while something is wrong, instead of every minute.
- These numbers are from one test computer, not from a router or firewall.

**Removed, because nothing used it or it had no effect**

- The library of anomaly detectors in Rust and C, which no program called, and the file model, which did not change any verdict.
- The settings Fail open, Suricata divert port and the anomaly threshold for files; the file comparison by TLSH and the VirusTotal lookup.
- The MISP CIRCL feed, which never delivered an entry because its index holds only titles, two entries that were always off (ClamAV's own
  database, which `freshclam` updates, and VirusTotal), and code for feed
  signatures that no feed has. 31 feeds remain, 20 of them on by default.
- Checks for data that no source delivers: domain fronting, fingerprints of the JA4 family other than JA4 itself, encrypted client hello and weak
  ciphers.

## New in 2.6.0

No setting has to be changed for the upgrade.

**Fewer false notices**

- What only the device model finds unusual is now listed as a hint. It is labelled, does not count as a finding on the overview, and goes to a
  log server as information (syslog severity 6) instead of a warning (4). It becomes an ordinary finding when a different kind of finding about
  the same device comes within a day, when it goes on for more than a day, or when three devices show it.
- Unanswered calls during an outage of the internet connection are one incident for the whole network.
- On six simulated networks without any attack, not used for tuning, false notices fell from 1.49 to 0.71 a day. On seven simulated networks with
  attacks, 218 of 241 attacks were told instead of 219; all of them are still listed as before. Some attacks are told later. Rules, lists,
  signatures and antivirus are told at once as before, and nothing about blocks has changed.
- If a rule on your log server looks for warnings of `ml_adaptive_device`, add severity 6 to it.

**Intrusion detection and prevention for OpenWrt (`karamazov-ips`)**

- A new optional package, off by default, compares the first packets of each connection with 141 rules for known attacks on routers, cameras,
  storage and web servers. Your own rules in the language of Suricata can be added. `docs/INTRUSION-PREVENTION.md` describes it.
- Choose off, detect or prevent in the settings page. Prevent cuts off a connection that matches a rule for an attack, and works only in the
  mode Enforce. Start with detect. The program bans no address. Its alerts count as evidence like those of Suricata on OPNsense, so a second
  kind of evidence about the same address can lead to a ban. An address that a device of yours attacks is never banned for it.
- Request bodies with gzip or deflate are unpacked and read. Addresses can be made exceptions, whose connections are reported and never cut
  off, and single rules can be switched off, both on the settings page.
- The program is written in Rust and runs as an ordinary user with one right, which it gives up in detect. If it is missing, stops or cannot
  keep up, packets pass.
- Between network namespaces on one test computer it needed 8 MB of memory and forwarded 23.8 Gbit/s in prevent; Suricata 7.0.3 with the same
  rules and every packet held needed 146 MB and forwarded 1.5 Gbit/s. A request of 10 KB took 351 microseconds instead of 118 without inspection.
- Of 163 attack requests in a published list of a botnet it finds 158, and 128 with the general rules that were written before the list was
  read. Of 20,120 harmless requests chosen to be hard, 1 was cut off.
- A web hook or log line from the internet that quotes an attack can be cut off when it is sent without encryption. The usual addresses of
  common log collectors are left out. The documentation lists what to do for the others.
- The code supports x86-64, 64-bit ARM and ARMv7 with OpenWrt 23.05 and later, not MIPS. It was not tested on a physical router.

**Fewer compiled packages for OpenWrt**

- `karamazov-dpid` and `karamazov-ips` are published for one processor and the newest OpenWrt only: `aarch64_cortex-a53` on 25.12. Few compiled
  files keep the supply chain small. `karamazov` and `luci-app-karamazov` stay available for every router with OpenWrt 22.03 or later.
- On another processor or release, build the two packages from source before you upgrade (see "Build the OPNsense and OpenWrt packages" in the README). An older
  `karamazov-dpid` beside a newer `karamazov` was not tested.

## New in 2.5.0

No setting has to be changed for the upgrade. A single interface chosen for packet inspection is kept.

**Choice of network interfaces**

- Deep packet inspection reads up to 16 interfaces at once. Choose them on OPNsense under Inspection and on OpenWrt under Settings, What to
  watch. An interface that is missing or goes away does not stop the others; the setup check and the overview name it.
- PPPoE, WireGuard and OpenVPN interfaces are inspected. An interface of an unknown kind is refused with a message.
- On OpenWrt a zone can name interfaces, and its mode can be Off, Monitor or Enforce. Findings of a zone that is Off are not stored.
- The choice limits packet inspection only: block lists, connection records and DNS checks cover every network. Do not choose a bridge
  together with its ports, because each connection would be reported twice. On OPNsense choose Apply when an interface has come back.
- With 1, 4 and 16 interfaces the inspector needs 29, 54 and 152 MB on a machine with 16 GB, and 29, 29 and 54 MB with 256 MB of RAM.

**Packet inspection**

- Website names in QUIC (HTTP/3) are read, also when the first message comes in many pieces. Rules that end a connection now work for QUIC while
  the connection begins, and on Linux for IPv6. FreeBSD ends no IPv6 connections. An address is banned only for a TCP connection.
- Ending a QUIC connection is a race with its handshake. On an emulated router the connection to the listed name was ended in 9 of 9 attempts
  with a server 20, 60 and 150 ms away, in 1 of 3 at 5 ms, and in none of 5 with a server on the next network. To be sure, block UDP port 443
  so that browsers use TCP.
- In nDPI's public test recordings (131,310 packets, nDPI's own lists taken as the truth) the application is recognised for 75.1 percent with
  nDPI 4.8 (OpenWrt; before 72.4) and 97.8 percent with nDPI 6.0 (FreeBSD; before 93.5).
- Most packets need 5 to 53 percent fewer instructions. Long QUIC connections need 13 percent more with nDPI 6.0, DNS 2 percent more, and the
  first packet of a QUIC connection about twice as many.
- Not covered: Encrypted Client Hello, QUIC versions other than 1 and 2, and QUIC on MIPS beyond the names that nDPI finds.

**Blocking**

- In Enforce, a finding about many addresses, for example an upload spread over many new places, could block an address with no evidence of
  its own after another address of the same finding had been blocked for a good reason. Each address now needs its own evidence. The fault
  was found in a simulated network and is also in 2.3.0 and older versions.

**File scanning (OPNsense)**

- The scanner reads what formats hide: macros and old macro sheets, links and fields that start something, embedded files, packed PDF objects,
  RTF objects, disc images, and files carried in web pages. Of 2,265 generated harmless stand-ins with this structure 2,265 are blocked
  (2.4.0: 195), and of 1,535 ordinary generated files none. Rules and stand-ins have the same author, and no real malware was used.
- Of 71,231 harmless files from published packages 16 are blocked (2.4.0: 17). A scan takes about half the time.
- Each untrusted file is scanned in a process of its own that can open no file, make no connection and start no program.
- New YARA rules from a feed update are used without a restart.
- PDF objects are read however their stream is described, for example with row filters, comments or misleading words. 1,157 PDF files from
  published packages got the same verdicts with and without this.
- 7z, RAR and CAB archives are left to ClamAV. Files under a password are judged by their names only. An encrypted PDF, also
  one that opens without a password, shows only what stands outside its encrypted parts.

## New in 2.4.0

No setting has to be changed for the upgrade.

- **Website names that arrive in several packets are read.** Application policies and the behaviour engine now see the server name of a
  TLS or HTTP connection when the first message is cut into several packets or TLS records. The buffers for this take 296 KiB, are
  allocated once at the start and are part of the existing memory limit.
- **A name that cannot be told is shown as `unreadable.invalid`**: bytes that came twice with different content, a gap that stays open,
  wrong lengths, or a first message of more than 4 KiB. A policy rule can match this name. In simulated web traffic with 1 percent
  packet loss, about 1 of 1,400 connections got it, so try a rule for this name with Alert first. No rule for it is set on its own.
- **A ban rule needs a connection that both sides have confirmed.** An application rule with the action Ban now bans an address only when it
  has acknowledged a number that our side sent. A packet with a made-up source address can no longer cause a ban. The connection is ended
  as before. For UDP, where the name comes in the first packet, and for a connection whose beginning was not seen, no address is banned.
- **The rules need less processor time and memory.** In simulated networks an event takes 6 to 18 percent fewer instructions than in
  2.1.0 (2.3.0 took 3 to 4 percent more), and the behaviour engine needs 86 MB instead of 97 MB with 211 devices. Findings and saved
  state are the same as those of 2.3.0 on 3.6 million simulated events.
- Not read are names hidden by Encrypted Client Hello, names in QUIC beyond what nDPI reads, and a second HTTP request inside one packet.
- **Strip active content** in the web proxy scanner refuses fewer harmless files. A PDF is refused when it starts a program, or when it runs a
  script and holds no form, and a script needs more than one suspicious sign. Of 697 PDF files from published packages 2 are refused
  instead of 81. The help text now says that the setting also blocks every program for Windows and Linux.
- The settings for VirusTotal are gone from the page: no version has ever made such a lookup. The documentation no longer says that files are
  compared with similar malware, because no list for that is supplied.

## New in 2.3.0

No setting has to be changed for the upgrade.

- **Password guessing from the internet is noticed.** This covers SSH, FTP, Telnet, SMB, RDP and VNC that can be reached from outside. A
  session that moves data within a day after guessing gives a notice of its own, because the password may have been found.
- **Blocking on this behaviour is optional and off.** 2.3 reports password guessing and floods, and does not block them by themselves. On
  OpenWrt, **Block password guessing and floods on behaviour alone** (`block_behaviour`) lets Enforce block them for 15 minutes at first:
  fast guessing at SSH and RDP (at FTP, Telnet and VNC it is mostly only reported), and an outside address that a device here floods
  over TCP and that never answered. It can shut out an innocent address, above all somebody who opens 30 short SSH
  connections in ten minutes from a new place, by a script or by hand: enter such addresses under **Never block** before you switch it on.
  `docs/SECURITY-MODEL.md` names the other harmless cases. On OPNsense,
  and on a router that ends a tunnel without keys (GRE, 6in4, DS-Lite, VXLAN), both are always only reported.
- On OpenWrt, connections to a forwarded port are now listed for the device behind it and no longer for the router's outside address.
- **The firewall service on OPNsense runs without root**, as `_karamazov_enf`. A small helper with root does only five things for it
  and checks each request again: addresses that you protected are refused there too, and the number of blocked addresses is limited.
- With the web proxy scanner in Enforce mode, ordinary web pages with a script in their head are no longer refused as disguised programs.
- Files beside the findings database that the service did not make are set aside at the start, and the behaviour engine tries again
  every five minutes when it cannot open the database. The setup check reports both.
- Saved bans or left-over files of any kind no longer keep the firewall service from starting.
- **Data hidden in answers to pings is recognised**, because a real answer is never larger than the ping. Answers of equal size are not
  recognised. The rule only reports.
- **Changed name servers are noticed.** When three devices begin within a day to ask an outside name server that nobody used before, one
  notice says so, because somebody may have changed the router's settings. Changing to a large public resolver gives no such notice.
  A change made in the router itself, while the devices go on asking the router, is not visible.
  The rule begins three days after the update.
- The notice about even calls to a service in use now says that new mail, weather and update programs do the same.

## New in 2.2.0

No setting has to be changed for the upgrade.

- **An internet outage is one notice.** When many devices lose their connections at the same moment, the list says so once instead of
  naming each device.
- **Fewer notices about administrators.** The devices that somebody administers inside the network are remembered apart from outside
  addresses, so a busy day outside no longer pushes them out of memory.
  In 75 simulated days of a company with 60 devices, two runs gave 160 and 179 false notices instead of 187 and 213 with 2.1.0. The
  five attacks in them were reported in the same minute as before, and no ordinary traffic qualified for a block.
- **Two more signs of a quiet back door**: a device that is no name server is asked something over UDP port 53, with or without an
  answer, and at once contacts a new outside address; and a connection to an address right after the first ping to it. In simulation, on one network used for development, 132 instead of 121 of 152 attack cases and 21 instead of 29 of 64
  harmless cases were reported. These findings only report, they never block.
- **The signs of a woken back door now work with real Suricata records.** Suricata writes the record of a connection 15 seconds to ten
  minutes after it has ended, so these rules, one of them new in 2.1.0, stayed silent. Both orders count now, and a test holds the
  records of real connections. On OpenWrt, where the kernel of 23.05 reports no start times, these signs do not work reliably.
- **Malware that calls a service already in use at irregular times** is recognised if its calls are about the same size and go on day and
  night. A harmless new program that does this on a single device can give a notice; it never leads to blocking by itself.
- **A flood inside one connection and data sent in pings** are noticed. Both only report.
- **Traffic inside tunnels can no longer lead to a block by itself** (OPNsense with Suricata), because a sender outside chooses the
  addresses in it. For the same reason, an outside address that touches a decoy port is reported and needs a second kind of evidence
  before it is blocked.
- **Threat feeds are downloaded and unpacked without root.** Each download runs in a process of its own, as `_karamazov_feed` on
  OPNsense and as `karamazov` on OpenWrt. Archives, JSON, CSV and YARA rules are read there as well. Root checks what comes back
  and installs it.
- Every feed, not only address and domain lists, keeps its last good copy when a download fails. When Suricata refuses a new rule list,
  only that list is put back. The other lists stay up to date.
- Fixed: a kept copy of a feed could contain networks that you protected after it was made.
- Fixed: a damaged self-learning file could stop the engine or the status command, and on OpenWrt links in its folder were followed.
  A clock that was ahead once no longer stops learning.
- Maintenance ports of routers and cameras (2323, 7547, 8291, 37215) count as remote administration inside the network.
- **The packet inspector has a limit on the memory for connections**: a sixteenth of the memory of the device, between 8 and 64 MiB.
  When it is reached, the connections that have been silent longest are forgotten. A flood of new connections can no longer take the
  memory of a small router.
- On OpenWrt, a service that ends unexpectedly several times is started again every time. It was left off after five times before.
- Fixed: the packet inspector ignored a stop while it was still loading.
- **The web proxy scanner on OPNsense divides its work among the clients.** Many slow or very large downloads by one device no longer
  make Squid stop asking the scanner. A download that cannot be scanned gives a page with the reason, and other clients keep being
  served. Large files are scanned in processes of their own. An ordinary page of 20 kB took 5 ms instead of 25 ms in our test.
- Fixed: binary uploads over 256 KB, such as photos, were often refused as command injection, and uploads over 25 MB failed. The first
  256 KB of an upload are examined, the rest passes.
- Fixed: a client on a slow line got a large scanned download cut off.
- The setup check reads the models and statistics only if they are ordinary files, and wrong values in them no longer end it.

## New in 2.1.0

No setting has to be changed for the upgrade.

- **Fewer repeated notices.** What many devices do on the same day (more connections than usual, many unanswered ones) is told for
  the first three devices and again when the 8th, 16th, 32nd and 64th follows. A regular contact, or a transfer that does not grow,
  with a neighbouring address of one already told gives no second notice. Repeated logins inside your network are always told.
  Everything stays in the list of findings. On the public recording of a university network (CTU-13, 67 hours) the three days gave
  80, 103 and 70 notices instead of 71, 219 and 96, and the infected computer was reported at the same hour (31). The rules were
  adjusted with this recording, so other networks may gain less. In 13 simulated months of a company with 60 devices, all
  31 attacks were reported as before, with 974 and 1,115 false notices instead of 1,160 and 1,395 (seeds 301 and 302). Part of that
  gain comes from the way the simulator gives services neighbouring IPv6 addresses.
- **Quiet botnets are recognised more often:** slow password guessing, slow port scans, calls for a control server that is gone,
  direct mail to many servers, new regular calls or very large uploads to a service that is already in use, and a connection back
  after an unanswered packet from outside. These rules only report. In simulation 90.5% of 600 quiet attacks were reported (73.2%
  with 2.0.0), and 70.0% of 200 cases from attack families that were not used for tuning (49.0%). Harmless look-alikes were reported
  more often as well (56.7% instead of 45.0%), mostly a first large upload to a cloud service.
- **Less processor time and memory.** The behaviour engine executes about 17 to 21% fewer instructions for each connection of a
  simulated company or office and needs 49 MB instead of 60 MB with 69 devices, 89 MB instead of 116 MB with 211. The packet inspector takes about 0.2 instead of
  1.2 microseconds for a packet of an unencrypted download. The OpenWrt package no longer needs `python3-decimal`.
- **Fewer rights on OPNsense.** The behaviour engine, the file scanner, the ICAP server and the watchdog no longer run as root
  but as the user `_karamazov`. The jobs of the web UI give up root before they open the findings, the models or the quarantine.
  The learned state, the database and the quarantine are handed over at the first start. The enforcer and
  the packet inspector still run as root, because they change the firewall and capture packets. This was tested on FreeBSD 15.0 and
  15.1, on the latter together with Suricata 8.0.9, not on an OPNsense appliance.
- Fixed on OPNsense: **the file scanner blocked ordinary files**: Windows programs with filler bytes that older compilers leave between
  functions, tools packed with UPX, a few core files of WordPress, PDF forms with scripts and small archives that pack very well. A
  match now needs several signs together. In published packages that were not used to correct the rules, blocked files fell from 10
  to 1 of 746 Windows programs, from 4 to 0 of 6,075 PHP files and from 3 to 0 of 484 PDF files. The same number of generated
  harmless stand-ins for bad files is blocked, which says little about real malware. The price: a program that is only packed, and a
  web shell in a larger file that first copies its input to a variable, are at most called suspicious and are left to ClamAV and
  the downloaded rules.
- Fixed on OPNsense: with a Python that lacks the fix for CVE-2025-8194, a damaged tar file could keep the file scanner busy without
  end. It now reads at most 4,096 entries of an archive.
- Fixed: a LibreOffice library was taken for a harmful file, because marks of Office macros also counted inside Linux programs.
- Fixed on OPNsense: a gzip file that was downloaded only in part, or that carries extra data at its end, could be blocked as an
  archive bomb, because its last four bytes were taken for its unpacked size. The scanner now unpacks the file, within a limit, to
  find out. Fifteen original OpenWrt 23.05.6 images, whole, cut in half and cut to three quarters, are no longer blocked.
- Fixed on OpenWrt: **no threat feed was downloaded** unless `python3-codecs` happened to be installed ("unknown encoding: idna").
  The package now works without it. After the upgrade, look for the number of active feeds in the status.
- Updating feeds needs far less memory. On an emulated OpenWrt router with 256 MB, lists of 59,308 addresses and 125,157 domains made
  the system run out of memory, which stopped the update. Now at least 30 MB stayed free, with app detection running. The lists are
  merged in files, the firewall takes them in parts once the updater has ended, and only one update runs at a time. On OpenWrt a list
  of more than about 8,000 addresses is therefore incomplete for a few seconds while it is replaced; connections to its
  addresses that were opened meanwhile are closed afterwards.
- Fixed on OPNsense: `deploy/install.sh` stopped halfway when an earlier version was already installed, because `cp -n` reports a
  file that it skips as an error on FreeBSD. It now finishes, and `uninstall.sh` also removes its switches in `/etc/rc.conf.d`.
- Fixed on OPNsense: the watchdog could take up to a minute to stop. Apply gives up on a service after 15 seconds, so it could
  end early, without the watchdog and without your new lists. The watchdog now stops at once, and a slow service is only reported.
- Fixed on OPNsense: a YARA rule file could contain `include` and so read other local files when it was checked, and a downloaded
  Suricata list could contain `pass` rules, which switch detection off. Both are refused. Your own Suricata rules may still use `pass`.

Known limits: those of 2.0.0 below. In addition, one device that keeps contacting neighbours of an address it was reported for
gives one notice as long as this goes on. One connection that stays open all day and one short upload through a messenger are not noticed.
While three other devices already cause many notices, an attack of a few hours that only the device model sees may appear in the list
without a notice (146 instead of 149 of 184 simulated attacks were told).
The rule about a connection back after an unanswered packet needs the records of connections in the order in which they began.
Suricata writes them when they time out, so with real records the rule usually stays silent. The simulated figures above, which come
from records in perfect order, are therefore too good for this kind of attack.

## New in 2.0.0

This version brings together the work since 1.5.0. The sections for 1.5.1 and 1.5.2 below hold the details of those steps.
No setting has to be changed for the upgrade.

New since 1.5.2:

- **Less delay on a busy router.** On OpenWrt the router now forwards packets before Karamazov analyses them. On an
  emulated router with a full processor, 0.7% of the round trips of a simulated game took longer than 16 ms (45.8%
  before), and no game packet was lost (2.8% before).
- **Fewer missed connections.** Karamazov reads finished connections straight from the kernel. At light load no
  event was lost any more (794 of 1,800 before). With the processor full, 82% of the connections were analysed (41% before).
- **Memory-safe packet reader.** The part of `karamazov-dpid` that reads network packets is written in Rust in the packages
  for x86-64, ARM and OPNsense. MIPS packages keep the C version. nDPI and libpcap are still C code.
- **New contacts are followed for up to seven days.** New rules report slow regular contact, contact that moves between
  addresses, connections back to an address that has just connected in, and uploads split into small parts. Of 10,000
  simulated attacks 79.7% were reported (57.4% before). These rules only report.
- **The file scanner looks inside archives** (zip, tar, gzip, bzip2, xz) with fixed limits, and recognises more ways to
  disguise a script. Scanning a mixed set of ordinary files takes about twice the processor time.
- Fixed: the file scanner could block an ordinary Office file with macros, because three letters of a script command
  occurred by chance in its compressed data.
- Fixed: with public addresses on your own devices, an attack from outside could block the attacked device instead of the
  attacker, both by the behaviour engine and by an app rule with the action Ban. The enforcer now refuses automatic blocks of
  addresses inside your zones.
- Fixed on OPNsense: when Suricata restarted, the behaviour engine read its whole log file again and lost what it was following.
- Fixed: a port and protocol mismatch was reported for traffic that Suricata had not recognised and for application names such
  as "youtube" on port 443.
- Fixed: one list that failed its check, for example because Suricata needed more than 30 seconds to test its rules, held back
  every other list. Each list is now checked and replaced on its own.
- Fixed: after all feeds of a kind were switched off, their old entries stayed blocked.
- Fixed: domains from the optional OTX and MISP feeds were not compared with the list of domains that must never be blocked.
- Fixed: IPv6 packets with a HIP or Shim6 header inside a TLS connection made nDPI lose about 2 KB of memory for each
  connection. Someone who can send IPv6 traffic through the firewall could use up its memory over time. 1.5.2 and
  earlier versions with app detection switched on are affected.
- Fixed on OPNsense: the web proxy scan did not unpack downloads sent with `Content-Encoding: deflate`, `br` or `zstd` and called
  them clean. gzip and deflate are now unpacked and scanned, the proxy asks servers for gzip only, and a download that cannot be
  unpacked gets a block page (Monitor mode only logs it).
- Fixed on OPNsense: the scanner for files that Suricata stores never learned who sent a harmful file, and could remove a slow
  download half written, so that it was not recognised. Harmful files are now reported with their addresses. **In Enforce mode
  this scanner can therefore now block the sender**, which it never did before.
- Fixed on OPNsense: Suricata refused four of the supplied rules (command injection in a request body) because of a character that
  was not escaped. They work now.
- Fixed on OPNsense: a request with a very long character reference was not checked by the web proxy filter.
- Fixed on OPNsense: `karamazov-dpid` could not send the TCP resets of a blocking app rule, because the FreeBSD sandbox refuses
  them. A small separate process now sends them and accepts nothing else (checked on FreeBSD 15). The ban itself was not affected.
- Fixed: a file rule took 75 ordinary Linux programs, `tar` and `vim` among them, for malware. None of 4,490 programs on a test system
  matches now. In exchange the rule no longer reports packed device malware that shows nothing but a shell name and `dup2`.
- **False alarm marks end.** The first mark lasts 7 days, then 30, then 90 when it is given again. **Silenced** lists every mark
  with Undo.
- **Real attack** button: a finding that was right can be confirmed. Similar behaviour is then reported earlier. This never
  blocks anything.
- An outside address counts as ordinary only after three devices use it. Before, one device could make its server ordinary by
  contacting it once and waiting a day.
- **Common attacks are reported during the first day**, while Karamazov still learns. Suspicious contacts of that day are
  checked again later, mostly on the second day, which can add a few notices. Nothing is blocked earlier than before.
- Fixed: a server name in a later HTTP request of the same connection, with a final dot or with a port was not compared with the
  rules, and floods and uploads on port 53 were not judged.

Since 1.5.0, in short:

- Two security audits with 22 findings; 19 are fixed and three are reduced ([1.5.1](../SECURITY-AUDIT-1.5.1.md),
  [1.5.2](../SECURITY-AUDIT-1.5.2.md)).
- App detection works on OpenWrt 23.05 and 24.10, where it recognised nothing before 1.5.2.
- Monitor mode covers the file scanner and the web proxy filter (1.5.1).
- Each OpenWrt service has only the rights it needs, and listed addresses are dropped before connection tracking (1.5.2).

Simulated company network of 60 devices over 13 months (396 days, about 17.9 million events for each seed), the same traffic for
both versions:

| | 1.5.2, seed 301 | 2.0.0, seed 301 | 1.5.2, seed 302 | 2.0.0, seed 302 |
| --- | --- | --- | --- | --- |
| Simulated attacks reported | 15 of 15 | 15 of 15 | 16 of 16 | 16 of 16 |
| False notices | 1,035 | 1,160 | 1,159 | 1,395 |
| False notices per day after the first month | 2.6 | 2.9 | 3.0 | 3.6 |
| Days without a false notice | 73 | 55 | 88 | 64 |
| Share of all notices that concern an attack | 3.5% | 3.8% | 2.9% | 3.1% |
| Ordinary traffic that qualified for a block | none | none | none | none |
| Highest memory use of the test program | 203 MB | 247 MB | 218 MB | 267 MB |

**2.0.0 gives 12% and 20% more false notices than 1.5.2 in this simulation**, about as many as 1.5.1 did. This is the price of the
new rules, which find more of the slow and hidden attacks. With 200 devices (seeds 205 and 206) 32 of 32 attacks were
reported, with 5 and 9 notices in two ordinary days (3 and 9 with 1.5.2).

Known limits:

- All detection figures come from simulated traffic and compare versions. They do not predict a rate on a real network, and
  most notices in the long simulations are false alarms.
- On open networks with much file sharing, expect more notices: on the public recording of a university network (CTU-13, 67 hours),
  2.0.0 gave 71, 219 and 96 new incidents and escalations on the three days, 1.5.2 gave 1, 138 and 71. Nothing qualified for a block, and
  the infected computer was reported at the same hour (31).
- Still missed: connections inside a service that the network already uses, one connection a day, and much quiet botnet
  behaviour (25% reported in the simulation).
- With flow offloading switched on in the OpenWrt firewall, app detection sees only the first packets of a connection.
- The file scanner treats an archive that unpacks to more than 100 times its size as malicious, so an empty disk image or table can
  be stopped. The optional ICAP server refuses files above 25 MB, also when a page reaches this size only once unpacked, and
  downloads that a server sends as `br` or `zstd` although only gzip was asked for.
- If Suricata writes the record of a stored file more than two seconds late, the file is still scanned but its sender is not known.
- One of 4,162 ordinary Linux programs, a LibreOffice library, is still taken for a harmful file.
- An XDP packet filter was measured and not added; the reasons are in [`docs/BENCHMARKS.md`](../BENCHMARKS.md).
- Not tested on a physical router or an OPNsense appliance.

## New in 1.5.2

Upgrade is recommended for everyone, above all on OpenWrt.

- **Fixed: app detection on OpenWrt 23.05 and 24.10 recognised nothing.** With the nDPI version of these releases every protocol
  stayed switched off, so rules for applications had no effect. This was the case in every earlier version.
- A second audit found twelve issues; nine are fixed and three are reduced. Severities and known limits are in
  [`docs/SECURITY-AUDIT-1.5.2.md`](../SECURITY-AUDIT-1.5.2.md).
- Fixed: a full disk or a damaged findings database stopped the behaviour engine. It now goes on without storing, or with a
  new database.
- Fixed: an address that appeared on a list was blocked for new connections only. Open connections are now cut too.
- Fixed: a server that the behaviour rules had reported counted as ordinary after a day, so the next infected device was not
  reported for it. A reported server now stays reported for 30 days, unless you mark the finding as a false alarm.
- Fixed: a false-alarm mark on a small spread or scan also silenced a much larger one from the same device. It now covers
  at most twice the marked number of addresses or ports.
- Fixed: an alert flood could push the evidence of a real incident out of the database.
- OpenWrt: each service runs with only the rights it needs, and the reader of connection and DNS log lines no longer runs as
  root. `karamazov-dpid` filters its own system calls on Linux.
- Traffic from a listed address is dropped before the router tracks the connection, and single addresses are in a
  faster set that needs less memory.
- Fewer repeated notices: after an upload to an address block was reported, others to the same block are reported from the
  next day only when they are more than twice as large.
- Installing a new `karamazov-dpid` package now restarts the service, and its status is written on a quiet network too.

Simulated company network of 60 devices over 13 months (396 days, about 17.9 million events for each seed), the same
traffic for both versions:

| | 1.5.1, seed 301 | 1.5.2, seed 301 | 1.5.1, seed 302 | 1.5.2, seed 302 |
| --- | --- | --- | --- | --- |
| Simulated attacks reported | 15 of 15 | 15 of 15 | 16 of 16 | 16 of 16 |
| False notices | 1,216 | 1,035 | 1,346 | 1,159 |
| False notices per day after the first month | 3.1 | 2.6 | 3.5 | 3.0 |
| Days without a false notice | 52 | 73 | 63 | 88 |
| Most false notices on one day | 33 | 43 | 49 | 51 |
| Share of all notices that concern an attack | 3.0% | 3.5% | 2.6% | 2.9% |
| Ordinary traffic that qualified for a block | none | none | none | none |
| Highest memory use of the test program | 203 MB | 203 MB | 216 MB | 218 MB |

Most notices are therefore false alarms in this simulation: about 30 for each one that concerns an attack. The worst
days are those of an outage or a change of provider. Notices about regular contact roughly doubled, because a reported service is
now reported for up to four devices; notices about uploads fell by more than three quarters.

With 200 devices (seeds 205 and 206) 32 of 32 attacks were reported, with 3 and 9 notices in two ordinary days.

[`docs/BENCHMARKS.md`](../BENCHMARKS.md) describes the method and its limits.

- The simulated company was built by the same people who wrote the rules. The number of notices on a real company
  network is not known.
- With flow offloading switched on in the OpenWrt firewall, app detection sees only the first packets of a connection and
  misses many names. Use one or the other.
- Not tested on a physical router or an OPNsense appliance.

## New in 1.5.1

Upgrade from 1.5.0 is recommended, above all on OPNsense with file scanning or app detection.

- A security audit of the repository found ten issues, all fixed here. The report with severities and known
  limits is [`docs/SECURITY-AUDIT-1.5.1.md`](../SECURITY-AUDIT-1.5.1.md).
- Fixed: a crafted ZIP file could stop the file scanner until it was restarted.
- Fixed: `karamazov-dpid` lost its connections to the enforcer and the behaviour engine a few seconds after start,
  so its bans and reports did not arrive. It now also names the outside address, whichever way a packet travels.
- **Changed: Monitor mode now covers the file scanner and the web proxy filter.** Before, they cut connections and
  refused downloads in Monitor mode too. They now record what they would have stopped. Quarantine still works.
- Fixed on OpenWrt: a taken-over service user could have become root through folders that it shared with root.
- One bad or very slow feed no longer stops the update of the others.
- The behaviour rules suit larger networks. A single upload, a sweep to the internet and a slow change are judged
  by what is usual on the network, and a service that moves is one incident instead of one per device.
- New check: the first use of an administration port (SSH, RPC, SMB, RDP, WinRM) from one zone to another. It
  replaces a check that reported every use.
- OpenWrt: the number of devices that are learned follows the memory of the router, 64 below 512 MB up to 1,024
  at 4 GB. The option `max_devices` sets it by hand. LuCI says when there are more devices than the limit.

Simulated company network, random seeds not used for tuning. 1.5.0 was measured on seeds 205 and 206, 1.5.1 on seeds
205 to 207, all with 200 devices, and on seed 208 with 400:

| | 1.5.0, 200 devices | 1.5.1, 200 devices | 1.5.1, 400 devices |
| --- | --- | --- | --- |
| Simulated attacks reported | 32 of 32 | 48 of 48 | 16 of 16 |
| Notices on the first day | 74 | 1 | 1 |
| Notices per ordinary day after learning | 39 to 48 | 2 to 5 | 7 |
| Notices on the day of a new application | 39 and 72 | 6 to 13 | 7 |
| Notices on the first day with another internet provider | 63 and 87 | 8 to 9 | 14 |
| Ordinary traffic that qualified for a block | none | none | none |

On the simulated home network of about 20 devices, 1.5.1 reported 52 of 52 attacks (seeds 61 to 64) with about two
notices on an ordinary day. In slower and quieter versions of the same attacks it reported 45 of 52, one fewer than 1.5.0.

- The simulated company was built by the same people who wrote the rules. The number of notices on a real company
  network is not known.
- Not tested on a physical router or an OPNsense appliance.

Upgrade: what 1.5.0 learned is kept. On OpenWrt with app detection switched on, run `/etc/init.d/karamazov restart` after
the upgrade: installing the package does not restart a running `karamazov-dpid`.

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
