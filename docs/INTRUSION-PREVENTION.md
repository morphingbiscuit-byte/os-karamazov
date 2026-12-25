# Intrusion detection and prevention on OpenWrt (`karamazov-ips`)

`karamazov-ips` compares the first packets of each connection with rules for known attacks on routers, cameras, storage
and web servers. It takes the place of Suricata or Snort on routers that have too little memory for them. On OPNsense,
Karamazov keeps using Suricata, and nothing changes there.

It is an optional package, off by default. It needs OpenWrt 23.05 or later and an x86-64, 64-bit ARM or ARMv7 processor.
There is none for MIPS, because Rust has no ready standard library for it. Releases carry the package for OpenWrt 25.12
on `aarch64_cortex-a53`; for another processor or release build it from source (see the README).

## Use

```sh
apk add --allow-untrusted ./openwrt-25.12_aarch64_cortex-a53_karamazov-ips-*.apk
uci set karamazov.main.ips=detect      # off, detect or prevent
uci commit karamazov
/etc/init.d/karamazov restart
karamazov status                       # block "ips": packets read, matches, connections cut off
```

- **detect** reads copies of the packets. It adds alerts to the findings and stops nothing.
- **prevent** holds the packets until they were read, and cuts off a connection that matches a rule with the action
  `drop`. It needs the mode Enforce. In Monitor it only detects.

Start with `detect` and look at the findings for some days. A connection is cut off alone: no address is banned because
of one alert. An alert is one kind of evidence for the behaviour engine, which still needs a second kind for a ban.

A connection that must not be cut off, for example to a server of yours that receives logs, can be an exception. Attacks
in it are still reported. A single rule can be switched off by the number that the finding shows. Both settings are also
on the settings page.

```sh
uci add_list karamazov.main.ips_exception='192.168.1.20'     # an address or a network, 64 at most
uci add_list karamazov.main.ips_disabled_rule='4551529'
```

An exception for an address on the internet counts only after the sender has shown that the address is its own. An alert
still counts as evidence against an address outside; to rule out a ban as well, add the address to "Never block".

Your own rules go into `/etc/karamazov/ips-local.rules`, one on each line, in the rule language of Suricata.
`karamazov-ipsd --rules FILE --check` says which rules it cannot use and why. A rule with an option that the program does
not know is left out as a whole, so it never matches more than its author meant. Rules of other providers are not part
of the package, because their licences differ from the licence of this project.

## How it works

1. nftables chains of their own (`ips_input`, `ips_forward`, `ips_output`, after the block lists) hand over the beginning
   of each connection: 1,000 packets when it was opened from the internet, 24 for calls from inside, 12 of the answers of
   your servers, 4 of a UDP exchange from the internet. The rest never leaves the kernel. Ports with encrypted traffic are
   skipped for calls from inside. UDP from inside, such as games and calls, is never read or held.
2. `karamazov-ipsd` puts TCP data in order, takes HTTP requests, TLS server names and DNS questions apart, and compares
   them with the rules. A second version of data that was already seen is dropped, so that a device cannot be shown
   something else than the program.
   Request bodies that are sent with gzip or deflate are read twice, as they are and unpacked, because some devices do not
   know the header.
   Data that a device throws away, because its timestamp is old or it has a signature nobody asked for, is not counted
   as read. In `prevent`, the mark for urgent data is cleared, because most programs leave such a byte out.
   Some devices do read it, so in `detect` it is searched as a second reading.
   When a packet is missing for more than a second, reading goes on behind it, and again from the gap if it comes late.
   Packets with a wrong checksum are passed on and counted as unreadable, because the receiver throws them away.
   A first packet that already carries data (TCP Fast Open) is read too. In `prevent`, at most 200 of these a second
   are let in from the internet; the others are dropped, and the caller repeats the request in the ordinary way.
3. An attack is answered with a reset in place of the packet. The device never sees the end of the request.

The first 60 packets of a connection pass before fw4 may offload it. After that, flow offloading works as before. When
Karamazov stops or the package is removed, fw4's own rule comes back. After a reload of fw4 by hand, it can take up to
five minutes until connections are read from their beginning again.

## Safety

- Written in Rust. The engine has no `unsafe` code; the program that talks to the kernel has it in one file.
- On OpenWrt it starts as the user `karamazov` with one right (`CAP_NET_ADMIN`, which the kernel asks for), never as
  root. In `detect` it gives up that right too. A system call filter allows what it needs, without starting programs or
  opening network connections.
- Every table, buffer and search has a fixed limit. `ips_memory` sets the memory for contents of connections.
  When it is full, the connections that hold most are forgotten first. An attacker with very many connections can still
  push out others.
- If the program is missing, crashes, or cannot keep up, packets pass. If one packet takes it more than two seconds of
  processor time, it ends and is started again.
- An alert says whether the sender proved that it is at its address. Without that proof, it does not count as evidence
  against the address, because the address may be made up.
- When a device of yours attacks an address outside, that address is the victim. The request is stopped in `prevent` and
  the device is named in the findings, but the address is not blocked and the alert does not count against it.

## Limits

- It knows known attacks only. Encrypted contents (HTTPS, HTTP/3) cannot be read; for these, the behaviour engine works
  with what can be seen from outside.
- Compressed answers, and request bodies in other formats than gzip and deflate, are not unpacked. HTTP/2 without
  encryption is not taken apart.
- At most 128 KB are unpacked for one packet and 2 MB for each second. What a request contains beyond that is not read;
  the status counts it (`skipped`).
- With flow offloading, at most about 60 packets of a connection are read. An attack that comes later in a connection is
  missed. Without it, the limits above apply.
- There is a limit to the work for one packet and for each second. An attacker who sends much data made to be slow can
  use it up, so that other packets pass unread. The status counts them (`skipped`). The other choice would be to hold up
  everybody's traffic.
- In `prevent`, a request is held until it was read. See the measurements below.
- Text that quotes an attack looks like the attack. Log collectors may receive such lines at the usual addresses of
  Elasticsearch, Loki, Splunk, Graylog, OpenTelemetry, Sentry and GitLab. At other addresses, and for web hooks and build
  servers that are called from the internet without encryption, a request that contains such a line can be cut off. Use
  HTTPS for these, an exception, or `detect`.
- `detect` sees copies and cannot decide which of two different versions of the same data a device used. It searches
  the likely ones. In simulated deliveries made to confuse it, it still missed a few attacks in 60,000 cases; `prevent`,
  which lets only one version through, missed none in 600,000.
- When a packet is missing, up to about 24 KB behind it are kept for reading in order. What arrives beyond that is read by
  itself, so an attack that is split exactly there can be missed in `detect`.

## Measurements

Made on 2026-12-23 and 24. The attacks and the ordinary requests were replayed or generated in a test network; nothing was
measured on a physical router or in a real network.

**Detection.** 163 attack requests that a botnet sent to honeypots, from a list published by Bitsight [1]. General rules
written before the list was read found 128 of them. After the list was read, rules for single devices were added; the
rules of the package find 158. This second figure shows that the list is covered, not how many new attacks are found.
The other 5 contain no attack data in the list or start harmlessly.

**False alarms.** 20,120 requests and answers made of texts about commands (manuals, scripts, forum-like posts, searches
that contain `wget` or `curl`), as the hardest case: 1 was cut off and 2 notices were written. Ordinary web traffic
contains few such texts.

Traffic between machines was generated as a second hard case: about a quarter of the log lines quote an attack, as the
log of an attacked web server does. Of requests from the internet to servers at home, 49 of 600 deliveries of logs were
cut off (269 before the addresses of log collectors were left out; most of the rest went to an address of their own),
28 of 700 requests to build servers, 169 of 500 web hooks, and none of 600 requests to router pages and 300 of people.
Nothing was cut off when the same requests went from home to the internet.

**Against Suricata 7.0.3 with the same 141 rules.** Suricata accepts the rules without a warning. On the attack list it
found 156 connections, all of them also found here. On the ordinary requests it reported 4 connections and
`karamazov-ips` 2 of these.

Forwarding between two network namespaces on one computer (4 processors, Linux 6.18), requests for 10 KB one after the
other, and one download of 1.5 GB:

| | Time of a request, median | 99th percentile | Download | Processor time, 4.5 GB | Memory |
| --- | --- | --- | --- | --- | --- |
| nothing | 118 µs | 309 µs | 23.2 Gbit/s | | |
| `karamazov-ips`, detect | 138 µs | 344 µs | 23.5 Gbit/s | under 0.01 s | 8 MB |
| `karamazov-ips`, prevent | 351 µs | 805 µs | 23.8 Gbit/s | 0.01 s | 8 MB |
| Suricata, every packet held | 397 µs | 825 µs | 1.5 Gbit/s | 24.61 s | 146 MB |
| Suricata, the same packets as `karamazov-ips` | 667 µs | 1,202 µs | 22.5 Gbit/s | 0.02 s | 147 MB |

Each figure is the middle one of three rounds. The rounds differ by up to a third, so small differences mean nothing.
This kernel has no queue for nftables; equal iptables rules took its place here. The router below used the real rules.

Suricata does more: it knows many more protocols, unpacks contents and writes detailed records. It is also faster for
each byte of text full of command words (1.3 s against 3.5 s for the 60 MB of the false alarm test).

An emulated router (official OpenWrt 23.05.6 x86-64 image in QEMU without hardware acceleration, one processor, 512 MB,
flow offloading on), four runs of 600 requests and six downloads:

| | Time of a request, median | 99th percentile | Download, Mbit/s | Memory |
| --- | --- | --- | --- | --- |
| off | 1.4 to 1.7 ms | 3.3 to 6.8 ms | 5,092 to 6,223 | |
| detect | 1.7 to 2.8 ms | 3.8 to 6.6 ms | 4,388 to 5,222 | 3 MB |
| prevent | 3.7 to 4.4 ms | 8.3 to 14.2 ms | 4,442 to 5,727 | 3 MB |

On the same router, with programs built for this test, `prevent` cut off attacks over IPv4 and IPv6, from outside and from
inside, and the harmless requests beside them passed. The device got nothing of the request, or only the part before the
attack was complete, and the reset it got was valid. The same held for an attack in a first packet with data, also while
2,000 such packets a second came from made-up addresses, and for attacks with a byte marked as urgent. Harmless
first packets with data were answered during that flood too. In `detect` and when switched off, everything passed.
Attacks in bodies with gzip and deflate were cut off too, exceptions let them pass, and a rule could be switched off.
Everything also passed after the package was removed. In an earlier test of this version, emulated 64-bit ARM and ARMv7
routers (OpenWrt 23.05.6) cut off and reported the IPv4 attacks in the same way; that was not repeated with the latest
changes, and speed was not measured there.

**Why it does not share the capture of `karamazov-dpid`.** The two need different packets. `karamazov-dpid` reads a copy
of every packet: 0.56 s of processor time for the same 4.5 GB and 89 MB of memory, against 0.01 s here. A copy also
arrives when the packet has already passed, so it cannot stop an attack.

**Hostile traffic.** Requests made to be slow took 50 to 100 µs a packet in the worst case, also when they were
compressed. The engine was given 5 million damaged packets and streams without a crash, and its expressions were
compared with Python's `re` in 160,000 random cases without a difference. The unpacker gave the same result as zlib for
about 9,000 random files, cut into pieces of six sizes, and took 1.2 million damaged files without a crash.

[1]: https://github.com/bitsight-research/threat_research/blob/main/rondodox/cve_poc_table.md
