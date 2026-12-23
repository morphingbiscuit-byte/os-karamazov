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
   Data that a device throws away, because its timestamp is old or it has a signature nobody asked for, is not counted
   as read. In `prevent`, the mark for urgent data is cleared, because most programs leave such a byte out.
   Some devices do read it, so in `detect` it is searched as a second reading.
   When a packet is missing for more than a second, reading goes on behind it, and again from the gap if it comes late.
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
- If the program is missing, crashes, or cannot keep up, packets pass. If one packet takes it more than two seconds of
  processor time, it ends and is started again.
- An alert says whether the sender proved that it is at its address. Without that proof, it does not count as evidence
  against the address, because the address may be made up.
- When a device of yours attacks an address outside, that address is the victim. The request is stopped in `prevent` and
  the device is named in the findings, but the address is not blocked and the alert does not count against it.

## Limits

- It knows known attacks only. Encrypted contents (HTTPS, HTTP/3) cannot be read; for these, the behaviour engine works
  with what can be seen from outside.
- Compressed request bodies are not unpacked. HTTP/2 without encryption is not taken apart.
- With flow offloading, at most about 60 packets of a connection are read. An attack that comes later in a connection is
  missed. Without it, the limits above apply.
- There is a limit to the work for one packet and for each second. An attacker who sends much data made to be slow can
  use it up, so that other packets pass unread. The status counts them (`skipped`). The other choice would be to hold up
  everybody's traffic.
- In `prevent`, a request is held until it was read. See the measurements below.

## Measurements

Made on 2026-12-23. The attacks and the ordinary requests were replayed or generated in a test network; nothing was
measured on a physical router or in a real network.

**Detection.** 163 attack requests that a botnet sent to honeypots, from a list published by Bitsight [1]. General rules
written before the list was read found 128 of them. After the list was read, rules for single devices were added; the
rules of the package find 158. This second figure shows that the list is covered, not how many new attacks are found.
The other 5 contain no attack data in the list or start harmlessly.

**False alarms.** 16,160 requests and answers made of texts about commands (manuals, scripts, forum-like posts, searches
that contain `wget` or `curl`), as the hardest case: 1 was cut off and 2 notices were written. Ordinary web traffic
contains few such texts.

**Against Suricata 7.0.3 with the same 141 rules.** Suricata accepts the rules without a warning. On the attack list it
found 156 connections, all of them also found here. On the ordinary requests it reported 4 connections and
`karamazov-ips` 2 of these.

Forwarding between two network namespaces on one computer (4 processors, Linux 6.18), requests for 10 KB one after the
other, and one download of 1.5 GB:

| | Time of a request, median | 99th percentile | Download | Processor time, 4.5 GB | Memory |
| --- | --- | --- | --- | --- | --- |
| nothing | 109 µs | 193 µs | 19.5 Gbit/s | | |
| `karamazov-ips`, detect | 139 µs | 267 µs | 18.7 Gbit/s | 0.01 s | 7 MB |
| `karamazov-ips`, prevent | 251 µs | 472 µs | 19.3 Gbit/s | 0.02 s | 7 MB |
| Suricata, every packet held | 359 µs | 680 µs | 1.4 Gbit/s | 26.42 s | 148 MB |
| Suricata, the same packets as `karamazov-ips` | 547 µs | 939 µs | 19.2 Gbit/s | 0.03 s | 147 MB |

Suricata does more: it knows many more protocols, unpacks contents and writes detailed records. It is also faster for
each byte of text full of command words (1.3 s against 3.5 s for the 60 MB of the false alarm test).

An emulated router (official OpenWrt 23.05.6 x86-64 image in QEMU without hardware acceleration, one processor, 512 MB,
flow offloading on), two runs of 600 requests and three downloads:

| | Time of a request, median | 99th percentile | Download, Mbit/s | Memory |
| --- | --- | --- | --- | --- |
| off | 1.34 and 1.38 ms | 3.5 and 3.2 ms | 5,469, 5,106, 4,885 | |
| detect | 1.73 and 1.72 ms | 5.2 and 5.0 ms | 5,396, 6,064, 6,302 | 3 MB |
| prevent | 1.94 and 1.87 ms | 4.2 and 4.4 ms | 6,138, 5,975, 6,055 | 3 MB |

On the same router, with programs built for this test: attacks over IPv4 were cut off in both directions, and an attack
over IPv6 from inside. The device got nothing of the request, and the reset it got was valid. In `detect` everything
passed. After the program was stopped or the package removed, everything passed too. Emulated 64-bit ARM and ARMv7 routers
(OpenWrt 23.05.6) cut off and reported the IPv4 attacks in the same way; speed was not measured there.

**Why it does not share the capture of `karamazov-dpid`.** The two need different packets. `karamazov-dpid` reads a copy
of every packet: 0.56 s of processor time for the same 4.5 GB and 89 MB of memory, against 0.02 s here. A copy also
arrives when the packet has already passed, so it cannot stop an attack.

**Hostile traffic.** Requests made to be slow took at most 56 µs a packet. The engine was given 5 million damaged packets
and streams without a crash, and its expressions were compared with Python's `re` in 160,000 random cases without a
difference.

[1]: https://github.com/bitsight-research/threat_research/blob/main/rondodox/cve_poc_table.md
