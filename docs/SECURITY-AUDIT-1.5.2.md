# Security and performance audit for 1.5.2

The second source review of the repository, with fuzzing, hostile traffic and fault tests. The project reviewed its own
code, so this is not an independent audit. It adds to the [audit for 1.5.1](SECURITY-AUDIT-1.5.1.md), which describes the
attack surface; what that report lists as checked is not repeated here.

## Findings

| No. | Severity | Finding | Present in 1.5.1 | State |
|---|---|---|---|---|
| 1 | High | With nDPI before version 5, which OpenWrt 23.05 and 24.10 use, `karamazov-dpid` recognised no application and no server name. These nDPI versions start with every protocol switched off, and the program never switched them on. Rules for applications had no effect there. | yes | fixed |
| 2 | High | A damaged findings database (after a power cut, for example) stopped the behaviour engine at every start. A full disk stopped it at the next cleanup, and before that a finding that could not be stored prevented the evaluation of later findings from the same event. | yes | fixed |
| 3 | Medium | An address that appeared in a threat feed or on the own list was blocked for new connections only. A connection that was already open and handled by flow offloading went on. | yes | fixed |
| 4 | Medium | On OpenWrt the settings asked for `no_new_privs`, but procd applies it only to services that it starts through `ujail`, so it had no effect. The enforcer and the event collector had every right of root. | yes | fixed |
| 5 | Medium | The findings database deleted its oldest rows first. A flood of alerts, which an outside address can cause, could therefore push out the evidence of a real incident. | yes | fixed |
| 6 | Medium | Made-up source addresses could fill the table of learned devices and push out settled ones, which then had to be learned again. | yes | fixed |
| 7 | Medium | An outside address that the behaviour rules had reported counted as ordinary after 24 hours like any other. A second device that contacted the same control server was then not reported by these rules, and a match on a threat list for that address did not block. | yes | reduced |
| 8 | Medium | One false-alarm mark on "reached for remote administration on 4 local addresses" silenced the same device for any number of addresses later, as in the spread of ransomware. The same held for marked scans. | yes | reduced |
| 9 | Low | `karamazov-dpid` had no limit on its system calls on Linux. A flaw in it or in nDPI would have had every call of the service user. | yes | reduced |
| 10 | Low | On an interface without traffic `karamazov-dpid` never wrote its status, so the status page could not tell it from a stopped service. | yes | fixed |
| 11 | Low | Installing a new `karamazov-dpid` package on OpenWrt left the old program running. | yes | fixed |
| 12 | Low | Loading a large list into nftables could take longer than the five seconds the enforcer allowed. | yes | fixed |

How each was handled:

1. All protocols are switched on. A new test in the continuous integration sends plain TLS, HTTP and DNS through the real
   nDPI library and requires the name; the older tests used a small engine without nDPI and could not see the fault.
2. A damaged database is renamed and a new one started. With a full disk, or without any database, detection and
   blocking go on, and the log says that findings are not stored.
3. When a list changes, the enforcer deletes the tracked connections of newly listed addresses, at most 512
   per change. The next packet meets the block.
4. Each service has a list of rights in `/etc/capabilities/`. The enforcer keeps two (network administration and
   changing the owner of a file). The program that reads connection and DNS log lines keeps none and runs as the
   service user; only the two small readers it starts keep root.
5. The most frequent kind of finding loses its rows first. Blocks and false-alarm marks go last.
6. A device with a history is kept over an address seen only briefly.
7. A reported address stays reported for 30 days after the last time, unless the administrator marks the finding as a
   false alarm. Reports of the first day and of changes that many devices show at once do not count. An address reported
   for more than three devices may become ordinary again, because it is more likely a new service.
8. A mark covers at most twice the marked number of addresses or ports. More is told again, once.
9. A seccomp filter allows about 50 system calls and refuses new programs, network sockets and executable memory. It
   limits what an attacker gains. It does not prevent the flaw itself.

## Tests

| Test | Result |
|---|---|
| Fuzzing of the packet path without nDPI | About 1.6 million generated inputs, no crash |
| Fuzzing of the packet path with nDPI 4.2 (20 minutes) | About 14.5 million generated inputs, no crash |
| Hostile traffic, 11 scenarios (`tests/bench_worst.py`) | Mean time per event 35 to 228 microseconds, slowest single event 20 ms, at most 13 MB added |
| Findings database damaged at the header, in the middle, or cut off; disk full | Detection goes on |
| The confined services on OpenWrt 23.05.6 | Start, restart, stop, block, unblock and feed change work. Rights read from `/proc` match the lists. |
| Upgrade from 1.5.1 to the packages of this version, OpenWrt 23.05.6 image in a virtual machine with 256 MB | Services restart by themselves. TLS, HTTP and DNS are recognised with nDPI 4.8, a rule for a server name resets a running download, bans and false-alarm marks work. |

nDPI itself was not built with memory checks, so the second row finds crashes but not every invalid read inside nDPI.
OpenWrt ships nDPI 4.8 or later, not 4.2.

## Performance

Measured on one shared computer. The figures are for comparison only.

- A packet from a listed address costs less, because it is dropped before connection tracking and before the
  route is looked up: with 1,000 listed addresses 571 instead of 1,415 ns, with 50,000 listed 721 instead of
  1,917 ns. These figures contain the cost of the sender. For other traffic no difference could be measured.
- Single addresses are in a hash set. A list of 50,000 loads with 28 MB instead of 120 MB at the peak, and one more
  ban while it is loaded takes 0.05 s instead of 1.74 s (virtual machine with 256 MB).
- The behaviour engine takes 18 to 26 percent less time per event than 1.5.1, with identical findings.
- Pauses of up to 0.8 s were seen in the 13-month run. They come from Python's memory cleanup and from saving the
  learned state. Traffic does not wait for the behaviour engine, so they delay a finding, not a connection.

## Known limits

- **An address that was not reported still becomes ordinary after a day.** An attacker who makes one harmless connection
  and waits a day is not reported by the rules for regular contact and uploads, and the address is exempt from automatic
  blocking. A change of this rule is being tested for a later version.
- **On OPNsense the behaviour engine, the file scanner and the web proxy filter still run as root.** This needs a test
  on an appliance.
- A false-alarm mark has no end date, and a mark on a finding of the behaviour model that names no address covers any
  strength. A mark made by mistake therefore hides that behaviour of that device until it is taken back.
- With flow offloading switched on in the OpenWrt firewall, app detection sees only the first packets of a connection and
  misses many names. Use one or the other.
- On OpenWrt the reader of ended connections loses events when many connections expire at once. In an emulated router with
  20 new connections a second, 246 of 600 were lost, so detection there is less complete than in the simulations. A reader
  with a larger queue is planned for the next version.
- Feed updates on OpenWrt run as root with every right.
- C code of this project still reads packets. Moving it to Rust is planned; nDPI and libpcap would remain C.
- `karamazov-dpid` sends resets on IPv4 only.
- Not covered: hardware flow offloading, a physical router, an OPNsense appliance, and a penetration test by others.
