# How Karamazov is measured

All results in this repository come from simulated traffic unless the text names a public recording. They compare
versions on the same traffic. They do not predict how many notices a real network will see.

## Questions and tools

| Question | Tool | What it runs |
|---|---|---|
| Are attacks reported at home, and how often is ordinary traffic reported? | `tests/bench_rules_and_model.py` | About 20 devices for several days, 13 kinds of attack |
| The same for a company | `tests/bench_office.py SEED DEVICES` | 200 or 400 devices, 16 kinds of attack, days with a new application, a new provider, a large backup |
| What changes over a long time? | `tests/bench_year.py SEED DEVICES` | 13 months in one stream, with a restart each month |
| Can hostile traffic make the engine slow, large or blind? | `tests/bench_worst.py` | 11 scenarios, each on an engine that has learned two ordinary days |
| Are attacks reported that no rule or list names? | `tests/bench_zero_day.py --networks SEEDS --attacks N` | Generated attacks of 22 families, each different, and harmless look-alikes. Eight families are held out of the tuning |
| Are quiet bots reported, also behind a service in use? | `tests/bench_zero_day.py --quiet --held-out --networks SEEDS --attacks N` | Bots active for two days among ordinary traffic, 20 families, and 10 harmless look-alikes. Five and four families are held out |
| Is somebody who works from outside taken for a password guesser? | `tests/inbound_sim.py SEED CASES` | 8 kinds of guessing, 11 of honest use, 4 known limits |
| Can a packet crash the packet inspection? | `tests/fuzz/run.sh SECONDS` | Generated packets and policy files, with memory and undefined behaviour checks |

## Rules for a measurement

1. **Seeds are separate.** Limits and rules are chosen on some random seeds and reported on others. A result names its
   seeds. This avoids the most common error in the field, in which the test data has already shaped the system [1, 2].
2. **Time goes forward.** The engine never sees a later event before an earlier one, and nothing is trained on the
   future [2].
3. **False notices are counts per day, not a rate.** With millions of ordinary events and a few attacks, a small
   false-positive rate can still mean that most notices are wrong. The year run therefore also reports the share of
   notices that concern an attack.
4. **Ordinary changes are part of the test.** New staff, replaced PCs, a moved cloud service, a network outage, an
   office move and the company's own security scans are not attacks, and each is reported on its own line.
5. **Worst case and typical case are separate results** [3]. The mean of an ordinary day says nothing about an attacker
   who chooses the input that costs most [4].
6. **What was missed is reported** with what was found.

## Why 13 months

A yearly habit can only be recognised when it comes back. The run starts on 1 December and ends on 31 December of the
following year, so the Christmas closure is seen twice. Public multi-year network data shows yearly patterns that
shorter recordings cannot contain [5].

The simulator (`tests/year_sim.py`) is deterministic for a seed and contains:

- working hours with local time and summer time, public holidays, vacations, sick days and home office days;
- month-end closing, monthly software updates, nightly, weekly and quarterly backups;
- people who join and leave, replaced PCs and addresses that are used again;
- cloud services that move, a new chat service, a new internet provider, an office move and four outages;
- monthly scans by the company's security team and a two-day test by hired testers;
- one attack of each kind, on random working days after the first two weeks.

Volumes per connection follow log-normal distributions, as measured in long recordings of internet traffic [6], and the
activity follows the working day and week, as in published recordings of enterprise networks [7].

Limits of the simulator: the people who wrote the rules also wrote it. It has no packet contents, no VPN between
sites and no adversary who adapts to the engine. Only 60 devices were used for the full 13 months.

## Quiet bots

Simulated on 2026-12-22 with `tests/bench_zero_day.py --quiet --held-out --networks 211,212,213,214 --attacks 200 --lookalikes 50`,
home networks of 20 devices each, none used to choose limits. "Before" is the 2.0.0 candidate as a whole, "after" adds the rules
for quiet behaviour. Each bot is active for up to two days.

| Cases | Before | After |
| --- | --- | --- |
| 600 attacks of the 15 families used for tuning | 73.2% | 90.5% |
| 200 attacks of the 5 families held out | 49.0% | 70.0% |
| Of all, regular calls or bursts of calls to a service already in use | 7.5% of 80 | 85.0% of 80 |
| Of all, uploads or relayed traffic there | 8.8% of 80 | 17.5% of 80 |
| 120 harmless look-alikes of the 6 families used for tuning (should be low) | 45.0% | 56.7% |
| 80 harmless look-alikes of the 4 families held out (should be low) | 20.0% | 23.8% |
| Notices on ordinary traffic, networks 221 to 228, 480 device days | 46 | 48 |

No notice could have led to blocking. Most of the additional look-alikes are a first large upload to a cloud store, which looks the
same as stolen data. An earlier limit of 50 MB a day reported more uploads (31 of 60 instead of 9 of 40 in the family `service_upload`),
but also 51 instead of 39 notices on ordinary traffic of networks 1 to 8; with 500 MB there were 41.

In the simulated company with 60 devices over 28 days there were 106 false notices before and after on seed 1, and 80 and 82 on
seed 2. In capture 44 of the public CTU-13 recordings, days one and two after the learning day gave 38 and 23 notices instead of
37 and 21. The recording was also used to narrow the rule for unanswered packets, so for that rule it is not an independent test.

### Irregular calls to a service in use (since 2.2)

Simulated on 2026-12-23 with `tests/bench_zero_day.py --quiet --only service_calls,irregular_calls,irregular_work,service_app,nonstop_program,waking_program
--attacks 72 --lookalikes 72` on networks 241 to 244, which were not used to choose limits, except that the wait of three hours before a notice was checked on them. "Before" is the same program without the rule
for calls that go on day and night.

| Cases | Before | After |
| --- | --- | --- |
| Bot, about even calls | 77 of 96 | 87 of 96 |
| Bot, calls at wholly irregular times | 27 of 96 | 72 of 96 |
| Bot, the same with work of any size in between | 34 of 96 | 89 of 96 |
| New harmless program on one device, day and night, always alike | 37 of 96 | 66 of 96 |
| New harmless program, requests of varying size | 18 of 96 | 27 of 96 |
| New harmless program that rests at night | 28 of 96 | 28 of 96 |
| Notices on ordinary traffic, 160 device days | 6 | 6 |

A harmless new program that never rests and that only one device runs cannot be told from such a bot by its connections. How
often one appears decides what the rule costs. The simulated company of 60 devices had 83 and 73 false notices in 28 days before
and after (seeds 1 and 2), and the notices on capture 44 of CTU-13, about 2.8 days from 2011, were the same. Both contain few
new programs of this kind, so a present-day network may see more of these notices. The rule only reports.

A rule for one connection held open all day to a new address on a web port was examined and not added. In capture 44, four
computers held such connections for 4 to 43 hours to addresses that fewer than three devices used, and none of them is marked as infected.

Three further changes were measured for 2.3 and not made (simulated on 2026-12-23):

- Calls of any size that go on day and night: on the scenarios of an independent check, 4 to 18 of 24 bots on a computer with
  many other services, but also 1 to 23 of 24 computers with several new cloud programs.
- Listing regular calls without a notice: it would have hidden 71 of the 102 bots noticed among 140, against 47 of the 51
  harmless programs noticed among 100. Nothing in the connection records separates the two.
- Calls on two days with a rest in between: 15 instead of 6 of 16 bots that work in office hours only, but also 16 instead of 3
  of 16 harmless programs on devices that are switched off at night.

Not seen: calls to a service in use whose size changes every time or that rest for more than 5 hours, a single long connection to a new
address, uploads below 500 MB to a service in use, and a back door that is woken by ICMP or a high UDP port.

### Fewer notices without an attack

Three changes: an upload during file sharing with many others is listed without a notice (up to 500 MB to one address), devices that have
called the same neighbourhood since the first day are one story, and an address that answered for more than a day is no longer called one that
never answers. Eight simulated home networks without any attack, 20 days each, with power cuts, outages and damaged files:

| Networks | False notices before | After |
| --- | --- | --- |
| 811 to 814, used to find the causes | 64 | 49 |
| 821 to 824, not used before | 74 | 61 |

Of 978 attacks on six other networks (641, 642, 651 to 654) 817 were told and 845 listed, before and after. What is left is mostly the
first use of file shares, large uploads and habits of a device that change.

### Harmless changes: measured for 2.4 and not made

About half of the harmless changes in the scenarios of the sparring tests get a notice. Several narrower rules were tried on 2026-12-23. All
figures are simulated, with connection records as late as Suricata writes them (`RECORDS=suricata`), six cases of each scenario on
every network, 1,176 attacks and 576 harmless changes for two networks:

| Version, networks | Attacks noticed | Harmless changes with a notice | Notices on ordinary traffic |
| --- | --- | --- | --- |
| 2.3, networks 401 and 481 (used for tuning) | 954 | 303 | 14 |
| Downloads and scattered connections not counted, same networks | 961 | 300 | 12 |
| Half the allowance, same networks | 950 | 298 | 8 |
| 2.3, networks 259 and 260 (not used before) | 966 | 286 | 13 |
| Downloads and scattered connections not counted, same networks | 967 | 287 | 13 |
| Half the allowance, same networks | 958 | 282 | 13 |

- **Counting less in the device model.** Answers above 200,000 bytes were left out of the count of connections to one service, and the number
  of connections counted only when half of them went to one service. Downloads caused fewer notices (3 instead of 6 of 12 on the unused
  networks), but an open page of the router caused more (12 instead of 7), and the total stayed the same. The model adjusts its cut-off to
  an allowance of about one notice a day, so what one change saves is given out again elsewhere.
- **Half the allowance.** The simulated company had 138 instead of 160 false notices in 2 times 28 days, but on the four networks 12 more attacks were
  missed for 9 harmless changes fewer. The allowance stays as it is.
- **Counting answers of different size apart**, with a limit of 20,000 bytes. Without late records it looked good (284 instead of 311 of 640
  harmless changes, attacks unchanged). An independent check with late records found 221 instead of 223 of 516, and 834 instead of 856 of 1,044
  attacks: guesses at a page with a large or changing refusal were missed.
- **No notice for an SSH connection in which the device mostly receives.** For up to 10 hours it spared 3 of 12 people who work on a server and hid 2 of 12 tunnels.

## Blocking on behaviour alone

This blocking is optional on OpenWrt and off by default (`block_behaviour`). "After" and "would block" below mean with it switched on. Switched
off, the rules report the same and block nothing.

Measured on 2026-12-23 for 2.3.0. "Before" is the state of 2.3 without the two rules in section 4 of `ARCHITECTURE.md`. Everything
except capture 44 is simulated.

A block weighs more than a notice, so a behaviour was only considered if no harmless look-alike showed it in 600 development cases
(networks 561 to 563) and if the reason does not depend on the kind of device. The table is for networks 571 to 573, on which no limit
was chosen, with records in the order in which Suricata writes them. The families of scenarios are the same as in development, so it
shows how the rules do on new networks and not on unknown attacks. The run was repeated after
reviews had made the rules stricter; earlier versions would have blocked 31 and 19. The figures for blocks hold for OpenWrt. With the
records of Suricata, as on OPNsense, these rules only report.

| Cases | Before | After |
| --- | --- | --- |
| Attacks noticed | 1,191 of 1,440 | 1,191 of 1,440 |
| Attacks that Enforce would block | 0 | 7, all floods |
| Harmless look-alikes noticed | 364 of 744 | 364 of 744 |
| Harmless look-alikes that Enforce would block | 0 | 0 |

By device, attacks blocked: camera 2 of 221, network storage 3 of 96, printer 1 of 36, television 1 of 163, and none of 25 on
thermostats, 520 on laptops, 182 on phones and 197 on servers. The rules do not read the kind of device. The scenarios run floods only on
cameras, storage and similar devices, so the figures say nothing about how the rules do on computers. Look-alikes noticed, the same before and after:
camera 20 of 53, laptop 164 of 347, network storage 14 of 47, phone 69 of 131, server 83 of 119, television 7 of 29, thermostat 6 of 11.
Servers get more false notices than other devices.

| Other checks | Before | After |
| --- | --- | --- |
| Capture 44 of CTU-13, 66.8 hours: outside addresses that Enforce would block | 0 | 8 for password guessing, if the records came from the kernel |
| Company of 60 devices, 75 days, seed 31: false notices | 183 | 184 |
| The same: ordinary traffic that Enforce would block | 0 | 0 |
| The same: time per event, two and three runs | 73 to 74 µs | 73 to 81 µs |

The recording has no labels for password guessing. It shows 22 addresses that are reported for it, 8 of them
with answers large enough for a block; the connections of several were read by hand and are many, short and alike. The recording was also used to choose limits, so it is no independent proof.

A second set of scenarios, developed apart from the rules, with networks not used before (simulated, 565 to 568): 29 of 2,256 attacks would
be blocked, among them 13 of 16 SYN floods and 16 of 16 cases of password guessing. So would 7 of 1,200 harmless cases, all of one kind:
somebody works on several servers here from a new address with many short SSH commands (7 of 16).

`tests/inbound_sim.py 61 200`: all 1,200 cases of fast guessing are reported, and with the records of the kernel 518 would be blocked,
those at SSH and RDP that are fast enough. Of 400 cases of slow guessing 398 are reported
(1 with the rules before). None of 2,200 cases of honest use is reported. The sizes of the honest cases are assumed. Known limits:

- guessing with fewer than 40 tries a day from one address is not found (0 of 200), and guessing by many addresses that try once or twice
  a day each is mostly not (42 of 200), because search engines for devices look the same;
- a script that opens many short SSH connections from an address without an earlier session with data is taken for guessing. A fast one
  would be blocked (200 of 200). A slow one is listed without a notice (200 of 200), with a notice if a large session follows within a day.

Forged addresses, checked in a closed test network with OpenSSH 9.6, vsftpd 3.0.5, the connection tracking of Linux and Suricata 7.0.3:

| Bytes and packets of the service's answers | Kernel | Suricata | More than 140 bytes per answer |
| --- | --- | --- | --- |
| SSH, wrong password | 3,687 in 12 | 3,921 in 13 | yes |
| FTP, wrong password | 448 in 7 | 546 in 7 | no, so only reported |
| Forged address, first answer repeated | not recorded in full | 444 in 6 | no |
| The same with IP options in the call | not recorded in full | 684 in 6 | no |
| Forged address with wrong acknowledgements | not recorded in full | 714 in 11 | no |

The third to fifth rows show why neither the number of answers nor more than 60 bytes per answer proves that an address is real. In
the kernel records of the test the repeated answers were missing, because its tracking looked only at incoming calls.

Examined and not made:

- Blocking for data in ping answers: it would have blocked neighbouring addresses of the university in capture 44.
- Blocking all contacts of a device that took part in a flood: it would have blocked an address of a social network in capture 44.
- Blocking the target of a flood over UDP: pictures and measurements that are sent without any answer look the same.
- Blocking on the number of answers or on the state of the connection alone: a server also answers a forged address, and the kernel
  accepts an acknowledgement that is within about 66,000 of the right number.
- Blocking with the records of Suricata: they do not prove well enough who sent the packets.
- Blocking the regular contact of a device that tries remote administration on many outside addresses: it would have stopped 12 more of
  the 1,440 attacks, but somebody who looks after several servers outside does the same, and then a harmless service is blocked.
- Blocking an address that visits five servers here: somebody who looks after them does the same.
- Blocking the contact of a device that searches the inside network: it would stop more attacks, but remote monitoring and inventory
  programs look the same.

Of the 1,440 attacks, 249 are not noticed and 1,184 are reported and not blocked, unless a threat list, an antivirus match or a severe
Suricata alert confirms them.

## Ordinary files

A file rule that blocks ordinary software does harm of its own, so the file scanner (without ClamAV and without downloaded rules) was
run over the files of published Ubuntu 24.04 packages, Python wheels for Windows and npm packages. The files were only read. Groups 1
and 2 showed the faults and were used to correct the rules. Group 3 was collected afterwards and was not used for that.

| Blocked files | Before | After |
| --- | --- | --- |
| Groups 1 and 2: Windows programs and libraries | 94 of 3,862 | 4 of 3,862 |
| Groups 1 and 2: the same kind, packed with UPX for this test | 24 of 24 | 0 of 24 |
| Groups 1 and 2: PHP files | 53 of 16,059 | 0 of 16,059 |
| Groups 1 and 2: PDF files | 34 of 5,065 | 4 of 5,065 |
| Group 3: Windows programs and libraries | 10 of 746 | 1 of 746 |
| Group 3: the same kind, packed with UPX for this test | 62 of 62 | 0 of 62 |
| Group 3: PHP files (`.php`) | 4 of 6,075 | 0 of 6,075 |
| Group 3: PDF files | 3 of 484 | 0 of 484 |
| Group 3: other files | 4 of 29,991 | 1 of 29,991 |

What had blocked them was one common property each: filler bytes between functions, the end of a function name (`WP_Filesystem(` ends
like `system(`), the letters `/JS` that turn up by chance in packed data, a script in a PDF form, or a small file that packs well.
The one program still blocked is an analysis library that contains the names of the calls it looks for. The other file is a script
of less than 4 KB that runs a command from a variable.

Of the generated stand-ins for bad files (`tests/sparring/files.py`), 120,098 of 140,017 were blocked before and after,
the same number for every kind. They contain
no real malware, so this does not show how many real samples are found. A web shell in a larger file that first copies its input to a
variable, and a program that is only packed, are now at most suspicious here and are left to ClamAV and the downloaded rules.

### Content hidden by a format

Real documents keep macros, scripts and embedded files packed. `tests/sparring/formats.py` generates harmless stand-ins with the same
structure (compressed macro source, PDF object streams, RTF objects, disc images, shortcuts, web pages that carry a file) and ordinary
files of the same formats. The rules and the stand-ins have the same author, so this shows which formats are read, not how much real
malware is found. Without ClamAV and downloaded rules, 2.4 and 2.5:

| Cases 0 to 3,799 (0 to 1,499 were used to correct the rules) | 2.4 | 2.5 |
| --- | --- | --- |
| Stand-ins blocked | 195 of 2,265 | 2,265 of 2,265 |
| Ordinary files blocked | 0 of 1,535 | 0 of 1,535 |

The same scanner run over the files of 124 other published packages (npm, PyPI, Ubuntu, Go and Maven, 71,231 files with 2.8 GB). Group A
was used to correct the rules. Group B was not:

| Harmless files | 2.4 | 2.5 |
| --- | --- | --- |
| Group A blocked | 13 of 53,300 | 12 of 53,300 |
| Group B blocked | 4 of 17,931 | 4 of 17,931 |
| Speed, group A | 8.1 MB/s | 16.6 MB/s |
| Speed, group B | 8.0 MB/s | 15.7 MB/s |

Of the 16 files blocked in 2.5, eight are archives that unpack to more than a hundred times their size or documents that contain
themselves, most of them test files for that. Four are libraries of Wine that carry the Windows calls that loaders use, three are macro
or script sources that start programs, and one is a PDF with a script that starts by itself. The two versions differ in seven files:
2.5 no longer blocks four files of one script library, and blocks three more test documents that contain themselves. Speed is per
processor core, with four at work, on one test machine.

## Performance

- Time per event is measured inside the engine, without the cost of making the traffic. The processor and the number
  of parallel runs are stated, because the figures are only comparable on one machine.
- Packet throughput of a complete firewall is a different measurement. RFC 9411 [8] describes it: phases for ramp up,
  sustained load and ramp down, a stated traffic mix, and a repetition with security functions switched on and attacks
  in the traffic. **It was not done for Karamazov**, because it needs two physical test machines and a router.
- Delay added to other traffic is measured from outside the router: 128 small UDP packets a second, as a game sends,
  make a round trip while other devices fill the line and open connections. Run it with Karamazov off as well, with the
  processor full and not full, and compare the 99th percentile and the lost packets, not only the median.

Delay and missed connections, measured on 2026-12-22 on an **emulated** router: the official OpenWrt 23.05.6 x86-64
image (Linux 5.15) in QEMU without hardware acceleration, one processor, 256 MB. Three runs of 25 s per row and 3,200
game packets per run; nothing was measured on a physical router. "Before" is 1.5.2 during development, "after" adds the
low priority of the analysis and the direct reader of kernel events.

| Load | | Round trips over 16 ms | Packets lost | 99th percentile per run | Connections the engine received |
| --- | --- | --- | --- | --- | --- |
| Processor full: 40 Mbit/s UDP, 250 connections/s | Karamazov off | 0.4% | 0 | 6.6, 6.8, 18.2 ms | |
| | before | 45.8% | 2.8% | 227, 439, 602 ms | 41% of 25,500 |
| | after | 0.7% | 0 | 5.8, 7.2, 26.1 ms | 82% of 25,500 |
| Light: 50 connections/s | Karamazov off | 0 | 0 | 2.1, 2.3, 2.3 ms | |
| | before | 0 | 0 | 2.9, 3.3, 6.6 ms | see below |
| | after | 0 | 0 | 2.5, 2.5, 2.6 ms | see below |

The kernel reports expired connections in bursts, so events were also lost without load. Events the kernel dropped,
sum of three runs:

| Load | Before | After |
| --- | --- | --- |
| 50 connections/s for 34 s, UDP timeout lowered to 5 s | 3,230 of 5,100 | 0 |
| 20 connections/s for 30 s, standard UDP timeout of 60 s | 794 of 1,800 | 0 |

Work per connection, memory and packet inspection, measured on 2026-12-22 on an x86-64 server. The traffic is
**simulated** and "before" is 2.0.0 during development; no router was measured. Both versions got the same recorded
events and the same key, and gave the same findings and the same state files, byte for byte, on all 1,661,078 events.
Instructions were counted with Valgrind, because times on this shared machine vary by up to a third.

| Simulated network | Instructions per event | | Memory of the engine after the whole recording | |
| --- | --- | --- | --- | --- |
| | before | after | before | after |
| Company, 69 devices | 452,000 | 356,000 (-21%) | 60 MB | 49 MB |
| Office, 211 devices | 427,000 | 353,000 (-17%) | 116 MB | 89 MB |
| Home, 22 devices | 770,000 | 534,000 (-31%) | 33 MB | 28 MB |
| Attacks mixed in | 964,000 | 654,000 (-32%) | | |

The packet inspector, with nDPI 4.2 and packets of 1,500 bytes, took about 1.2 microseconds per packet of a download
that is not encrypted before, and about 0.2 after. It no longer measures the randomness of every packet, a figure that
only goes into reports. For 10,000 encrypted connections it keeps 19 instead of 46 MB, because nDPI's part of a
connection is released once no more of its packets are inspected. The verdicts on 1.2 million generated packets were
the same.

Copying only the start of each packet was measured too and not adopted. Moving 3 GB over the loopback interface took
as much processor time with 256 captured bytes per packet as with whole packets, and rules on server names would miss
names in later parts of a request.

The rules added in 2.2 and 2.3 made each event 3 to 4% more expensive than in 2.1.0. Version 2.4 takes that back and
more. The method was the same, on 2026-12-23, except that connections were recorded as late as Suricata records them
and that instructions were counted for 30,000 events in the later part of each recording, when all rules are active.
The traffic is **simulated**. The findings and state files were the same, byte for byte,
as those of 2.3.0 before its release, on all 1,949,399 events.

| Simulated network | Instructions per event | | | Memory of the engine after the whole recording | | |
| --- | --- | --- | --- | --- | --- | --- |
| | 2.1.0 | 2.3.0 | 2.4 | 2.1.0 | 2.3.0 | 2.4 |
| Company, 69 devices | 363,000 | 377,000 | 339,000 (-6%) | 48 MB | 49 MB | 46 MB |
| Office, 211 devices | 368,000 | 382,000 | 347,000 (-6%) | 94 MB | 97 MB | 86 MB |
| Home, 22 devices | 481,000 | 498,000 | 425,000 (-12%) | 29 MB | 30 MB | 29 MB |
| Attacks mixed in | 754,000 | 778,000 | 617,000 (-18%) | | | |
| Quiet botnets mixed in | 718,000 | 741,000 | 595,000 (-17%) | | | |

The percentages compare 2.4 with 2.1.0.

## Where to drop listed addresses

Measured on 2026-12-22 on the same emulated router, with 60-byte UDP packets from one address at up to
1,000,000 packets a second and 29,715 addresses in the set. The XDP program is a test program with one hash table and one
prefix table; it is not part of Karamazov. The absolute rates belong to the emulator, only the ratios are of interest.

| Place of the drop | Packets a second at full load, each run | Idle processor time at 15,000 packets a second |
| --- | --- | --- |
| nftables, prerouting before connection tracking (used since 1.5.2) | 138,000 and 166,000 | 80% |
| nftables, ingress hook of the interface | 198,000 and 220,000 | 88% |
| XDP, generic mode | 230,000 (one run) | 88% |
| XDP in the network driver | 549,000 and 591,000 | 92% |
| Address not listed, dropped by the ordinary firewall | 42,000 and 52,000 | 67% |
| No packets | | 95% |

Decision for 2.0.0: Karamazov keeps nftables and ships no XDP program.

- XDP in the driver handled about 3.7 times as many packets from **listed** addresses. A flood from addresses that are on no
  list gains nothing: with the XDP program loaded the router handled 54,000 of those packets a second, without it 52,000.
- Generic mode, the only one without support in the network driver, was close to the ingress hook of nftables.
- Loading XDP programs needs a further right for the enforcer and a second copy of every list in the kernel. That enlarges
  what an attacker can reach, for a case in which the internet line is usually the limit first.
- The ingress hook would check every packet a second time, and with a PPPoE line it has to be attached again after each
  reconnection. It remains the next step if a measurement on a physical router shows a need.

## Sources

1. Arp et al., *Dos and Don'ts of Machine Learning in Computer Security*, arXiv 2010.09470.
2. *TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time*, arXiv 2402.01359.
3. *A Network Calculus Framework for Worst-Case Adversarial Defense Guarantees in Lightweight Network Intrusion Detection
   Systems*, arXiv 2612.26068.
4. *SlowFuzz: Automated Domain-Independent Detection of Algorithmic Complexity Vulnerabilities*, arXiv 1708.08437.
5. *CESNET-TimeSeries26: A Multi-Year Network Traffic Time Series Dataset for Annual Seasonality, Concept Drift, and
   Long-Term Anomaly Detection*, arXiv 2610.14799.
6. *Internet Traffic Volumes Are Not Gaussian: They Are Log-Normal*, arXiv 2007.10150.
7. *Unified Host and Network Data Set*, arXiv 1708.07518.
8. RFC 9411, *Benchmarking Methodology for Network Security Device Performance*.
