<h1 align="center">Karamazov</h1>

<p align="center"><i>Next-generation firewall features for OPNsense and OpenWrt</i></p>

<p align="center">
  <a href="https://github.com/morphingbiscuit-byte/os-karamazov/releases/latest"><img src="https://img.shields.io/github/v/release/morphingbiscuit-byte/os-karamazov?label=release&color=black&style=flat-square" alt="Latest release"></a>
  <a href="https://github.com/morphingbiscuit-byte/os-karamazov/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/morphingbiscuit-byte/os-karamazov/ci.yml?branch=main&label=tests&style=flat-square&color=black" alt="Test status of the main branch"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-BSD--2--Clause-black?style=flat-square" alt="License: BSD 2-Clause"></a>
</p>

<p align="center">
  <a href="#heuristic-rules">Heuristics</a> ·
  <a href="#device-behaviour-model">Model</a> ·
  <a href="#what-it-takes-to-block">Blocking</a> ·
  <a href="#measured-results">Results</a> ·
  <a href="#install-on-opnsense">Install on OPNsense</a> ·
  <a href="#install-on-openwrt">Install on OpenWrt</a> ·
  <a href="#more-detail">Documentation</a>
</p>

Karamazov tells you when a device on your network starts to behave like an infected one, and can block the address it talks to. It looks at which servers your devices contact, which domains they look up, how often and how much they send. Fixed rules catch the patterns that malware is known for. A small model learns the habits of each device and notices when one breaks with its own past.

All of it runs on your own firewall or router, from open-source parts, without a cloud service or a subscription. Nothing about your network leaves it unless you set up [notifications](#notifications) or agree to [share training data](docs/TRAINING-DATA.md).

<p align="center">
  <img src="docs/figures/system.svg" width="640" alt="Two rows inside the firewall or router. In the upper row every connection from your devices to the internet passes DNS lists, IP lists and Suricata, which stop bad names, bad addresses and known attacks. In the lower row the rules and the model search a copy. What they find becomes one incident per device, which is reported to you. In Enforce mode the enforcer can ban an address, which adds it to the IP lists.">
  <br>
  <sub><b>Fig. 1.</b> Where Karamazov sits. The upper row is the way of the traffic. The lower row works on a copy, so a slow check never slows a connection. Suricata runs on OPNsense only.</sub>
</p>

| I want to | Go to |
| --- | --- |
| install it | [OPNsense](#install-on-opnsense) or [OpenWrt](#install-on-openwrt) |
| know what gets reported, and at which limits | [Heuristic rules](#heuristic-rules) |
| understand what the model learns | [Device behaviour model](#device-behaviour-model) |
| be sure it will not cut off something I need | [What it takes to block](#what-it-takes-to-block) |
| see how well it does, and where it fails | [Measured results](#measured-results) |

<p align="center"><sub>TABLE I<br>SUPPORTED PLATFORMS</sub></p>

| | OPNsense | OpenWrt |
| --- | --- | --- |
| Versions | 26.7 (amd64) | 22.03, 23.05, 24.10 and 25.12, any CPU |
| Where to find it | Services > Karamazov NGFW | Services > Karamazov (LuCI) |
| What you get | Everything below | Blocking, feeds, DNS blocking, the heuristic rules, the model and, from 23.05, app detection and intrusion prevention (optional packages). No Suricata or file scanning. |

> [!NOTE]
> Karamazov installs switched off and starts in Monitor mode, where it only records what it finds. The project is young: it runs on real firewalls and routers, but not yet on many different setups.

## What it protects against

<p align="center"><sub>TABLE II<br>THREATS AND RESPONSES</sub></p>

| Threat | What Karamazov does |
| --- | --- |
| Known attackers, botnets and scanners | Drops their traffic in both directions using 12 public IP blocklists (Spamhaus, FireHOL, DShield, blocklist.de, Feodo Tracker and others), checked before your own firewall rules. |
| Malware, phishing and scam domains | Can make your DNS server answer "does not exist" for known-bad domains, so devices never connect. |
| Malware calling home | Spots a device that contacts the same server on a timer (command-and-control beaconing), once it knows which servers your network normally uses. |
| Data smuggled out | Flags data hidden in DNS lookups, random-looking domain names and unusually large uploads. |
| Attacks inside your network | Reports port scans and one device probing many others. It can also isolate an infected device if you allow that. |
| Malicious downloads (OPNsense) | Scans files in four steps (hash lists, a static check of executables, documents and archives, YARA rules, ClamAV) and quarantines what fails. |
| Unwanted applications | Recognises apps such as Tor, BitTorrent or remote-desktop tools even on unusual ports, and can log, reset or ban them per rule. |
| Attackers who keep coming back | Makes each new ban four times longer, up to 30 days (Fig. 8). |
| Threats nobody has listed yet | Learns how each device behaves and says when one departs from its own past. |

## How it decides

Three kinds of check look at every device (Fig. 2). Lists, intrusion signatures and virus scans know what is bad. The heuristic rules know what an attack looks like, whoever is behind it. The model knows neither. It only knows what is normal for this one device, which is why it can point at something no list or rule describes.

<p align="center">
  <img src="docs/figures/detection.svg" width="640" alt="Three checks ask one question each. Lists and signatures: is it known to be bad, such as an address on a threat list? Heuristic rules: does it look like an attack, such as a call every 5 minutes? Device model: is it unusual for this device, such as a camera that contacts 40 addresses? The answers become one incident per device, which is always reported to you and leads to a block only with proof.">
  <br>
  <sub><b>Fig. 2.</b> Three questions, one incident per device. The dashed path is taken in Enforce mode only, under the conditions in Fig. 7.</sub>
</p>

What they find about one device goes into one incident, and the same finding again within a week only raises a counter. An incident closes after a day without anything new.

## Heuristic rules

A heuristic rule is a pattern with a limit. The best known one looks for regular calls: malware asks its server for orders on a timer, and people do not click on a timer. Karamazov takes the usual gap between a device's calls to one address and measures how far the gaps stray from it. Under 35% is a timer (Fig. 3).

<p align="center">
  <img src="docs/figures/beacon.svg" width="640" alt="Two time lines of one hour with twelve connections each. A program on a timer calls every 5 minutes; its gaps stray by 4 percent, so it is reported. For a person browsing the gaps are between 2 and 10 minutes and stray by 50 percent, so it is ignored.">
  <br>
  <sub><b>Fig. 3.</b> Twelve connections in an hour, two different causes. Each number is the gap in minutes between two calls. Stray is the median distance of the gaps from the median gap. The times are made up; the calculation is the one the rule uses.</sub>
</p>

For the first 24 hours the rules note which servers and ports each device uses. After that they judge mainly what is new, so your backup or your mail server is not reported every night. Some behaviour points to an attack on any network and is reported from the first minute: scans, login attempts across many local devices, repeated remote logins, floods, data hidden in DNS names, and regular contact on TCP ports that ordinary services do not use.

<p align="center"><sub>TABLE III<br>MAIN HEURISTIC RULES AND THEIR DEFAULT LIMITS</sub></p>

| Rule | Reports a device that |
| --- | --- |
| Regular calls | calls a new address at least 10 times over more than 30 minutes, with gaps of 20 seconds or more and a spread under 35% |
| Large upload | sends a new address more than 10 MB within an hour (20 MB if in one connection) and gets back less than a fifth of it |
| Port scan | tries 8 ports of one address within 2 hours without an answer |
| Address sweep | tries one port on 8 addresses within an hour without an answer |
| Repeated logins | opens a login service of one local address 10 times within 10 minutes, or 30 times if it has used that service for a day |
| Slow password guessing | is guessed at from the internet: 40 refused logins from one address within a day, or 4 each from 20 networks that share the work |
| Reaching sideways | contacts 4 local addresses it has not used before for remote administration within 2 hours, or crosses from one zone to another on such a port for the first time |
| Lasting contact | stays connected to a new address for 90 minutes out of 3 hours, almost silent, on a port that hardly any other device uses |
| Flood | opens 64 connections to one address within a minute and gets no answer |
| Hidden DNS data | asks for 3 long hexadecimal names under one domain, or 4 random-looking names that do not exist, within 10 minutes |

An attacker who knows these limits can stay below them for an hour, so a second set of rules looks at whole days. They follow each new contact for up to a week and catch what comes in small pieces: 6 visits of about the same size spread over 6 hours, 2 MB sent in many small parts, 12 evenly spaced calls to addresses that never answer. Fig. 4 shows how far back each check looks.

<p align="center">
  <img src="docs/figures/windows.svg" width="640" alt="Chart that starts now and looks further back to the right. Fast attacks: flood 1 minute, repeated logins and the short window of the device model 10 minutes. Within hours: large upload and address sweep 1 hour, port scan and the long window of the model 2 hours, lasting contact 3 hours. Patient attacks: regular calls 1 day, quiet contacts 7 days, attack memory 180 days.">
  <br>
  <sub><b>Fig. 4.</b> How far back each check looks, on a logarithmic scale. An attacker who is too slow for the first group can still be seen by the last one.</sub>
</p>

<details>
<summary><b>Attack memory: what a confirmed attack teaches</b></summary>

When you press Real attack, or when a virus match, a threat list or a severe Suricata alert agrees with a rule, Karamazov remembers how that attack behaved: the kind of behaviour, the port where it matters, and rounded sizes or intervals. It never stores an address.

Anything that behaves alike is then reported with 40% of the usual evidence, for example 4 regular calls instead of 10. A record can only make a report earlier. It blocks nothing and hides nothing. There are at most 256 records, each may cause three early reports a week, and each expires 180 days after its last match.

</details>

<details>
<summary><b>How the limits adapt to a busy network</b></summary>

- With 50 devices or more, one upload is reported only if it is larger than what the other devices send to new addresses about once a day. That limit never goes above 1 GB.
- An address becomes ordinary once three devices have used it, the first of them more than a day ago. An address that was reported stays suspicious for 30 days.
- When many devices change at once, as after a new internet provider or a new program, you get one "network change" incident. It never blocks.
- When the internet connection is down, the calls that go unanswered are one incident too.

[Architecture, section 4](docs/ARCHITECTURE.md) lists every rule with its limits.

</details>

## Device behaviour model

The model watches devices, not single connections. For each one it sums up the last 10 minutes and the last 2 hours in 25 numbers: how many places the device contacted, how many of them were new, how much it sent, how regularly it called out, and so on. It compares them with the same device's own past (Fig. 5). A camera that suddenly contacts forty addresses stands out, although a laptop does that all day.

<p align="center">
  <img src="docs/figures/model.svg" width="640" alt="Five steps on the left, an example on the right: one phone in 10 minutes. Count: 14 unanswered calls to neighbours and 13 neighbours tried for file shares. Compare with its own past: usually 2 and 0. Rate how rare that is from 0 to 8: 8.0 for both. Add the two rarest kinds: 16.0. Decide: 16.0 is above the cut-off of 9.1, so there is a hint.">
  <br>
  <sub><b>Fig. 5.</b> What the model does, with the numbers of a phone in a simulated network. The same steps run for the last 2 hours. A new device is compared with the network's average until it has a past of its own, and every window teaches that past a little.</sub>
</p>

It is on by default ("Watch every device for unusual behaviour" in the settings on both platforms). It stays silent for the first 24 hours while it learns, and keeps learning afterwards as your network changes. The cut-off sets itself so that ordinary traffic would cause about one alert a day for the whole network. That is a target for how many alerts you get. It says nothing about how many of them are real attacks.

<p align="center">
  <img src="docs/figures/model-score.svg" width="640" alt="Line plot from 12 hours before to 12 hours after the start of an attack, with a dashed cut-off near 9. In ordinary hours the score of a simulated phone stays below 7. After the attack begins it jumps above the cut-off twice, to 16 and to 15, and then falls back below it.">
  <br>
  <sub><b>Fig. 6.</b> Score of the phone from Fig. 5, in a simulated home network of 20 devices. For 6 hours it looks for file shares (port 445) on its neighbours, as a worm does. The first peak is the example in Fig. 5 and gives a hint. The second comes within the hour, when the same news from the same device is not told again.</sub>
</p>

Fig. 6 is a loud attack. A quiet one may never reach the cut-off: in the same simulated network, a device that called home on a timer peaked at 6.7. For such cases the model keeps a running total for each device that rises while it stays a little unusual, and that total raised the alert in under two hours.

A finding of the model alone is only a hint. It is labelled, does not count as a finding on the overview, and goes to the log server as information. It becomes an ordinary finding when a different kind of finding about the same device comes within a day, when it goes on for more than a day, or when three devices show it. The model never cuts a connection or bans anything by itself, in any mode.

<p align="center"><sub>TABLE IV<br>TEN KINDS OF BEHAVIOUR THE MODEL COMPARES</sub></p>

| Kind | What you read in the finding | MITRE ATT&CK |
| --- | --- | --- |
| Connections | far more connections than usual | T1071 |
| Spread | reaches many destinations it does not normally use | T1046 |
| Port sweep | tries many ports on one address | T1046 |
| Unanswered | many of its connections go unanswered | T1046 |
| Transfer | moves an unusual amount of data | T1048 |
| Repeated login | connects to the same service again and again | T1110 |
| Rare port | uses ports that are rare on this network | T1571 |
| DNS volume | asks far more DNS questions than usual | T1071.004 |
| DNS names | asks for unusually long or odd DNS names | T1071.004 |
| Steady contact | keeps contacting a new address that no other device uses | T1071 |

<details>
<summary><b>The arithmetic, for those who want to check it</b></summary>

Each of the 25 numbers $x$ is compared with a usual value $m$ and variance $v$. Both are a mix of the device's own past and the network's average. After $n$ finished windows, the own past weighs

```math
r = \frac{n}{n + 5}
```

so a device counts mostly by its own past after a handful of windows. The surprise of one number is its distance in standard deviations, with a floor so that a number that hardly ever moves does not explode:

```math
z = \frac{x - m}{\sqrt{v + 0.16}}
```

Only "more than usual" counts. The evidence is how rarely this network has shown a surprise that large, for that number. Beyond the largest 1% it is extrapolated:

```math
e = -\log_{10} P(Z \geq z), \qquad e \leq 8
```

A number that is noisy by nature therefore needs a larger jump. Of each kind in Table IV only the strongest number counts, and the score is the sum of the two strongest kinds:

```math
S = e_{(1)} + e_{(2)}
```

At a cut-off of 9, as in Fig. 6, one strange kind of behaviour is therefore never enough. The code is [`adaptive_model.py`](daemon/karamazov-ml/adaptive_model.py), about 800 lines of Python that use the standard library only.

</details>

<details>
<summary><b>How it resists being trained by an attacker</b></summary>

- One window counts for at most three standard deviations, so a burst cannot redefine what is normal.
- Within a week, the usual value of a number may move by at most three standard deviations, its variance may grow at most fourfold, and the cut-off may rise by at most 30%.
- A device that appears later teaches only its own record for its first day. Made-up devices cannot move the cut-off.
- The saved state holds salted hashes instead of addresses.

</details>

<details>
<summary><b>What it cannot see</b></summary>

- A device that was already infected during the first 24 hours looks normal to the model. Regular calls to a usual port and large uploads on that first day are listed in one "start-up" incident, because ordinary services do the same. If one goes on afterwards, that device gets one more notice, unless three or more devices use the same service. Read both.
- A server that three infected devices use counts as known to the rules after a day, unless they reported it.
- An attacker who changes a device's behaviour slowly enough can stay under the alarm level. The weekly limits make this slower, not impossible.
- A call home with very irregular timing, or one that goes through a large content network or encrypted DNS, looks much like ordinary browsing.
- Devices with public IPv6 addresses are watched only if a zone lists their network. On OPNsense, nothing they do or suffer leads to an automatic block without such a zone. Also, IPv6 privacy addresses make one device look like several.

</details>

## What it takes to block

Unusual behaviour alone never blocks. An automatic block needs four times yes in Fig. 7. The rules and the model read the same connections, so they count as one kind of evidence and cannot confirm each other.

<p align="center">
  <img src="docs/figures/evidence.svg" width="640" alt="Four questions, one under the other. Is it a known threat, that is on a threat list, an exact virus match or a severe intrusion rule? Does a different kind of check agree about the same address within 24 hours? Is the address neither protected nor in use for over a day? Is Enforce mode on? Only four times yes leads to a block. Any no means that it is only reported.">
  <br>
  <sub><b>Fig. 7.</b> Conditions for an automatic block. One no is enough to only report.</sub>
</p>

There are three exceptions: a domain you listed yourself; if you allow blocking your own devices, one of them that touches a decoy; and on OpenWrt, if you switch it on, fast password guessing from the internet and the target of a very large flood.

An address that comes back after a ban is banned for longer (Fig. 8).

<p align="center">
  <img src="docs/figures/ban-length.svg" width="640" alt="Plot of the length of a ban, from shorter to longer. With a score from 70 to 89 the first ban lasts 15 minutes and each return multiplies it by four: 1 hour, 4 hours, 16 hours, 2.7 days, 11 days and at most 30 days. From a score of 90 it starts at 1 day, then 4 days, 16 days and 30 days.">
  <br>
  <sub><b>Fig. 8.</b> Length of an automatic ban with the default settings, for an address that returns within 30 days of its last ban. The scale is logarithmic, and 30 days is the longest.</sub>
</p>

<details>
<summary><b>What can never be blocked, and other safeguards</b></summary>

- The first mode is Monitor, which blocks nothing by itself. That includes the file scanner and the web proxy filter, which only record what they would have refused. The dashboard counts what would have been blocked, so you can judge before you switch to Enforce.
- The firewall's own addresses, its DNS servers and gateways, any network you mark as protected, loopback, link-local and multicast can never be banned, whatever a feed, a rule or the model says. Feed entries that overlap them are removed before use.
- Addresses that three or more of your devices use, the first for more than a day, and none has reported are not blocked automatically, and neither is anything during the first 24 hours of learning.
- Private addresses are not banned automatically unless you turn on internal isolation.
- Each feed keeps a last good copy. If a download fails, does not parse, or suddenly shrinks, that copy stays in use and the feed list marks it "Last good copy", next to its licence and when it last updated.
- Bans survive a restart. When the enforcer starts it rebuilds the ban list from what it saved, so no ban outlives its time.
- A Setup check lists what is not working. On the OPNsense Dashboard it covers missing feeds, Suricata not logging, DNS blocking without a resolver and too little memory, with the fix for each. On the OpenWrt Overview it names settings that have no effect as they are.

</details>

> [!IMPORTANT]
> What it does not do: it does not decrypt HTTPS (OPNsense can scan files through its web proxy for zones you choose). DNS blocking only covers devices that use the firewall or router as their DNS server. It does not replace updates and antivirus on your devices; it adds a layer in front of them.

## What a finding looks like

Every finding says what happened, how often, and why it was or was not blocked (Fig. 9). False alarm silences that check for the device and destination.

<p align="center">
  <img src="docs/figures/luci-overview.png" width="100%" alt="Recent findings in the OpenWrt web interface. One device sent 40 MB to a new address, one tried 8 ports of another device, and one contacts a new address every 60 seconds. Each row says what happened, how often, why it was not blocked, and has a False alarm button.">
  <br>
  <sub><b>Fig. 9.</b> The findings list on OpenWrt 23.05.6, with simulated traffic and documentation addresses. Newer versions name the check in plain words.</sub>
</p>

<details>
<summary><b>The way of a connection, step by step (Fig. 10)</b></summary>

<p align="center">
  <img src="docs/figures/connection-flow.svg" width="560" alt="Flow chart in five steps. If the name is on a block list, the answer is that it does not exist. If the address is on a block list, or a Suricata rule matches, the connection is dropped. Everything else passes at full speed, and the rules and the model search a copy. With proof and Enforce mode on, the connection is cut or the address banned. Otherwise it is only reported.">
  <br>
  <sub><b>Fig. 10.</b> Order of the checks. The numbers are those of the list below. DNS blocking is optional, and Suricata runs on OPNsense only.</sub>
</p>

1. DNS (optional). If the name is on a block list, your DNS server (Unbound on OPNsense, dnsmasq on OpenWrt) says it does not exist and nothing else happens.
2. Firewall blocks. Banned addresses, the IP feeds and your own IP list sit at the very top: OPNsense checks them before any other rule, and OpenWrt keeps them in an nftables table of their own that runs before firewall4.
3. Suricata (OPNsense only). Your existing intrusion detection runs inline, with Karamazov's feed rules and any rules you add.
4. Watching. The checks look at copies of the traffic and at events (Suricata on OPNsense; finished connections and DNS lookups on OpenWrt), so a slow check never slows your connection.
5. Response. Depending on the evidence, the score and the zone's mode, a finding is logged, its connection is cut, or the remote address is banned. One small privileged part, the enforcer, is the only one allowed to change the firewall, and it refuses to ban anything protected.

</details>

## Measured results

These figures compare versions. They do not predict what you will see on your network. All networks in Table V except the last are simulated, by the same people who wrote the rules.

<p align="center"><sub>TABLE V<br>MEASURED RESULTS</sub></p>

| Test | Result |
| --- | --- |
| Attacks on a home network of about 20 devices, random seeds not used for tuning | 65 of 65 reported |
| Slower and quieter versions of the same attacks | 48 of 52 reported |
| Notices on an ordinary day at home | 0 to 5 |
| The same on a company network of 200 devices | 32 of 32 attacks reported, 2 to 5 notices on an ordinary day |
| A company of 60 devices over 13 months (seeds 301 and 302) | 31 of 31 attacks reported, 2 to 3 false notices a day, no ordinary traffic qualified for a block |
| First day after a change of internet provider | 2 to 7 notices at home, 5 to 8 in the company of 200 |
| 1,440 attacks of many kinds, from cameras to servers, on networks not used for tuning (version 2.3) | 1,191 reported |
| 744 harmless activities that resemble an attack, in the same test | 364 also reported, none would be blocked |
| Public recording of a university network with one infected computer (CTU-13, 67 hours) | The infected computer was reported after 31 hours, when it began to scan. Nothing qualified for a block. 80, 103 and 70 notices on the three days. |

> [!WARNING]
> Most notices are false alarms. In the 13-month simulation there were about 30 for each one that concerned an attack. That is why behaviour alone only reports.

The recording is noisy because it covers a whole public address range with peer-to-peer programs and scans. [How Karamazov is measured](docs/BENCHMARKS.md) explains the tests, the [release notes](docs/migration/RELEASE_NOTES.md) list all figures, and [`tests/bench_rules_and_model.py`](tests/bench_rules_and_model.py) repeats the simulated home network.

## Self-learning model

There is a second, simpler model: an isolation forest that scores single connections. Every package ships with one that was trained on fixed synthetic data and has a cautious fixed cut-off, so it is the same on every network. It only runs while the device behaviour model is switched off, because it adds little beside it: it reported none of 78 simulated attacks.

It gets more useful when it learns from your own traffic. Turn on "Learn what normal traffic looks like here" (on the OPNsense Dashboard under Machine learning, or in LuCI's Karamazov settings), and it runs beside the device model.

<details>
<summary><b>How it learns, and when a new model is used</b></summary>

1. It keeps a rolling sample of finished connections that no check flagged. Devices are stored as salted hashes, never as addresses, and no single address may make up more than 2% of the sample, so one busy machine cannot define "normal".
2. When it has at least 2,000 connections collected over at least a day, it trains a new model, at most once a day.
3. It sets the new model's alarm cut-off from part of your own traffic, so that only the most unusual sliver of normal traffic would cross it.
4. It tests the new model on traffic it did not train on, plus anomalies it plants into that traffic. The new model is used only if it raises false alarms on under 5% of the held-back traffic and catches at least 80% of the planted anomalies. Otherwise the current model stays and the reason is shown.

</details>

<details>
<summary><b>Limits worth knowing</b></summary>

- Its findings raise alerts only. It never bans anything on its own score.
- If you mark its findings as false alarms on the Threats page and they pile up, OPNsense switches back to the previous model.
- Learning needs traffic that is mostly normal. If something on your network is already compromised while it learns, that behaviour can end up counted as normal. Keep the blocklists and behaviour checks on; the model adds to them.

</details>

## Install on OPNsense

You need OPNsense 26.7 on amd64, Suricata set up under [Services > Intrusion Detection](https://docs.opnsense.org/manual/ips.html) with EVE logging, and a backup (System > Configuration > Backups, plus a VM snapshot if the firewall is virtual). Memory: about 1 GiB for Karamazov, about 1.4 GiB more for local ClamAV and about 1.8 GiB for Suricata. 8 GiB of RAM is comfortable; on 4 GiB use the lite package. DNS blocking adds about 50 MiB per 100,000 domains.

On the firewall, as root (console option 8, or SSH):

```sh
fetch -o /tmp/karamazov-install.sh https://raw.githubusercontent.com/morphingbiscuit-byte/os-karamazov/main/deploy/install.sh
sh /tmp/karamazov-install.sh          # full package
sh /tmp/karamazov-install.sh --lite   # or the lite package
```

<p align="center"><sub>TABLE VI<br>OPNSENSE PACKAGES</sub></p>

| Package | Includes | Good for |
| --- | --- | --- |
| full | Everything | Firewalls with 8 GiB of RAM or more |
| lite | Blocking, feeds, DNS blocking, your lists, behaviour checks and the model; no app detection or file scanning | Small boxes and VMs |

The script downloads the release, checks it against the published SHA-256 sums, installs what it needs with `pkg` and registers the plugin. `--version X.Y.Z` picks a release, `--file PATH` installs a package you built, and `--no-deps` skips `pkg install`. The script is short; read it before you run it.

### First steps on OPNsense

1. Reload the web page and open Services > Karamazov NGFW.
2. On Inspection, add a zone for each network you want covered (HOME, IOT, GUEST, whatever suits you), with its interfaces and mode. Add your admin network to Protected networks.
3. On the Dashboard, switch off any module you do not need, turn Karamazov on with the mode left on Monitor, and choose Save and apply.
4. On Policy & Rollback, choose Update now to download the feeds.
5. Back on the Dashboard, fix anything the Setup check marks as a problem.
6. Watch Threats for a few days. When the findings look right, set the global mode and the zones you trust it with to Enforce.
7. If you like, set Block bad domains in DNS to include the domain feeds, and add any domain that must keep working to the DNS allowlist on the Behaviour checks page.
8. For a message on your phone when something serious is found, fill in Send messages to on the Dashboard. See [Notifications](#notifications).

Traffic outside every zone shows as `UNZONED` and is only monitored unless you change that.

## Install on OpenWrt

You need OpenWrt 22.03 or later with firewall4 (the default since 22.03), at least 256 MB of RAM and about 25 MB of free storage, mostly for Python. App detection (karamazov-dpid) needs OpenWrt 23.05 or later and is best on routers with 512 MB of RAM or more. Intrusion prevention ([karamazov-ips](docs/INTRUSION-PREVENTION.md)) needs OpenWrt 23.05 or later on an x86-64, 64-bit ARM or ARMv7 router; it cuts off connections that match a rule for a known attack.

<p align="center"><sub>TABLE VII<br>OPENWRT PACKAGES</sub></p>

| OpenWrt | Package type | karamazov and luci-app-karamazov | karamazov-dpid | karamazov-ips |
| --- | --- | --- | --- | --- |
| 22.03 | `.ipk` | yes | no (its nDPI 4.0 is too old) | no |
| 23.05 | `.ipk` | yes | from source | from source, not for MIPS |
| 24.10 | `.ipk` | yes | from source | from source, not for MIPS |
| 25.12 | `.apk` | yes | `aarch64_cortex-a53`; others from source | `aarch64_cortex-a53`; others from source, not for MIPS |

1. Connect to the router with SSH and download the two packages for its OpenWrt release. This looks up the names in the list of checksums and compares each file with it; every line should end in `OK`:

   ```sh
   cd /tmp && . /etc/openwrt_release
   U=https://github.com/morphingbiscuit-byte/os-karamazov/releases/latest/download
   wget -O sums $U/SHA256SUMS-openwrt
   grep -E "openwrt-${DISTRIB_RELEASE%.*}_(luci-app-)?karamazov[-_]" sums > mine
   while read -r sum file; do wget -O "$file" "$U/$file"; done < mine
   sha256sum -c mine
   ```

   You can also download them on a computer from the [Releases](https://github.com/morphingbiscuit-byte/os-karamazov/releases) page and copy them to `/tmp` on the router with `scp`.
2. Install them, letting the package manager fetch Python and the other dependencies from the OpenWrt feeds:

   On 22.03, 23.05 and 24.10 ([opkg guide](https://openwrt.org/docs/guide-user/additional-software/opkg)):

   ```sh
   opkg update
   opkg install /tmp/openwrt-*_karamazov_*.ipk /tmp/openwrt-*_luci-app-karamazov_*.ipk
   ```

   On 25.12 and later ([apk guide](https://openwrt.org/docs/guide-user/additional-software/apk)). The packages are not signed with an OpenWrt key, so apk needs `--allow-untrusted`:

   ```sh
   apk update
   apk add --allow-untrusted /tmp/openwrt-*_karamazov-*.apk /tmp/openwrt-*_luci-app-karamazov-*.apk
   ```
3. Optional: app detection and intrusion prevention. Releases carry the compiled packages for one processor only, `aarch64_cortex-a53` with OpenWrt 25.12, which many current Wi-Fi 6 routers have; `grep DISTRIB_ARCH /etc/openwrt_release` on the router prints yours. For app detection also get `openwrt-25.12_aarch64_cortex-a53_karamazov-dpid-...`, and for intrusion prevention `openwrt-25.12_aarch64_cortex-a53_karamazov-ips-...`, and install them in the same way after the first two (check them against `SHA256SUMS-openwrt`). For another processor, build them from source: see "Build the OPNsense and OpenWrt packages" below.
4. Reload LuCI. If Services > Karamazov is not in the menu, log out and in again.

### First steps on OpenWrt

1. Open Services > Karamazov > Settings in LuCI, tick Enable, leave the mode on Monitor, and choose Save & Apply.
2. The first feed download starts about a minute later; after that, feeds update every 12 hours. Overview has an Update feeds now button.
3. To include DNS lookups in the checks, tick DNS questions on the What to watch tab and turn on Log queries under Network > DHCP and DNS.
4. Look at the Overview page. A Setup check at the top names settings that have no effect as they are, such as a package that is missing.
5. Watch the Overview page for a few days. When the findings look right, switch to Enforce, either for everything or only for a zone (a guest network, say).

The router's memory decides how many devices are learned: 64 below 512 MB, up to 1,024 with 4 GB. Overview says when your network has more, and Settings > Most devices to learn changes the limit.

<details>
<summary><b>Command line</b></summary>

The same works from the command line:

```sh
uci set karamazov.main.enabled=1 && uci commit karamazov
service karamazov restart
karamazov status          # services, counts, feeds, learning state (JSON)
karamazov threats         # recent findings
karamazov false-alarm 12  # silence this finding for this device and destination for a week; add "no" to undo
karamazov silenced        # what is silenced, until when; karamazov unsilence <id> takes one back
karamazov confirm-attack 12  # this was a real attack: report similar behaviour earlier; add "no" to undo
karamazov bans            # active bans; karamazov unban <address> lifts one
karamazov ban 198.51.100.7 3600  # block an address for an hour
karamazov notify --test   # send a test notification
```

</details>

<details>
<summary><b>Notes for routers: memory, flash and reboots</b></summary>

Findings and feeds are kept in RAM (`/var`), so flash is not worn by constant writes and they are lost on a reboot. False alarm marks are kept on flash. The findings database is capped at 16 MB by default. Bans are copied to flash every hour and when the service stops. Stopping the service removes its firewall table and DNS block list, so a stopped Karamazov never blocks.

</details>

## Threat feeds

31 feeds are built in. 20 are on by default and 11 are opt-in; some opt-in feeds need a free account key from the provider.

<p align="center"><sub>TABLE VIII<br>BUILT-IN THREAT FEEDS</sub></p>

| Type | On by default | Opt-in | OpenWrt |
| --- | --- | --- | --- |
| IP blocklists | 12 | 6 (Tor exit nodes, AbuseIPDB, HaGeZi IPs and others) | yes |
| Domains | 2 (HaGeZi Threat Intelligence, CERT Polska) | 2 (HaGeZi medium, PhishTank) | yes |
| Suricata rules | 5 (ET Open, abuse.ch, OISF traffic ID) | | no |
| YARA rules | 1 (YARA Forge core) | | no |
| File hashes and ClamAV signatures | | 3 (MalwareBazaar, Sanesecurity, InterServer) | no |
| Threat-intel platforms | | 1 (AlienVault OTX) | no |

Since October 2026, abuse.ch serves URLhaus, ThreatFox and MalwareBazaar exports only to signed-in users, so those need your own key. The full list with licences is in [`feeds_manifest.json`](opnsense-plugin/src/opnsense/scripts/OPNsense/Karamazov/feeds_manifest.json).

## Your own rules and feeds

On OPNsense, the Rules & Lists page holds four lists you can type into or fill from a text file:

<p align="center"><sub>TABLE IX<br>YOUR OWN LISTS</sub></p>

| List | Used by |
| --- | --- |
| IP addresses and ranges | The firewall, in both directions, before your other rules |
| Domains (subdomains included) | DNS blocking, and the DNS, TLS and HTTP checks |
| SHA-256 file hashes | The first file-scanning step |
| Suricata rules | Intrusion detection, as the "Karamazov local" ruleset (enable it once under Intrusion Detection) |

Every line is checked when you save. Lines that are too broad, malformed or would hit a protected network are skipped, and the page says which ones and why. You can add up to 32 feeds of your own (IP, domain, hash, Suricata or YARA) by HTTPS address, and copy your whole setup to another firewall by exporting one rules file and importing it there.

On OpenWrt, the Feeds and lists tab takes your own blocked addresses and domains, and My feeds takes IP or domain feeds by HTTPS address. Addresses that are private, carrier-grade NAT or protected are skipped.

## Notifications

Karamazov can send a short message when it finds something serious (score 70 or more, unless you change it). It is off until you enter an https address (at most 500 characters, without a user name), on the Dashboard of OPNsense or the Notifications tab in LuCI. At most one message is sent every five minutes, and each finding is told once.

- Phone: install the [ntfy](https://ntfy.sh/) app, subscribe to a long topic name that nobody can guess, and enter `https://ntfy.sh/` followed by that name.
- Slack or Mattermost: enter the address of an incoming webhook and choose JSON. Discord takes the same with `/slack` at the end of its webhook address.

The message leaves your network. It names only the kind and score of each finding, unless you turn on Include addresses. Anybody who knows the name of a public ntfy topic can read it. Send a test message with the button beside the settings.

On OpenWrt the address is kept in `/etc/config/karamazov_notify`, apart from the other settings, so that LuCI users who may only look cannot read it. An address from an older version is moved there at the first start.

## Upgrade and remove

OPNsense: run the installer again to upgrade; settings, feeds, bans and the active model are kept.

```sh
sh /usr/local/share/karamazov/uninstall.sh          # remove, keep data in /var/db/karamazov
sh /usr/local/share/karamazov/uninstall.sh --purge  # also remove data, quarantine and the service account
```

OpenWrt: install the newer files the same way to upgrade; `/etc/config/karamazov` and `/etc/config/karamazov_notify` are kept. To remove (if you installed karamazov-ips or karamazov-dpid, name them before `karamazov`):

```sh
opkg remove luci-app-karamazov karamazov   # 22.03 to 24.10
apk del luci-app-karamazov karamazov       # 25.12 and later
```

Removing it also removes its firewall table, DNS block list and scheduled jobs.

## Build it yourself

<details>
<summary><b>Build the OPNsense and OpenWrt packages</b></summary>

OPNsense, on a FreeBSD 15 or OPNsense 26.7 machine with a C compiler:

```sh
pkg install -y gmake python3 ndpi libpcap
gmake test
bash deploy/build_pkg.sh --with-ndpi
sh deploy/install.sh --file dist/os-karamazov-2.7.1.tar.gz   # on the firewall
```

| Option | Effect |
| --- | --- |
| `--components=dpi,heuristics,av` | Build only these parts. Blocking, feeds, DNS blocking and your lists are always included. |
| `--without=dpi,av` | Leave parts out. |
| `--cpu=generic`, `v2`, `v3`, `native` | `generic` runs on any amd64 CPU. `v3` is faster on CPUs with AVX2 but will not run on Atom, Celeron J/N or older chips. |
| `--with-ndpi` | Include app detection (needs the `ndpi` package). |
| `--variant=NAME` | Add a suffix to the output file names. |

OpenWrt: this repository is also an OpenWrt package feed. In an [OpenWrt SDK](https://openwrt.org/docs/guide-developer/toolchain/using_the_sdk) for your release and CPU:

```sh
echo "src-git karamazov https://github.com/morphingbiscuit-byte/os-karamazov.git" >> feeds.conf.default
./scripts/feeds update -a
./scripts/feeds install -p karamazov karamazov luci-app-karamazov karamazov-dpid karamazov-ips
make defconfig
make package/karamazov/compile package/luci-app-karamazov/compile package/karamazov-dpid/compile
```

With [Rust](https://rustup.rs) installed, two scripts add the parts written in Rust for your CPU (as printed by `grep DISTRIB_ARCH /etc/openwrt_release`). Run the first before you compile `karamazov-dpid`, which otherwise uses its parser in C, and the second before `karamazov-ips`, which has no version for MIPS:

```sh
feeds/karamazov/deploy/build_rust_parser.sh <CPU>
feeds/karamazov/deploy/build_rust_ips.sh <CPU> && make package/karamazov-ips/compile
```

On Linux, `make test` runs the full test suite without building anything.

</details>

## More detail

| Document | What it covers |
| --- | --- |
| [Architecture](docs/ARCHITECTURE.md) | How the parts fit together, memory use and file layout |
| [Security model](docs/SECURITY-MODEL.md) | Trust boundaries, rule order, DNS blocking, ban persistence and feed handling |
| [Shared training data](docs/TRAINING-DATA.md) | What is sent if you agree, who gets it and how to delete it |
| [Operations runbook](docs/OPERATIONS-RUNBOOK.md) | Moving from Monitor to Enforce, feeds, rollback and troubleshooting |
| Security audits [1.5.2](docs/SECURITY-AUDIT-1.5.2.md), [1.5.1](docs/SECURITY-AUDIT-1.5.1.md) | Findings, fixes and known limits |
| [Benchmarks](docs/BENCHMARKS.md) | How the measurements are made, and what they cannot show |
| [Web UI guide](docs/UI-GUIDE.md) | Every page under Services > Karamazov NGFW, and the LuCI pages |
| [Development](docs/DEVELOPMENT.md) | Repository layout, tests and coding rules |

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

BSD 2-Clause, the same as OPNsense. See [LICENSE](LICENSE). Bundled rules and feeds keep their own licences; feed terms are listed in `feeds_manifest.json`.
