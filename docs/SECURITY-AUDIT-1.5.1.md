# Security audit for 1.5.1

A source review of the whole repository with tests, made between the releases 1.5.0 and 1.5.1. The
project reviewed its own code, so this is not an independent audit. Every finding below was reproduced or traced
from its source to its effect. The fixes have regression tests in `tests/test_hardening.py`,
`tests/test_shared_folders.py` and `tests/test_policy.c`; the reconnection in number 2 was checked with a live
capture between two network namespaces, which the test suite does not repeat.

## Scope and attack surface

| Entry point | Who can reach it | Runs as |
|---|---|---|
| Packets seen by `karamazov-dpid` | Anyone who can send traffic through the firewall | Root while opening the capture, then the service user |
| Suricata events, conntrack and DNS log lines | The same, through names, addresses and sizes | Service user on OpenWrt, root on OPNsense |
| Files from Suricata and the web proxy | Any web server a user visits | Root on OPNsense (not on OpenWrt) |
| Threat feeds | The feed's operator, or whoever takes over the feed | Root |
| Enforcer socket | Members of the service group | Root |
| Web pages and their API | Signed-in administrators | Root, through `configd` or `rpcd` |
| Release and installation | The repository, GitHub Actions, the download path | Root |

## Findings

| No. | Severity | Finding | Present in 1.5.0 | State |
|---|---|---|---|---|
| 1 | High | A crafted ZIP file raised an exception that nothing caught and stopped the file scanner. Later files were not scanned until a restart. | yes | fixed |
| 2 | High | `karamazov-dpid` kept one connection to the enforcer and one to the behaviour engine. Both close idle connections, so its bans and reports were lost a few seconds after start. | yes | fixed |
| 3 | Medium | The file scanner and the web proxy filter blocked content in Monitor mode, although Monitor promises to block nothing. | yes | fixed |
| 4 | Medium | On OpenWrt a taken-over service user could become root: `chown -R` on shared folders followed links, and root wrote files with fixed names and loaded the nftables table from folders the service user owned. OPNsense had the same pattern with fixed names. | yes | fixed |
| 5 | Medium | An error in one feed or a feed that sent data very slowly could stop the whole feed update. | yes | fixed |
| 6 | Medium | A failed action after a ban removed the ban, even when the address had been banned before. | yes | fixed |
| 7 | Low | A reset packet could be answered with a reset, a ban could name the wrong side of a connection, and the flow table used a predictable hash seed. | yes | fixed |
| 8 | Low | JSON files with an unexpected structure, a full quarantine folder or an unusual ICAP request could stop a service or drop a request without a reply. | yes | fixed |
| 9 | Low | The LuCI page passed values from the network to a function that treats strings as markup. Markup characters are removed before storage, so no exploit was found. The page no longer relies on that. | yes | fixed |
| 10 | Low | Devices beyond the limit (64 on OpenWrt) were left out of behaviour checks without a notice in LuCI. | yes | fixed |

For number 4 the test on OpenWrt 23.05.6 repeated the attack as the service user. Links in the settings and ban
folders were refused, and links in the folders it may write to were not followed by root's jobs.

## Checked, no finding

- Command execution: no shell with outside input. Arguments go to programs as lists.
- SQL: every query is parameterised, and search patterns are escaped.
- Web API: identifiers, addresses, names and page sizes are checked on the server. The OPNsense pages use
  `textContent` only.
- Feed downloads: HTTPS only, pinned address, private and local targets refused, redirects checked again,
  size limits, last good copy.
- DNS lists: names are checked against a strict pattern, and Unbound or dnsmasq tests the file before it is used.
- YARA and Suricata rules typed by the administrator: size, module, regular expression and range limits.
- Model files: size, checksum, tree bounds and cycles are checked in C and in Python.
- Snapshots: names and contents are checked before a restore.
- Installer and release: checksum before unpacking, no absolute or parent paths, GitHub Actions pinned by commit,
  minimal token rights, tags that cannot move.
- Secrets: none in the tracked files or in the git history.
- Tools: bandit, zizmor, shellcheck and cppcheck. What they reported and is not listed above was a false alarm or a
  matter of style.

## Known limits

- **On OPNsense the behaviour engine, the file scanner and the web proxy filter run as root.** This is the most
  useful next step. It was not changed because it has to be tested on an appliance.
- The web proxy filter can hold 32 requests of 25 MB each in memory at the same time.
- `karamazov-dpid` sends resets on IPv4 only.
- Release files have checksums and a GitHub build attestation. The OpenWrt packages have no OpenWrt signature.
- Not covered: a test on a physical router or an OPNsense appliance, a penetration test over a network, and the
  code of Suricata, nDPI, ClamAV and YARA.

## Do next

1. Run the three OPNsense services as the service user, tested on an appliance.
2. Sign the OpenWrt packages with a key of their own.
3. Give the web proxy filter one memory limit for all requests together.
