# Security policy

os-karamazov runs as part of your firewall, so security reports get priority.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security > Report a vulnerability** on this repository
(https://github.com/morphingbiscuit-byte/os-karamazov/security/advisories/new).

Include what you can of:

- the affected version (`cat /usr/local/share/karamazov/VERSION` on the firewall) and your OPNsense version;
- the component (for example `karamazov-dpid`, the API, the feed updater) and the steps or input that trigger the issue;
- the impact you expect, and whether it needs an authenticated OPNsense user.

You should get an acknowledgement within 7 days. Fixes are released as a new version with a GitHub security advisory; reporters are credited unless they ask not to be.

## Supported versions

Only the latest release receives security fixes.

## Scope

In scope: everything in this repository, including the installer, the packaged daemons, the OPNsense plugin code and the default rules.

Out of scope: vulnerabilities in OPNsense, Suricata, nDPI, ClamAV, YARA or the third-party threat feeds themselves (report those upstream), and findings that need an attacker who is already root on the firewall.

Please test only against systems you own. Do not run scans or exploits against other people's networks or against the threat-feed providers.
