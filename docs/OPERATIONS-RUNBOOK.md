# Operations Runbook: Karamazov NGFW (`os-karamazov`)

How to roll Karamazov out safely, manage threat feeds, roll back, and troubleshoot. Commands run on the firewall as root.

## 1. Ground rules

- **Back up first.** System > Configuration > Backups, plus a VM snapshot if the firewall is virtual.
- **Never edit `/usr/local/etc/suricata/suricata.yaml`.** Karamazov writes its Suricata overrides to `/usr/local/etc/suricata/conf.d/karamazov.yaml` and its rules to `/usr/local/etc/suricata/rules.d/`.
- **Keep your management path protected.** Add the networks you administer the firewall from, your gateways and your hypervisor host to **Protected networks** (Inspection page). The firewall's own interface addresses are always protected, and private (RFC 1918) addresses are never banned automatically.

## 2. Installation

See the [README](../README.md#install-on-opnsense). The installer verifies the release checksum, installs dependencies, creates the `_karamazov` account and registers the plugin. It leaves Karamazov **disabled** with the global mode on **Monitor**.

## 3. Rolling out: monitor first, then enforce

The global mode caps every zone. In **Monitor**, nothing is blocked anywhere; this includes the file scanner and the web proxy, which record what they would have stopped (since 1.5.1), and the address lists (since 2.6.1). An address you ban by hand is blocked in both modes, and a ban that is running when you switch to Monitor runs on. In **Enforce**, zones set to `enforce` block and zones set to `monitor` keep logging. New zones start in `monitor`; traffic outside every zone (`UNZONED`) is monitored unless you change it.

### Phase A: observe (first 2 to 3 days)

1. Add your zones (Inspection), switch off modules you do not need (Dashboard), and enable Karamazov with the global mode on **Monitor**.
2. Under Policy & Rollback, choose **Update now** to download the feeds.
3. Open the **Setup check** on the Dashboard and work through anything marked Problem or Check.
4. Read the "start-up" incident once after the first day: it lists regular calls and uploads of the first day, most of them ordinary. What goes on afterwards is told once more for its device, marked "from the start"; check those first. Then review **Threats** daily, per zone, and mark wrong findings with **False alarm**. A mark silences that check for that device and destination only, and for a scan or a spread up to twice the marked number of addresses. The first mark lasts 7 days; if the finding is shown again and you mark it again, 30 days, then 90. **Silenced** lists every mark with its end date and Undo. Mark a finding only when you know its cause. Use **Real attack** when a finding was right: similar behaviour is then reported earlier.
5. Allow legitimate scanners, backup jobs and known CDNs with an `allow` rule (Applications page) or add them to Protected networks.
6. Check that `self_test.py --json` reports `ml_models.ok = true`.

### Phase B: enforce

1. Keep **Allow blocking internal hosts** off unless you want infected internal machines isolated; with it off, only external addresses are banned.
2. Set the zones that should block to `enforce`, then switch the global mode to **Enforce** and choose **Save and apply** (it validates before reloading).
3. Optionally set **Block bad domains in DNS** to include the domain feeds. Devices that use the firewall's Unbound resolver then get NXDOMAIN for known malware, phishing and command-and-control names. Add any domain that must keep working to the DNS allowlist on the Behaviour checks page.
4. Watch Dashboard and Threats closely for the next couple of hours.

Since 1.5, Enforce blocks far less than before. A finding with a high score that did not block says why ("needs a second kind of evidence", "address in ordinary use here"). Since 2.3 it can also block, on OpenWrt only and only if you switch on **Block password guessing and floods on behaviour alone** (`block_behaviour`), password guessing from the internet and targets of a large TCP flood from your network, without a second kind of evidence. If somebody works on your servers from outside with scripts that open many short connections, add that address to the protected networks first. If you relied on earlier versions to block on other behaviour alone, block the address by hand from the Threats page after you have looked at it.

Automatic bans start at 15 minutes (or 24 hours for high scores) and grow four times for each return within 30 days of the previous ban ending, up to 30 days. Unbanning an address by hand also clears its history. Bans are saved to `/var/db/karamazov/enforcer/bans.json` and come back after a restart or reboot.

## 4. Threat feeds

- 31 HTTPS feeds are listed in `feeds_manifest.json`: 20 are on by default and 11 are opt-in. MalwareBazaar, AlienVault OTX and AbuseIPDB need an account key: put it in `/usr/local/etc/karamazov/keys/abusech_auth_key`, `otx_api_key` or `abuseipdb_api_key` (owner root, mode 0600). Since October 2026, abuse.ch serves URLhaus, ThreatFox and MalwareBazaar exports only with an Auth-Key, so those stay opt-in.
- The default domain feed is HaGeZi's Threat Intelligence Feeds (mini, about 125,000 domains). It drives the domain detector and, when enabled, DNS blocking.
- Manual sync and rollback:
  ```sh
  configctl karamazov updatefeeds
  configctl karamazov rollbackfeeds
  ```
- `update_feeds.py` downloads into `/var/db/karamazov/staging/`, removes any entry overlapping your protected networks, validates with `suricata -T`, `yarac` and a staged `pfctl -nf`, keeps the previous set in `previous/`, swaps atomically and reloads Suricata. When DNS blocking uses the feeds, it then rebuilds the Unbound block list.
- With **Update feeds automatically** on (Dashboard), feeds refresh every 4 hours (`17 */4 * * *`).

## 5. Rollback

| Level | What it restores | Web UI | Command |
|---|---|---|---|
| 1 | ML model: `active.karamazovml` to `previous` or `factory-default` | Policy & Rollback > Level 1 | `configctl karamazov policy mlrollback factory-default` |
| 2 | Threat feeds, rules, the feed ban table and the DNS block list | Policy & Rollback > Level 2 | `configctl karamazov rollbackfeeds` |
| 3 | Selected Karamazov configuration files from a snapshot | Policy & Rollback > Restore files | `/usr/local/opnsense/scripts/OPNsense/Karamazov/karamazovctl.py rollback --to <id>` |
| 4 | The whole firewall | n/a | Restore your VM snapshot or OPNsense configuration backup |

### Emergency disable

If Karamazov blocks something it should not and you need it out of the path immediately:

```sh
/usr/local/opnsense/scripts/OPNsense/Karamazov/karamazovctl.py stop all
pfctl -a karamazov -F all                       # drop Karamazov's pf rules and ban tables
rm -f /usr/local/etc/suricata/conf.d/karamazov.yaml
configctl ids restart                           # only if Suricata is in use
rm -f /usr/local/etc/unbound.opnsense.d/karamazov-dnsbl.conf && configctl unbound restart   # DNS blocking
```

Then disable Karamazov on the Dashboard so it stays off after a reboot. To remove it completely, run `sh /usr/local/share/karamazov/uninstall.sh`.

## 6. Routine checks and troubleshooting

```sh
K=/usr/local/opnsense/scripts/OPNsense/Karamazov
$K/health.py | python3 -m json.tool              # setup check (same as the Dashboard card)
$K/karamazovctl.py status                       # daemon states
$K/karamazovctl.py validate                     # config, protected networks, DPI policy
$K/self_test.py --json                          # configs, model SHA-256, compiled YARA, database
$K/query_db.py events --min-score 70 --limit 25 # recent high-severity findings
pfctl -a karamazov -t karamazov_ban -T show     # current bans
$K/dns_blocklist.py --no-reload                 # rebuild the DNS block list and print its counts
cat /usr/local/share/karamazov/VERSION          # installed release
```

### Common problems

- **No notification arrives:** choose **Send a test notification** on the Dashboard; it says what failed. Messages are about new findings at or above the chosen score only. `configctl karamazov notify` runs the five-minute job by hand and prints what it did.
- **Menu missing after install:** reload the browser page; the installer clears OPNsense's menu cache.
- **`karamazov-dpid` will not start:** run `ldd /usr/local/sbin/karamazov-dpid`. A `not found` line usually means the `ndpi` package is missing; install it or turn Application detection off.
- **Suricata `eve.sock` absent:** `karamazov-heuristics` falls back to tailing `/var/log/suricata/eve.json` automatically.
- **Remote ClamAV unreachable:** check `clamd_mode`, `clamd_host` and `clamd_port` (3310) in `/usr/local/etc/karamazov/avd.json`, or switch back to local.
- **A site stopped resolving after enabling DNS blocking:** look the name up with `drill name @127.0.0.1`. NXDOMAIN means it is on a list; add it (or its parent domain) to the DNS allowlist on the Behaviour checks page and choose Save and apply.
- **DNS blocking shows no effect:** devices must use the firewall as their DNS server. Clients with hard-coded DNS or DNS over HTTPS bypass it; the `rogue_doh` detector reports those.
- **Custom YARA rule rejected:** rules must be at most 64 KiB, have no unbounded `.*` or `.+`, and include a file-magic, `filesize` or offset guard or a literal of at least 4 bytes.
