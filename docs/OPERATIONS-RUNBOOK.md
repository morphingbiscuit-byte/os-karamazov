# Operations Runbook: Karamazov NGFW (`os-karamazov`)

How to roll Karamazov out safely, manage threat feeds, roll back, and troubleshoot. Commands run on the firewall as root.

## 1. Ground rules

- **Back up first.** System > Configuration > Backups, plus a VM snapshot if the firewall is virtual.
- **Never edit `/usr/local/etc/suricata/suricata.yaml`.** Karamazov writes its Suricata overrides to `/usr/local/etc/suricata/conf.d/karamazov.yaml` and its rules to `/usr/local/etc/suricata/rules.d/`.
- **Keep your management path protected.** Add the networks you administer the firewall from, your gateways and your hypervisor host to **Protected networks** (Inspection page). The firewall's own interface addresses are always protected, and private (RFC 1918) addresses are never banned automatically.

## 2. Installation

See the [README](../README.md#install). The installer verifies the release checksum, installs dependencies, creates the `_karamazov` account and registers the plugin. It leaves Karamazov **disabled** with the global mode on **Monitor**.

## 3. Rolling out: monitor first, then enforce

The global mode caps every zone. In **Monitor**, nothing is blocked anywhere. In **Enforce**, zones set to `enforce` block and zones set to `monitor` keep logging. New zones start in `monitor`; traffic outside every zone (`UNZONED`) is monitored unless you change it.

### Phase A: observe (first 2 to 3 days)

1. Add your zones (Inspection), switch off modules you do not need (Dashboard), and enable Karamazov with the global mode on **Monitor**.
2. Under Policy & Rollback, choose **Update now** to download the feeds.
3. Review **Threats** daily, per zone. Look at recurring findings from `ja4_mismatch`, `beacon_c2`, `dga_dns`, `nrd_domain`, `exfil_asym` and `rogue_doh`.
4. Allow legitimate scanners, backup jobs and known CDNs with an `allow` DPI rule (Active DPI) or add them to Protected networks.
5. Check that `self_test.py --json` reports `ml_models.ok = true`.

### Phase B: enforce

1. Keep **Allow blocking internal hosts** off unless you want infected internal machines isolated; with it off, only external addresses are banned.
2. Set the zones that should block to `enforce`, then switch the global mode to **Enforce** and choose **Apply** (it validates before reloading).
3. Watch Dashboard and Threats closely for the next couple of hours.

## 4. Threat feeds

- 23 HTTPS feeds are listed in `feeds_manifest.json`: 17 are on by default, 6 are opt-in (4 of those need an API key you supply).
- Manual sync and rollback:
  ```sh
  configctl karamazov updatefeeds
  configctl karamazov rollbackfeeds
  ```
- `update_feeds.py` downloads into `/var/db/karamazov/staging/`, removes any entry overlapping your protected networks, validates with `suricata -T`, `yarac` and a staged `pfctl -nf`, keeps the previous set in `previous/`, swaps atomically and reloads Suricata.
- With **Update feeds automatically** on (Dashboard), feeds refresh every 4 hours (`17 */4 * * *`).

## 5. Rollback

| Level | What it restores | Web UI | Command |
|---|---|---|---|
| 1 | ML model: `active.karamazovml` to `previous` or `factory-default` | Policy & Rollback > Level 1 | `configctl karamazov policy mlrollback factory-default` |
| 2 | Threat feeds, rules and the feed ban table | Policy & Rollback > Level 2 | `configctl karamazov rollbackfeeds` |
| 3 | Selected Karamazov configuration files from a snapshot | Policy & Rollback > Restore files | `/usr/local/opnsense/scripts/OPNsense/Karamazov/karamazovctl.py rollback --to <id>` |
| 4 | The whole firewall | n/a | Restore your VM snapshot or OPNsense configuration backup |

### Emergency disable

If Karamazov blocks something it should not and you need it out of the path immediately:

```sh
/usr/local/opnsense/scripts/OPNsense/Karamazov/karamazovctl.py stop all
pfctl -a karamazov -F all                       # drop Karamazov's pf rules and ban tables
rm -f /usr/local/etc/suricata/conf.d/karamazov.yaml
configctl ids restart                           # only if Suricata is in use
```

Then disable Karamazov on the Dashboard so it stays off after a reboot. To remove it completely, run `sh /usr/local/share/karamazov/uninstall.sh`.

## 6. Routine checks and troubleshooting

```sh
K=/usr/local/opnsense/scripts/OPNsense/Karamazov
$K/karamazovctl.py status                       # daemon states
$K/karamazovctl.py validate                     # config, protected networks, DPI policy
$K/self_test.py --json                          # configs, model SHA-256, compiled YARA, database
$K/query_db.py events --min-score 70 --limit 25 # recent high-severity findings
pfctl -a karamazov -t karamazov_ban -T show     # current bans
cat /usr/local/share/karamazov/VERSION          # installed release
```

### Common problems

- **Menu missing after install:** reload the browser page; the installer clears OPNsense's menu cache.
- **`karamazov-dpid` will not start:** run `ldd /usr/local/sbin/karamazov-dpid`. A `not found` line usually means the `ndpi` package is missing; install it or leave Active DPI off.
- **Suricata `eve.sock` absent:** `karamazov-heuristics` falls back to tailing `/var/log/suricata/eve.json` automatically.
- **Remote ClamAV unreachable:** check `clamd_mode`, `clamd_host` and `clamd_port` (3310) in `/usr/local/etc/karamazov/avd.json`, or switch back to local.
- **Custom YARA rule rejected:** rules must be at most 64 KiB, have no unbounded `.*` or `.+`, and include a file-magic, `filesize` or offset guard or a literal of at least 4 bytes.
