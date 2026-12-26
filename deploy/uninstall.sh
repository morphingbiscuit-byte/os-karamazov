#!/bin/sh
# Remove os-karamazov from an OPNsense firewall.
#   sh /usr/local/share/karamazov/uninstall.sh          # keep data in /var/db/karamazov
#   sh /usr/local/share/karamazov/uninstall.sh --purge  # also delete data, quarantine and the _karamazov account
# The Karamazov settings in config.xml are left in place; they are ignored once the plugin is gone.
set -eu

PURGE=0
LIST=/usr/local/share/karamazov/installed-files.txt

case "${1:-}" in
  "") ;;
  --purge) PURGE=1 ;;
  -h|--help) sed -n '2,5p' "$0"; exit 0 ;;
  *) echo "Unknown option: $1" >&2; exit 2 ;;
esac

die() { echo "ERROR: $*" >&2; exit 1; }
note() { echo "==> $*"; }

[ "$(uname -s)" = "FreeBSD" ] || die "run this on the OPNsense firewall (FreeBSD), not on $(uname -s)."
[ "$(id -u)" -eq 0 ] || die "run as root."
[ -f "${LIST}" ] || die "${LIST} not found; was os-karamazov installed with install.sh?"

note "Stopping Karamazov services"
if [ -x /usr/local/opnsense/scripts/OPNsense/Karamazov/karamazovctl.py ]; then
  /usr/local/opnsense/scripts/OPNsense/Karamazov/karamazovctl.py stop all || true
fi
# The virus scanner that Karamazov started itself; one that somebody else set up is left alone.
for svc in clamav_clamd clamav_freshclam; do
  if grep -q '^# managed by karamazovctl' "/etc/rc.conf.d/${svc}" 2>/dev/null; then
    service "${svc}" onestop >/dev/null 2>&1 || true
    rm -f -- "/etc/rc.conf.d/${svc}"
  fi
done
pfctl -a karamazov -F all >/dev/null 2>&1 || true

note "Removing installed files"
while IFS= read -r path; do
  case "${path}" in
    # The learned model and the feeds are data: only --purge removes them.
    /var/db/karamazov/*) continue ;;
    /usr/local/*) ;;
    *) echo "skipping unexpected path ${path}" >&2; continue ;;
  esac
  case "${path}" in *..*) continue ;; esac
  if [ -f "${path}" ] || [ -L "${path}" ]; then
    rm -f -- "${path}"
  fi
done < "${LIST}"
rm -f -- "${LIST}" /usr/local/share/karamazov/VERSION
rm -rf -- /usr/local/libexec/karamazov /usr/local/etc/karamazov
rm -f -- /usr/local/etc/suricata/conf.d/karamazov.yaml /etc/rc.conf.d/karamazov_* \
  /var/db/clamav/karamazov-* \
  /usr/local/etc/suricata/rules.d/karamazov-* /usr/local/etc/suricata/opnsense.rules/karamazov-*
# DNS block list: remove it and restart Unbound so the blocked names resolve again.
if [ -f /usr/local/etc/unbound.opnsense.d/karamazov-dnsbl.conf ]; then
  rm -f -- /usr/local/etc/unbound.opnsense.d/karamazov-dnsbl.conf
  /usr/local/sbin/configctl unbound restart >/dev/null 2>&1 || true
fi
rmdir /usr/local/share/karamazov/yara /usr/local/share/karamazov 2>/dev/null || true
if service suricata status >/dev/null 2>&1; then
  note "Restarting Suricata without the Karamazov overrides"
  configctl ids restart >/dev/null 2>&1 || true
fi

note "Reloading OPNsense"
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json
service configd restart
configctl filter reload >/dev/null 2>&1 || true

if [ "${PURGE}" -eq 1 ]; then
  note "Purging data and the _karamazov account"
  rm -rf -- /var/db/karamazov /var/spool/karamazov /var/run/karamazov
  for account in _karamazov_enf _karamazov_feed _karamazov; do
    if pw user show "${account}" >/dev/null 2>&1; then pw userdel "${account}"; fi
    if pw group show "${account}" >/dev/null 2>&1; then pw groupdel "${account}"; fi
  done
fi

echo "os-karamazov removed."
