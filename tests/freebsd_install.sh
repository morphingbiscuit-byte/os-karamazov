#!/bin/sh
# On a FreeBSD test machine, as root: build the package, install it with deploy/install.sh, install it
# again over the files of a version that ran as root, and remove it. OPNsense itself is not there: its
# folder, configd and configctl are stand-ins. Never run this on a firewall in use.
set -u
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" -eq 0 ] || { echo "needs FreeBSD and root" >&2; exit 2; }
[ "${CI:-}" = true ] || [ "${1:-}" = --throwaway-machine ] || { echo "refused: this changes the system" >&2; exit 2; }
[ ! -e /usr/local/opnsense ] || { echo "refused: /usr/local/opnsense exists" >&2; exit 2; }

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
etc=/usr/local/etc/karamazov
db=/var/db/karamazov
failed=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; failed=1; }
check() { _what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "${_what}"; else bad "${_what}"; fi; }
owner() { [ "$(stat -f '%Su:%Sg %Mp%Lp' "$2")" = "$1" ]; }
install_it() {
  if sh "${root}/deploy/install.sh" --no-deps --file "${tarball}" >"${work}/install" 2>&1; then ok "$1"; else bad "$1"; fi
  grep -E 'WARNING|ERROR|denied|not permitted' "${work}/install"
  check "no model was left out" sh -c "! grep -q 'was not installed' ${work}/install"
}

SKIP_C_BUILD=1 DIST_DIR="${work}/dist" bash "${root}/deploy/build_pkg.sh" --cpu=generic >"${work}/build" 2>&1 || { tail -30 "${work}/build"; exit 1; }
tarball="$(find "${work}/dist" -name 'os-karamazov-*.tar.gz' | head -1)"
[ -f "${tarball}" ] || { echo "no package was built" >&2; exit 1; }

mkdir -p /usr/local/opnsense/mvc /usr/local/etc/rc.d /usr/local/sbin
printf '#!/bin/sh\nexit 0\n' >/usr/local/etc/rc.d/configd
cp /usr/local/etc/rc.d/configd /usr/local/sbin/configctl
chmod 0755 /usr/local/etc/rc.d/configd /usr/local/sbin/configctl

echo "== a new installation"
install_it "it installs"
check "the shared folder is root's and sticky" owner "root:_karamazov 1770" "${db}"
check "the models folder is the service user's" owner "_karamazov:_karamazov 0750" "${db}/models"
for m in active factory-default; do
  check "${m} is there" cmp "${db}/models/${m}.karamazovml" "${db}/models/factory-default.karamazovml"
  check "${m} is not root's" owner "_karamazov:_karamazov 0640" "${db}/models/${m}.karamazovml"
done
for d in feeds custom staging snapshots enforcer; do
  check "${d} is root's" owner "root:_karamazov 0750" "${db}/${d}"
done
check "the quarantine is the service user's" owner "_karamazov:_karamazov 0700" "${db}/quarantine"
check "the database is the service user's" [ "$(stat -f %Su "${db}/karamazov.db")" = _karamazov ]

check "the feed account is there" pw usershow _karamazov_feed
check "the enforcer's account is there" pw usershow _karamazov_enf

echo "== over a version that ran as root"
echo 203.0.113.7 >"${db}/feeds/karamazov-blocklist.txt"
echo '{"kept": 1}' >"${db}/models/flow-rules.json"
chmod 0600 "${db}/models/flow-rules.json"
cat "${db}/models/factory-default.karamazovml" >"${work}/model"
echo trained-here >"${db}/models/active.karamazovml"
rm -f "${db}/models/factory-default.karamazovml"
chown root:_karamazov "${db}/models" "${db}"/models/* "${db}"/karamazov.db*
chmod 1770 "${db}/models"
sed -i '' 's/service-user.sh/older.sh/' /usr/local/etc/rc.d/karamazov_heuristics
: >"${etc}/.karamazov_heuristics-without-root"
install_it "it installs again"
check "the block list was kept" grep -q 203.0.113.7 "${db}/feeds/karamazov-blocklist.txt"
check "the trained model was kept" grep -q trained-here "${db}/models/active.karamazovml"
check "a missing model was added" cmp "${work}/model" "${db}/models/factory-default.karamazovml"
check "files are handed over again at the next start" [ ! -e "${etc}/.karamazov_heuristics-without-root" ]
cp "${work}/model" "${db}/models/active.karamazovml"
echo '{"mode": "monitor"}' >"${etc}/heuristics.json"
sysrc karamazov_heuristics_enable=YES >/dev/null
check "the engine starts" service karamazov_heuristics start
sleep 3
check "it still runs" service karamazov_heuristics status
check "the models folder was handed over" owner "_karamazov:_karamazov 0750" "${db}/models"
check "nothing in it is root's" sh -c "! find ${db}/models -user root | grep ."
check "the database was handed over" [ "$(stat -f %Su "${db}/karamazov.db")" = _karamazov ]

echo "== removal"
check "it is removed" sh /usr/local/share/karamazov/uninstall.sh --purge
check "no service is left" sh -c "! pgrep -f karamazov-heuristics"
for p in "${db}" "${etc}" /usr/local/libexec/karamazov /usr/local/etc/rc.d/karamazov_heuristics; do
  check "${p} is gone" [ ! -e "${p}" ]
done
check "no switch in rc.conf.d is left" sh -c "! ls /etc/rc.conf.d/karamazov_*"
sysrc -x karamazov_heuristics_enable >/dev/null
check "the accounts are gone" sh -c "! pw usershow _karamazov && ! pw usershow _karamazov_feed && ! pw groupshow _karamazov_feed && ! pw usershow _karamazov_enf"

[ "${failed}" -eq 0 ] || { cat "${work}/install"; grep -h karamazov /var/log/messages | tail -30; ls -laR "${db}" | head -60; }
rm -rf "${work}" /usr/local/opnsense /usr/local/etc/rc.d/configd /usr/local/sbin/configctl
exit "${failed}"
