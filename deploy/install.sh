#!/bin/sh
# Install os-karamazov on an OPNsense 26.7 firewall (FreeBSD 15, amd64).
#
# Run as root on the firewall:
#   fetch -o /tmp/karamazov-install.sh https://raw.githubusercontent.com/morphingbiscuit-byte/os-karamazov/main/deploy/install.sh
#   sh /tmp/karamazov-install.sh                 # latest release
#   sh /tmp/karamazov-install.sh --version 1.0.0 # a specific release
#   sh /tmp/karamazov-install.sh --lite          # smaller package: no Active DPI or file scanning
#   sh /tmp/karamazov-install.sh --file /tmp/os-karamazov-1.0.0.tar.gz   # a local build (SHA256SUMS beside it)
#
# The plugin is installed DISABLED. Enable it under Services > Karamazov NGFW once interfaces
# are mapped. Global mode starts as Monitor: nothing is blocked until you choose Enforce.
set -eu

REPO="${KARAMAZOV_REPO:-morphingbiscuit-byte/os-karamazov}"
VERSION=""
TARBALL=""
INSTALL_DEPS=1
WORKDIR=""
VARIANT_SUFFIX=""

usage() {
  cat <<USAGE
Usage: sh install.sh [--version X.Y.Z] [--lite] [--file PATH] [--no-deps] [--help]
  --version X.Y.Z  Install this release instead of the latest one.
  --lite           Install the lite package: firewall core, feeds, your lists and behaviour
                   checks, without Active DPI and file scanning (fewer dependencies).
  --file PATH      Install a local os-karamazov tarball; SHA256SUMS must sit next to it.
  --no-deps        Do not run pkg install for dependencies.
USAGE
}

die() { echo "ERROR: $*" >&2; exit 1; }
note() { echo "==> $*"; }
warn() { echo "WARNING: $*" >&2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || { usage >&2; exit 2; }; VERSION="$2"; shift 2 ;;
    --file) [ $# -ge 2 ] || { usage >&2; exit 2; }; TARBALL="$2"; shift 2 ;;
    --no-deps) INSTALL_DEPS=0; shift ;;
    --lite) VARIANT_SUFFIX="-lite"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ "$(uname -s)" = "FreeBSD" ] || die "run this on the OPNsense firewall (FreeBSD), not on $(uname -s)."
[ "$(id -u)" -eq 0 ] || die "run as root."
[ -d /usr/local/opnsense/mvc ] || die "OPNsense not found (/usr/local/opnsense/mvc is missing)."
case "${VERSION}" in
  ""|[0-9]*.[0-9]*) ;;
  *) die "invalid --version '${VERSION}'." ;;
esac
case "${VERSION}" in *[!0-9.]*) die "invalid --version '${VERSION}'." ;; esac

cleanup() { [ -n "${WORKDIR}" ] && rm -rf "${WORKDIR}"; }
trap cleanup EXIT INT TERM
WORKDIR="$(mktemp -d /tmp/os-karamazov.XXXXXX)"

if [ -z "${TARBALL}" ]; then
  case "${REPO}" in *@*) die "this copy of install.sh has no repository set; use --file or set KARAMAZOV_REPO=owner/name." ;; esac
  if [ -z "${VERSION}" ]; then
    note "Looking up the latest release of ${REPO}"
    fetch -q -o "${WORKDIR}/latest.json" "https://api.github.com/repos/${REPO}/releases/latest" \
      || die "could not reach the GitHub API; use --version or --file."
    VERSION="$(sed -n 's/.*"tag_name": *"v\{0,1\}\([0-9][0-9.]*\)".*/\1/p' "${WORKDIR}/latest.json" | head -n 1)"
    [ -n "${VERSION}" ] || die "no release found for ${REPO}."
  fi
  BASE="https://github.com/${REPO}/releases/download/v${VERSION}"
  PKG_FILE="os-karamazov-${VERSION}${VARIANT_SUFFIX}.tar.gz"
  note "Downloading ${PKG_FILE}"
  fetch -q -o "${WORKDIR}/${PKG_FILE}" "${BASE}/${PKG_FILE}"
  fetch -q -o "${WORKDIR}/SHA256SUMS" "${BASE}/SHA256SUMS"
  TARBALL="${WORKDIR}/${PKG_FILE}"
  SUMS="${WORKDIR}/SHA256SUMS"
else
  [ -f "${TARBALL}" ] || die "file not found: ${TARBALL}"
  SUMS="$(dirname "${TARBALL}")/SHA256SUMS"
  [ -f "${SUMS}" ] || die "SHA256SUMS not found next to ${TARBALL}"
fi

note "Verifying SHA-256"
NAME="$(basename "${TARBALL}")"
EXPECTED="$(awk -v n="${NAME}" '{f=$2; sub(/^\*/, "", f); if (f == n) print $1}' "${SUMS}" | head -n 1)"
[ -n "${EXPECTED}" ] || die "${NAME} is not listed in SHA256SUMS."
ACTUAL="$(sha256 -q "${TARBALL}")"
[ "${ACTUAL}" = "${EXPECTED}" ] || die "checksum mismatch for ${NAME}."

if tar -tzf "${TARBALL}" | grep -E '(^|/)\.\.(/|$)|^/' >/dev/null; then
  die "archive contains unsafe paths; refusing to install."
fi

if [ "${INSTALL_DEPS}" -eq 1 ]; then
  note "Installing dependencies"
  pkg install -y suricata py313-sqlite3 || die "required packages suricata and py313-sqlite3 could not be installed."
  # The lite package has no Active DPI or file scanning, so it needs none of the optional packages.
  case "$(basename "${TARBALL}")" in
    *-lite.tar.gz) OPTIONAL_PKGS="" ;;
    *) OPTIONAL_PKGS="ndpi clamav py313-yara" ;;
  esac
  for opt in ${OPTIONAL_PKGS}; do
    pkg install -y "${opt}" >/dev/null 2>&1 || warn "optional package ${opt} is not available; the matching feature stays off."
  done
fi

note "Creating the _karamazov service account"
pw group show _karamazov >/dev/null 2>&1 || pw groupadd _karamazov
pw user show _karamazov >/dev/null 2>&1 || pw useradd _karamazov -g _karamazov -d /nonexistent -s /usr/sbin/nologin -c "Karamazov NGFW"

note "Installing files"
ROOT="${WORKDIR}/root"
mkdir -p "${ROOT}"
tar -xzf "${TARBALL}" --no-same-owner -C "${ROOT}"
# Up to 2.0 the engine, the scanner and the ICAP server ran as root. The next start hands over what they wrote.
if [ -f /usr/local/etc/rc.d/karamazov_heuristics ] && \
   ! grep -q service-user.sh /usr/local/etc/rc.d/karamazov_heuristics; then
  rm -f /usr/local/etc/karamazov/.karamazov_*-without-root
fi
# Program files are replaced; runtime data (feeds, models, blocklist) is only seeded when absent,
# so an upgrade keeps the live ban list and the active ML model.
# A running program cannot be written over, only replaced: it keeps the old file until its restart below.
rm -f /usr/local/sbin/karamazov-dpid
cp -R "${ROOT}/usr/local/" /usr/local/
if [ -d "${ROOT}/var/db/karamazov" ]; then
  install -d -m 0750 /var/db/karamazov
  . /usr/local/libexec/karamazov/service-user.sh
  karamazov_make_user || die "the service accounts could not be created."
  karamazov_root_folders || die "the folders in /var/db/karamazov could not be prepared."
  # The models folder belongs to the service user, so root does not write in it.
  mv "${ROOT}/var/db/karamazov/models" "${WORKDIR}/models"
  # Not with cp -n: on FreeBSD that fails as soon as one file is already there.
  for seed in "${ROOT}/var/db/karamazov/feeds/"*; do
    [ -f "${seed}" ] && [ ! -e "/var/db/karamazov/feeds/${seed##*/}" ] || continue
    cp "${seed}" /var/db/karamazov/feeds/  # new files get the group of the folder
  done
fi
install -d -m 0755 /usr/local/share/karamazov
LIST=/usr/local/share/karamazov/installed-files.txt
tar -tzf "${TARBALL}" | sed -n 's|^\./|/|p' | grep -v '/$' > "${WORKDIR}/installed-files.txt"
# What the version before had and this one has not, such as the services that the lite package leaves out.
if [ -f "${LIST}" ]; then
  grep -vxF -f "${WORKDIR}/installed-files.txt" "${LIST}" | while IFS= read -r old; do
    case "${old}" in
      *..*) continue ;;
      /usr/local/etc/rc.d/karamazov_*)
        "${old}" onestop </dev/null >/dev/null 2>&1 || true
        rm -f -- "/etc/rc.conf.d/${old##*/}" ;;
      /usr/local/*) ;;
      *) continue ;;
    esac
    rm -f -- "${old}"
  done
fi
cp "${WORKDIR}/installed-files.txt" "${LIST}"
echo "${VERSION:-local}" > /usr/local/share/karamazov/VERSION
# Root writes in the shared folders too. They belong to root and are sticky, so the service account
# can add its own files but cannot swap one of root's for a link.
install -d -m 1770 -o root -g _karamazov /var/run/karamazov /var/db/karamazov
if mkdir -m 0750 /var/db/karamazov/models 2>/dev/null; then
  chown -h _karamazov:_karamazov /var/db/karamazov/models
fi
for model in "${WORKDIR}/models/"*.karamazovml; do
  [ -f "${model}" ] || continue
  su -m _karamazov -c "umask 027; cd /var/db/karamazov/models && [ -e '$(basename "${model}")' ] || cat > '$(basename "${model}")'" < "${model}" \
    || warn "$(basename "${model}") was not installed."
done
install -d -m 0750 -o root -g _karamazov /usr/local/etc/karamazov
install -d -m 0750 -o root -g _karamazov /var/spool/karamazov/filestore
if mkdir -m 0700 /var/db/karamazov/quarantine 2>/dev/null; then
  chown -h _karamazov:_karamazov /var/db/karamazov/quarantine
fi
[ -e /var/db/karamazov/feeds/karamazov-blocklist.txt ] || touch /var/db/karamazov/feeds/karamazov-blocklist.txt
chown -h root:_karamazov /var/db/karamazov/feeds/karamazov-blocklist.txt
chmod 0640 /var/db/karamazov/feeds/karamazov-blocklist.txt
[ -e /var/db/karamazov/custom/blocklist.txt ] || touch /var/db/karamazov/custom/blocklist.txt

note "Registering with OPNsense"
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json
service configd restart
configctl template reload OPNsense/Karamazov

if [ ! -s /var/db/karamazov/karamazov.db ]; then
  note "Creating the telemetry database"
  su -m _karamazov -c "exec /usr/local/bin/python3 -c '
import sys
sys.path.insert(0, \"/usr/local/libexec/karamazov/karamazov-heuristics\")
from engine import TelemetryDB
TelemetryDB(\"/var/db/karamazov/karamazov.db\").close()
'"
fi

if [ ! -s /var/db/karamazov/feeds/karamazov-compiled.yarc ] && command -v yarac >/dev/null 2>&1; then
  yarac /usr/local/share/karamazov/yara/karamazov-malware.yar /var/db/karamazov/feeds/karamazov-compiled.yarc
  chmod 0644 /var/db/karamazov/feeds/karamazov-compiled.yarc
fi

note "Validating the configuration"
/usr/local/opnsense/scripts/OPNsense/Karamazov/karamazovctl.py validate || warn "validation reported problems; check them under Services > Karamazov NGFW."

if [ -x /usr/local/sbin/karamazov-dpid ] && ldd /usr/local/sbin/karamazov-dpid 2>/dev/null | grep -q 'not found'; then
  warn "karamazov-dpid is missing a shared library (usually nDPI). Install ndpi or leave Active DPI off."
fi

if /usr/local/bin/python3 -c '
import json, sys
sys.exit(json.load(open("/usr/local/etc/karamazov/karamazov.json"))["general"]["enabled"] is not True)' 2>/dev/null; then
  note "Restarting Karamazov with the new files"
  configctl karamazov reconfigure >/dev/null || warn "the services did not restart; press Apply under Services > Karamazov NGFW."
  configctl filter reload >/dev/null 2>&1 || true
  echo
  echo "os-karamazov ${VERSION:-local} is installed and running with your settings."
  exit 0
fi

cat <<DONE

os-karamazov ${VERSION:-local} is installed and DISABLED.
Next steps:
  1. Open Services > Karamazov NGFW in the OPNsense web UI (reload the page if the menu is missing).
  2. Map your interfaces to zones, keep the global mode on Monitor, then enable the plugin.
  3. Watch the findings for a few days before switching the global mode to Enforce.
To remove it later: sh /usr/local/share/karamazov/uninstall.sh
DONE
