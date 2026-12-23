#!/usr/bin/env bash
set -euo pipefail

# Build C11 binaries, stage OPNsense plugin + daemons + factory ML model,
# and assemble a checksum-verified os-karamazov package archive.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PLUGIN_NAME="karamazov"
PLUGIN_VERSION="${PLUGIN_VERSION:-1.0.0}"
HAVE_NDPI="${HAVE_NDPI:-0}"
SKIP_C_BUILD="${SKIP_C_BUILD:-0}"
USE_PREBUILT="${USE_PREBUILT:-0}"
STAGE_ONLY="${STAGE_ONLY:-0}"
CPU_PROFILE="${CPU_PROFILE:-generic}"
COMPONENTS="${COMPONENTS:-dpi,heuristics,av}"
VARIANT="${VARIANT:-}"

usage() {
  cat <<'USAGE'
Usage: bash deploy/build_pkg.sh [options]
  --components=LIST  Components to include, comma separated: dpi, heuristics, av (default: all).
                     The firewall core (enforcer, pf tables, feeds, your lists) is always included.
  --without=LIST     Leave these components out, e.g. --without=dpi,av.
  --cpu=PROFILE      generic (default, any amd64), v2 (2009+ CPUs), v3 (AVX2, 2015+ CPUs), native (this machine).
  --with-ndpi        Build Active DPI against nDPI (same as HAVE_NDPI=1).
  --variant=NAME     Suffix for the output files, e.g. lite -> os-karamazov-1.0.0-lite.tar.gz.
  --stage-only       Stop after staging; no archive.
  --skip-c-build     Do not compile the C parts.
  --use-prebuilt     Use already built C binaries when present.
  --help             Show this help.
Environment: PLUGIN_VERSION, OPT_FLAGS (overrides --cpu), CC, BUILD_DIR, STAGE_DIR, DIST_DIR.
USAGE
}

BUILD_DIR="${BUILD_DIR:-${REPO_ROOT}/build}"
STAGE_DIR="${STAGE_DIR:-${BUILD_DIR}/stage}"
DIST_DIR="${DIST_DIR:-${REPO_ROOT}/dist}"
META_DIR="${BUILD_DIR}/pkg-meta"

WITHOUT=""
for arg in "$@"; do
  case "${arg}" in
    --components=*)
      COMPONENTS="${arg#*=}"
      ;;
    --without=*)
      WITHOUT="${arg#*=}"
      ;;
    --cpu=*)
      CPU_PROFILE="${arg#*=}"
      ;;
    --with-ndpi)
      HAVE_NDPI=1
      ;;
    --variant=*)
      VARIANT="${arg#*=}"
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    --stage-only)
      STAGE_ONLY=1
      ;;
    --skip-c-build)
      SKIP_C_BUILD=1
      ;;
    --use-prebuilt)
      USE_PREBUILT=1
      ;;
    *)
      echo "Unknown option: ${arg}" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# Resolve the component set: known names only, minus --without.
want_component() {
  case ",${COMPONENTS}," in *",$1,"*) ;; *) return 1 ;; esac
  case ",${WITHOUT}," in *",$1,"*) return 1 ;; esac
  return 0
}
for comp in $(printf '%s' "${COMPONENTS},${WITHOUT}" | tr ',' ' '); do
  case "${comp}" in
    dpi|heuristics|av) ;;
    *) echo "Unknown component '${comp}' (use dpi, heuristics, av)" >&2; exit 2 ;;
  esac
done
WITH_DPI=0; WITH_HEUR=0; WITH_AV=0
if want_component dpi; then WITH_DPI=1; fi
if want_component heuristics; then WITH_HEUR=1; fi
if want_component av; then WITH_AV=1; fi
if [[ "${WITH_DPI}" != "1" ]]; then HAVE_NDPI=0; fi

case "${CPU_PROFILE}" in
  generic) CPU_FLAGS="-O2" ;;
  v2) CPU_FLAGS="-O2 -march=x86-64-v2" ;;
  v3) CPU_FLAGS="-O3 -march=x86-64-v3 -flto" ;;
  native) CPU_FLAGS="-O3 -march=native" ;;
  *) echo "Unknown CPU profile '${CPU_PROFILE}' (use generic, v2, v3, native)" >&2; exit 2 ;;
esac
OPT_FLAGS="${OPT_FLAGS:-${CPU_FLAGS}}"

if [[ -n "${VARIANT}" && ! "${VARIANT}" =~ ^[a-z0-9][a-z0-9-]{0,23}$ ]]; then
  echo "Invalid --variant '${VARIANT}' (lower-case letters, digits, dashes)" >&2
  exit 2
fi
OUT_BASE="os-${PLUGIN_NAME}-${PLUGIN_VERSION}${VARIANT:+-${VARIANT}}"
INCLUDED="core"
if [[ "${WITH_DPI}" == "1" ]]; then INCLUDED="${INCLUDED} dpi"; fi
if [[ "${WITH_HEUR}" == "1" ]]; then INCLUDED="${INCLUDED} heuristics"; fi
if [[ "${WITH_AV}" == "1" ]]; then INCLUDED="${INCLUDED} av"; fi
echo "Building ${OUT_BASE}: components [${INCLUDED}], CPU profile ${CPU_PROFILE} (${OPT_FLAGS}), nDPI ${HAVE_NDPI}"

if [[ -z "${STAGE_DIR}" || "${STAGE_DIR}" == "/" ]]; then
  echo "Refusing unsafe STAGE_DIR=${STAGE_DIR}" >&2
  exit 1
fi
if [[ -z "${META_DIR}" || "${META_DIR}" == "/" ]]; then
  echo "Refusing unsafe META_DIR=${META_DIR}" >&2
  exit 1
fi

PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  if command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
  else
    echo "python3 or python is required to build factory-default.karamazovml" >&2
    exit 1
  fi
fi

detect_cc() {
  if [[ -n "${CC:-}" ]] && command -v "${CC}" >/dev/null 2>&1; then
    echo "${CC}"
    return 0
  fi
  for cand in cc clang gcc; do
    if command -v "${cand}" >/dev/null 2>&1; then
      echo "${cand}"
      return 0
    fi
  done
  return 1
}

resolve_opt_flags() {
  local cc_bin="$1"
  local tmp_src
  local tmp_out
  tmp_src="$(mktemp "${TMPDIR:-/tmp}/karamazov-probe.XXXXXX.c")"
  tmp_out="$(mktemp "${TMPDIR:-/tmp}/karamazov-probe.XXXXXX.bin")"
  cat >"${tmp_src}" <<'EOF'
int main(void) { return 0; }
EOF
  local chosen="-O2"
  # shellcheck disable=SC2086
  if "${cc_bin}" -std=c11 ${OPT_FLAGS} "${tmp_src}" -o "${tmp_out}" >/dev/null 2>&1; then
    chosen="${OPT_FLAGS}"
  else
    echo "INFO: compiler ${cc_bin} rejected '${OPT_FLAGS}', falling back to -O2" >&2
  fi
  rm -f -- "${tmp_src}" "${tmp_out}"
  echo "${chosen}"
}

echo "[1/5] Preparing staging tree at ${STAGE_DIR}..."
rm -rf -- "${STAGE_DIR}" "${META_DIR}"
mkdir -p "${STAGE_DIR}" "${DIST_DIR}" "${META_DIR}"

install -d -m 0755 \
  "${STAGE_DIR}/usr/local/sbin" \
  "${STAGE_DIR}/usr/local/libexec/karamazov" \
  "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-heuristics" \
  "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-avd" \
  "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-ml" \
  "${STAGE_DIR}/usr/local/etc/inc/plugins.inc.d" \
  "${STAGE_DIR}/usr/local/etc/rc.d" \
  "${STAGE_DIR}/usr/local/etc/suricata/rules.d" \
  "${STAGE_DIR}/usr/local/share/karamazov/yara" \
  "${STAGE_DIR}/usr/local/opnsense"

install -d -m 0750 \
  "${STAGE_DIR}/usr/local/etc/karamazov" \
  "${STAGE_DIR}/var/db/karamazov" \
  "${STAGE_DIR}/var/db/karamazov/models" \
  "${STAGE_DIR}/var/db/karamazov/feeds" \
  "${STAGE_DIR}/var/db/karamazov/snapshots" \
  "${STAGE_DIR}/var/run/karamazov" \
  "${STAGE_DIR}/var/spool/karamazov/filestore"

install -d -m 0700 "${STAGE_DIR}/var/db/karamazov/quarantine"

echo "[2/5] Staging or building C11 daemons (karamazov-dpid, libkaramazov_ml.so)..."
PREBUILT_DPID="${REPO_ROOT}/daemon/karamazov-dpid/karamazov-dpid"
PREBUILT_ML="${BUILD_DIR}/libkaramazov_ml.so"
if [[ "${SKIP_C_BUILD}" == "1" ]]; then
  echo "INFO: SKIP_C_BUILD=1 set; skipping C compilation."
elif [[ "${USE_PREBUILT}" == "1" && -f "${PREBUILT_DPID}" && -f "${PREBUILT_ML}" ]]; then
  if [[ "${WITH_DPI}" == "1" ]]; then
    cp "${PREBUILT_DPID}" "${STAGE_DIR}/usr/local/sbin/karamazov-dpid"
    chmod 0755 "${STAGE_DIR}/usr/local/sbin/karamazov-dpid"
  fi
  if [[ "${WITH_HEUR}" == "1" ]]; then
    cp "${PREBUILT_ML}" "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-ml/libkaramazov_ml.so"
    chmod 0755 "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-ml/libkaramazov_ml.so"
  fi
else
  if CC_BIN="$(detect_cc)"; then
    EFFECTIVE_OPT="$(resolve_opt_flags "${CC_BIN}")"
    DPID_DIR="${REPO_ROOT}/daemon/karamazov-dpid"
    ML_DIR="${REPO_ROOT}/daemon/karamazov-ml"

    EXTRA_DPID_CFLAGS=""
    EXTRA_DPID_LIBS="-lm"
    if [[ "${HAVE_NDPI}" == "1" ]]; then
      NDPI_INC=""
      if command -v pkg-config >/dev/null 2>&1; then
        NDPI_INC="$(pkg-config --cflags libndpi 2>/dev/null || true)"
      fi
      if [[ -z "${NDPI_INC}" ]]; then
        NDPI_INC="-I/usr/local/include/ndpi -I/usr/include/ndpi"
      fi
      # The nDPI API differs between releases. Probe the installed headers, as the dpid
      # Makefile does: 6.x adds a licence argument to ndpi_init_detection_module() and
      # splits struct ndpi_flow_struct into core and metadata parts.
      ndpi_probe() {
        # shellcheck disable=SC2086
        printf '#include <ndpi_api.h>\nint main(void){%s return 0;}\n' "$1" \
          | "${CC_BIN}" -D_DEFAULT_SOURCE -Werror=implicit-function-declaration ${NDPI_INC} -x c -fsyntax-only - >/dev/null 2>&1 && echo 1 || echo 0
      }
      NDPI_LICENSE_ARG="$(ndpi_probe '(void)ndpi_init_detection_module(0, NDPI_LICENSE_NOT_FOR_PROFIT_LGPL);')"
      NDPI_FLOW_SPLIT="$(ndpi_probe '(void)sizeof(((struct ndpi_flow_struct *)0)->core.risk);')"
      # How nDPI takes the allocator that limits its memory: one call for all functions (5.0), a call for each (4.x).
      NDPI_ALLOC=0
      if [[ "$(ndpi_probe 'ndpi_set_memory_alloction_functions(0,0,0,0,0,0,0,0);')" == "1" ]]; then
        NDPI_ALLOC=2
      elif [[ "$(ndpi_probe 'set_ndpi_malloc(0); set_ndpi_free(0); set_ndpi_flow_malloc(0); set_ndpi_flow_free(0);')" == "1" ]]; then
        NDPI_ALLOC=1
      fi
      echo "nDPI API: licence argument ${NDPI_LICENSE_ARG}, split flow struct ${NDPI_FLOW_SPLIT}, allocator ${NDPI_ALLOC}"
      # _DEFAULT_SOURCE: nDPI's headers use u_int8_t..u_int64_t, hidden by glibc/musl under -std=c11.
      EXTRA_DPID_CFLAGS="-D_DEFAULT_SOURCE -DHAVE_NDPI -DHAVE_PCAP -DKARAMAZOV_NDPI_LICENSE_ARG=${NDPI_LICENSE_ARG} -DKARAMAZOV_NDPI_FLOW_SPLIT=${NDPI_FLOW_SPLIT} -DKARAMAZOV_NDPI_ALLOC=${NDPI_ALLOC} ${NDPI_INC}"
      NDPI_LIBS=""
      if command -v pkg-config >/dev/null 2>&1; then
        NDPI_LIBS="$(pkg-config --libs libndpi 2>/dev/null || true)"
      fi
      # FreeBSD/OPNsense installs libndpi under /usr/local/lib, which ld does not search by default.
      if [[ -z "${NDPI_LIBS}" ]]; then
        NDPI_LIBS="-L/usr/local/lib -Wl,-rpath,/usr/local/lib -lndpi"
      fi
      EXTRA_DPID_LIBS="${NDPI_LIBS} -lpcap -lm"
    fi

    PARSER="${DPID_DIR}/packet_parse.c"
    if [[ -f "${DPID_DIR}/rust-parser.a" ]]; then
      PARSER="${DPID_DIR}/rust-parser.a"
      EXTRA_DPID_CFLAGS="${EXTRA_DPID_CFLAGS} -DKARAMAZOV_QUIC"
    fi
    echo "Packet parser: ${PARSER##*/}"

    if [[ "${WITH_DPI}" == "1" ]]; then
    # shellcheck disable=SC2086
    "${CC_BIN}" -std=c11 -Wall -Wextra -Werror \
      -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE \
      ${EFFECTIVE_OPT} ${EXTRA_DPID_CFLAGS} -I"${DPID_DIR}" \
      "${DPID_DIR}/flow_table.c" \
      "${DPID_DIR}/dpi_engine.c" \
      "${DPID_DIR}/policy.c" \
      "${DPID_DIR}/rst_inject.c" \
      "${DPID_DIR}/rst_helper.c" \
      "${DPID_DIR}/sandbox_linux.c" \
      "${DPID_DIR}/capture.c" \
      "${DPID_DIR}/main.c" \
      "${PARSER}" \
      -pie -Wl,-z,relro,-z,now ${EXTRA_DPID_LIBS} \
      -o "${STAGE_DIR}/usr/local/sbin/karamazov-dpid"
    chmod 0755 "${STAGE_DIR}/usr/local/sbin/karamazov-dpid"
    fi

    if [[ "${WITH_HEUR}" == "1" ]]; then
    # shellcheck disable=SC2086
    "${CC_BIN}" -std=c11 -Wall -Wextra -Werror \
      -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIC -shared \
      ${EFFECTIVE_OPT} -I"${ML_DIR}" \
      "${ML_DIR}/karamazov_ml.c" \
      -Wl,-z,relro,-z,now -lm \
      -o "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-ml/libkaramazov_ml.so"
    chmod 0755 "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-ml/libkaramazov_ml.so"
    fi
  else
    echo "ERROR: No C compiler (cc/clang/gcc) found. Set SKIP_C_BUILD=1 for metadata-only staging." >&2
    exit 1
  fi
fi

echo "[3/5] Staging OPNsense plugin tree and Python daemons..."
cp "${REPO_ROOT}/opnsense-plugin/src/etc/inc/plugins.inc.d/karamazov.inc" \
  "${STAGE_DIR}/usr/local/etc/inc/plugins.inc.d/karamazov.inc"
chmod 0644 "${STAGE_DIR}/usr/local/etc/inc/plugins.inc.d/karamazov.inc"

for rc_file in "${REPO_ROOT}/opnsense-plugin/src/etc/rc.d"/karamazov_*; do
  rc_base="$(basename "${rc_file}")"
  case "${rc_base}" in
    karamazov_dpid) [[ "${WITH_DPI}" == "1" ]] || continue ;;
    karamazov_heuristics) [[ "${WITH_HEUR}" == "1" ]] || continue ;;
    karamazov_avd|karamazov_icapd) [[ "${WITH_AV}" == "1" ]] || continue ;;
  esac
  cp "${rc_file}" "${STAGE_DIR}/usr/local/etc/rc.d/${rc_base}"
  chmod 0755 "${STAGE_DIR}/usr/local/etc/rc.d/${rc_base}"
done

cp "${REPO_ROOT}/opnsense-plugin/src/libexec/karamazov/service-user.sh" \
  "${STAGE_DIR}/usr/local/libexec/karamazov/service-user.sh"
chmod 0644 "${STAGE_DIR}/usr/local/libexec/karamazov/service-user.sh"

cp -R "${REPO_ROOT}/opnsense-plugin/src/opnsense/." "${STAGE_DIR}/usr/local/opnsense/"
find "${STAGE_DIR}/usr/local/opnsense" -type d -name "__pycache__" -exec rm -rf {} +
find "${STAGE_DIR}/usr/local/opnsense" -type f -name "*.pyc" -delete
find "${STAGE_DIR}/usr/local/opnsense/scripts/OPNsense/Karamazov" -type f -name "*.py" -exec chmod 0755 {} \;

cp "${REPO_ROOT}/daemon/karamazov-enforcer/karamazov_enforcer.py" \
  "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov_enforcer.py"
chmod 0755 "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov_enforcer.py"
cp "${REPO_ROOT}/daemon/karamazov-enforcer/root_helper.py" "${STAGE_DIR}/usr/local/libexec/karamazov/root_helper.py"
chmod 0644 "${STAGE_DIR}/usr/local/libexec/karamazov/root_helper.py"

if [[ "${WITH_HEUR}" == "1" ]]; then
for mod in detectors.py engine.py flow_rules.py login_rules.py attack_memory.py stealth_rules.py incidents.py marks.py responder.py zones.py intel.py sources.py; do
  cp "${REPO_ROOT}/daemon/karamazov-heuristics/${mod}" \
    "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-heuristics/${mod}"
  chmod 0644 "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-heuristics/${mod}"
done
chmod 0755 "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-heuristics/engine.py"
fi

# quarantine.py is always staged: karamazovctl manages the quarantine vault even without the scanner.
cp "${REPO_ROOT}/daemon/karamazov-avd/quarantine.py" "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-avd/quarantine.py"
chmod 0644 "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-avd/quarantine.py"
if [[ "${WITH_AV}" == "1" ]]; then
for mod in clamd_client.py file_contents.py file_heuristics.py icap_server.py scan_load.py scanner.py; do
  cp "${REPO_ROOT}/daemon/karamazov-avd/${mod}" \
    "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-avd/${mod}"
  chmod 0644 "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-avd/${mod}"
done
chmod 0755 \
  "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-avd/scanner.py" \
  "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-avd/icap_server.py"
fi

for mod in model_manager.py train_karamazov_ml.py live_model.py adaptive_model.py; do
  cp "${REPO_ROOT}/daemon/karamazov-ml/${mod}" \
    "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-ml/${mod}"
  chmod 0644 "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-ml/${mod}"
done
chmod 0755 "${STAGE_DIR}/usr/local/libexec/karamazov/karamazov-ml/train_karamazov_ml.py"

cp "${REPO_ROOT}/daemon/rules/suricata/karamazov-custom.rules" \
  "${STAGE_DIR}/usr/local/etc/suricata/rules.d/karamazov-custom.rules"
chmod 0644 "${STAGE_DIR}/usr/local/etc/suricata/rules.d/karamazov-custom.rules"

cp "${REPO_ROOT}/daemon/rules/yara/karamazov-malware.yar" \
  "${STAGE_DIR}/usr/local/share/karamazov/yara/karamazov-malware.yar"
cp "${REPO_ROOT}/daemon/rules/yara/karamazov-malware.yar" \
  "${STAGE_DIR}/var/db/karamazov/feeds/karamazov-malware.yar"
chmod 0644 \
  "${STAGE_DIR}/usr/local/share/karamazov/yara/karamazov-malware.yar" \
  "${STAGE_DIR}/var/db/karamazov/feeds/karamazov-malware.yar"
: > "${STAGE_DIR}/var/db/karamazov/feeds/karamazov-blocklist.txt"
install -m 0755 "${REPO_ROOT}/deploy/uninstall.sh" "${STAGE_DIR}/usr/local/share/karamazov/uninstall.sh"
chmod 0640 "${STAGE_DIR}/var/db/karamazov/feeds/karamazov-blocklist.txt"

if command -v yarac >/dev/null 2>&1; then
  yarac "${STAGE_DIR}/var/db/karamazov/feeds/karamazov-malware.yar" \
    "${STAGE_DIR}/var/db/karamazov/feeds/karamazov-compiled.yarc"
  chmod 0644 "${STAGE_DIR}/var/db/karamazov/feeds/karamazov-compiled.yarc"
fi

echo "[4/5] Exporting and verifying factory-default.karamazovml + active.karamazovml..."
"${PYTHON_BIN}" "${REPO_ROOT}/daemon/karamazov-ml/train_karamazov_ml.py" \
  --output "${STAGE_DIR}/var/db/karamazov/models/factory-default.karamazovml"
"${PYTHON_BIN}" "${REPO_ROOT}/daemon/karamazov-ml/train_karamazov_ml.py" \
  --verify "${STAGE_DIR}/var/db/karamazov/models/factory-default.karamazovml"
cp "${STAGE_DIR}/var/db/karamazov/models/factory-default.karamazovml" \
  "${STAGE_DIR}/var/db/karamazov/models/active.karamazovml"
chmod 0644 \
  "${STAGE_DIR}/var/db/karamazov/models/factory-default.karamazovml" \
  "${STAGE_DIR}/var/db/karamazov/models/active.karamazovml"

# Build profile, read by karamazovctl and the plugin hooks: left-out components count as off.
COMPONENTS_JSON=""
if [[ "${WITH_DPI}" == "1" ]]; then COMPONENTS_JSON="${COMPONENTS_JSON}\"dpi\", "; fi
if [[ "${WITH_HEUR}" == "1" ]]; then COMPONENTS_JSON="${COMPONENTS_JSON}\"heuristics\", "; fi
if [[ "${WITH_AV}" == "1" ]]; then COMPONENTS_JSON="${COMPONENTS_JSON}\"av\", "; fi
COMPONENTS_JSON="${COMPONENTS_JSON%, }"
NDPI_JSON=false
# Packet capture (libpcap) is only compiled in together with nDPI; without it karamazov-dpid idles.
CAPTURE_JSON=false
if [[ "${HAVE_NDPI}" == "1" ]]; then NDPI_JSON=true; CAPTURE_JSON=true; fi
if [[ "${WITH_DPI}" != "1" ]]; then CAPTURE_JSON=false; fi
# The flags actually used: after the compiler probe's fallback, or as passed in for prebuilt binaries.
USED_CFLAGS="${EFFECTIVE_OPT:-${OPT_FLAGS}}"
if [[ "${SKIP_C_BUILD}" == "1" ]]; then USED_CFLAGS="none"; fi
SOURCE_REVISION="${SOURCE_REVISION:-$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)}"
if [[ ! "${SOURCE_REVISION}" =~ ^([0-9a-f]{40}|unknown)$ ]]; then SOURCE_REVISION="unknown"; fi
USED_CFLAGS="${USED_CFLAGS//\"/}"
printf '{"version": "%s", "variant": "%s", "components": [%s], "cpu": "%s", "cflags": "%s", "ndpi": %s, "capture": %s, "source_revision": "%s"}\n' \
  "${PLUGIN_VERSION}" "${VARIANT:-full}" "${COMPONENTS_JSON}" "${CPU_PROFILE}" "${USED_CFLAGS}" "${NDPI_JSON}" \
  "${CAPTURE_JSON}" "${SOURCE_REVISION}" \
  > "${STAGE_DIR}/usr/local/share/karamazov/build.json"
chmod 0644 "${STAGE_DIR}/usr/local/share/karamazov/build.json"

(cd "${STAGE_DIR}" && find . -type f | sed 's|^\./|/|' | LC_ALL=C sort) > "${META_DIR}/plist"

# Keep in step with PLUGIN_DEPENDS in opnsense-plugin/Makefile. nDPI is only a
# dependency when karamazov-dpid is built against it (HAVE_NDPI=1).
PKG_DEPS='  suricata: { origin: "security/suricata" },
  py313-sqlite3: { origin: "databases/py-sqlite3" }'
if [[ "${WITH_AV}" == "1" ]]; then
  PKG_DEPS="${PKG_DEPS},
  py313-yara: { origin: \"security/py-yara\" },
  clamav: { origin: \"security/clamav\" }"
fi
if [[ "${HAVE_NDPI}" == "1" ]]; then
  PKG_DEPS="${PKG_DEPS},
  ndpi: { origin: \"net/ndpi\" }"
fi

cat > "${META_DIR}/+MANIFEST" <<EOF
name: os-${PLUGIN_NAME}
version: "${PLUGIN_VERSION}"
origin: security/os-${PLUGIN_NAME}
comment: "Active DPI, Zero-Day ML, Behavioral Heuristics, and Active AV NGFW for OPNsense"
desc: "OPNsense 26.7 plugin: 27 threat feeds plus your own lists, feeds and rules, behaviour checks with local ML, Active DPI and staged file scanning, all enforced ahead of every firewall rule. This package includes: ${INCLUDED}."
maintainer: "karamazov-maintainers@example.invalid"
www: "https://github.com/morphingbiscuit-byte/os-karamazov"
prefix: "/usr/local"
abi: "FreeBSD:15:amd64"
deps: {
${PKG_DEPS}
}
EOF

if [[ "${STAGE_ONLY}" == "1" ]]; then
  echo "Staging complete at ${STAGE_DIR} (STAGE_ONLY=1)."
  exit 0
fi

echo "[5/5] Building normalized root:wheel package archive and SHA256SUMS in ${DIST_DIR}..."
TAR_OUT="${DIST_DIR}/${OUT_BASE}.tar.gz"
if tar --sort=name --owner=0 --group=0 --numeric-owner -czf "${TAR_OUT}" -C "${STAGE_DIR}" . 2>/dev/null; then
  :
elif tar --uid 0 --gid 0 --numeric-owner -czf "${TAR_OUT}" -C "${STAGE_DIR}" . 2>/dev/null; then
  :
else
  echo "ERROR: tar does not support ownership normalization (--owner=0/--uid 0)." >&2
  exit 1
fi

if command -v pkg >/dev/null 2>&1 && [[ "$(uname -s)" == "FreeBSD" ]]; then
  PKG_TMP="${BUILD_DIR}/pkg-out"
  rm -rf -- "${PKG_TMP}"
  mkdir -p "${PKG_TMP}"
  pkg create -m "${META_DIR}" -r "${STAGE_DIR}" -p "${META_DIR}/plist" -o "${PKG_TMP}"
  for built in "${PKG_TMP}"/os-"${PLUGIN_NAME}"-"${PLUGIN_VERSION}".*; do
    mv -f -- "${built}" "${DIST_DIR}/${OUT_BASE}.${built##*.}"
  done
  rm -rf -- "${PKG_TMP}"
fi

(
  cd "${DIST_DIR}"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum os-"${PLUGIN_NAME}"-"${PLUGIN_VERSION}"* > SHA256SUMS
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 os-"${PLUGIN_NAME}"-"${PLUGIN_VERSION}"* > SHA256SUMS
  elif command -v sha256 >/dev/null 2>&1; then
    sha256 -r os-"${PLUGIN_NAME}"-"${PLUGIN_VERSION}"* > SHA256SUMS
  else
    "${PYTHON_BIN}" -c 'import hashlib, pathlib; files = sorted(p for p in pathlib.Path(".").glob("os-*") if p.is_file()); pathlib.Path("SHA256SUMS").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in files), encoding="utf-8")'
  fi
)

echo "Package artifacts created in ${DIST_DIR}:"
cat "${DIST_DIR}/SHA256SUMS"
