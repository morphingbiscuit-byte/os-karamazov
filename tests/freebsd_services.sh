#!/bin/sh
# On a FreeBSD test machine, as root: start the OPNsense services through their rc.d scripts and check
# that the parsers run as _karamazov and still do their work, also after an update from a version that
# ran them as root. With Suricata installed, a download over lo0 goes through its file store too.
# This installs files under /usr/local and /var. Never run it on a firewall in use.
set -u
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" -eq 0 ] || { echo "needs FreeBSD and root" >&2; exit 2; }
[ "${CI:-}" = true ] || [ "${1:-}" = --throwaway-machine ] || { echo "refused: this changes the system" >&2; exit 2; }

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
etc=/usr/local/etc/karamazov
db=/var/db/karamazov
run=/var/run/karamazov
fs=/var/spool/karamazov/filestore
failed=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; failed=1; }
check() { _what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "${_what}"; else bad "${_what}"; fi; }
deny() { _what="$1"; shift; if "$@" >/dev/null 2>&1; then bad "${_what}"; else ok "${_what}"; fi; }
as_user() { su -m _karamazov -c "$1"; }
owner() { [ "$(stat -f '%Su:%Sg' "$2")" = "$1" ]; }
wait_for() { _n=0; while [ "${_n}" -lt 40 ]; do if eval "$1" >/dev/null 2>&1; then return 0; fi; sleep 0.5; _n=$((_n + 1)); done; return 1; }

SKIP_C_BUILD=1 STAGE_ONLY=1 bash "${root}/deploy/build_pkg.sh" --cpu=generic >"${work}/build" 2>&1 || { cat "${work}/build"; exit 1; }
stage="$(sed -n 's/^Staging complete at \(.*\) (STAGE_ONLY=1)\.$/\1/p' "${work}/build")"
cp -R "${stage}/usr/local/" /usr/local/
mkdir -p "${db}" && cp -R "${stage}/var/db/karamazov/" "${db}/"
chown -R root:wheel "${db}" "${etc}" /usr/local/libexec/karamazov
[ -x /usr/local/bin/python3 ] || exit 2

echo "== what a version that ran as root leaves behind"
umask 022
install -d -m 0750 "${etc}" "${db}/custom" "${fs}/ab" /var/log/suricata "${etc}/keys"
install -d -m 0755 "${run}"
install -d -m 0700 "${db}/quarantine"
ln -s "${work}/target" "${fs}/ab/planted"
echo '{"mode": "enforce", "clamav_enabled": false, "icap_listen_port": 1344}' >"${etc}/avd.json"
echo '{"mode": "monitor"}' >"${etc}/heuristics.json"
echo '192.0.2.250' >"${etc}/protected-nets.conf"
echo secret >"${etc}/keys/abusech"
echo listed.example >"${db}/custom/domains.txt"
chmod 0640 "${etc}"/*.json "${etc}/protected-nets.conf"
chmod 0600 "${etc}/keys/abusech"
echo '{}' >"${db}/models/flow-rules.json"
chmod 0600 "${db}/models/flow-rules.json"
echo old >"${db}/quarantine/old"
echo '{"event_type":"stats"}' >/var/log/suricata/eve.json
chmod 0640 /var/log/suricata/eve.json
/usr/local/bin/python3 - <<'PY'
import socket, sys
sys.path.insert(0, "/usr/local/libexec/karamazov/karamazov-heuristics")
from engine import TelemetryDB
TelemetryDB("/var/db/karamazov/karamazov.db").close()
for name in ("eve", "dpi"):
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).bind(f"/var/run/karamazov/{name}.sock")
PY
# Root's own file under a name that is handed over, and a pidfile that is a link.
echo private >"${db}/roots-own-file"
chmod 0600 "${db}/roots-own-file"
ln "${db}/roots-own-file" "${db}/models/flow-reservoir.json"
echo '{}' >"${db}/karamazov.db.summary.json"
rm -rf "${db}/staging"
echo kept >"${work}/target"
ln -s "${work}/target" "${run}/karamazov_avd.pid"

echo "== start"
kldload pf 2>/dev/null
for s in enforcer heuristics avd icapd watchdog; do
  sysrc "karamazov_${s}_enable=YES" >/dev/null
  service "karamazov_${s}" start || bad "karamazov_${s} starts"
done
wait_for "[ -S ${run}/eve.sock ] && [ -S ${run}/enforcer.sock ] && sockstat -4l | grep -q ':1344 '" || bad "the sockets are there"
sleep 2
for s in heuristics avd icapd watchdog; do
  pid="$(cat "${run}/karamazov_${s}.pid" 2>/dev/null)"
  check "karamazov_${s} runs as _karamazov" [ "$(ps -o user= -p "${pid:-0}" | tr -d ' ')" = _karamazov ]
  check "karamazov_${s} has no group of root" [ -z "$(ps -o groups= -p "${pid:-0}" | tr ',' '\n' | grep -E '^ *(wheel|0) *$')" ]
  check "service status finds karamazov_${s}" service "karamazov_${s}" status
  check "its pidfile belongs to root" owner root:_karamazov "${run}/karamazov_${s}.pid"
done
front="$(cat "${run}/karamazov_enforcer.pid" 2>/dev/null)"
helper="$(pgrep -P "${front:-0}")"
check "the enforcer runs as _karamazov_enf" [ "$(ps -o user= -p "${front:-0}" | tr -d ' ')" = _karamazov_enf ]
check "the enforcer has no group of root" [ -z "$(ps -o groups= -p "${front:-0}" | tr ',' '\n' | grep -E '^ *(wheel|0) *$')" ]
check "one helper of the enforcer is root" [ "$(ps -o user= -p "${helper:-0}" | tr -d ' ')" = root ]
check "service status finds karamazov_enforcer" service karamazov_enforcer status
ps -axo user,pid,ppid,command | grep -E 'karamazov|USER' | grep -v grep
check "a linked pidfile was not followed" [ "$(cat "${work}/target")" = kept ]

echo "== files"
check "the database was handed over" owner _karamazov:_karamazov "${db}/karamazov.db"
check "the learned state was handed over" owner _karamazov:_karamazov "${db}/models/flow-rules.json"
check "the quarantine was handed over" owner _karamazov:_karamazov "${db}/quarantine/old"
check "a hard link to root's file was not" owner root:wheel "${db}/roots-own-file"
check "the engine's socket is its own" owner _karamazov:_karamazov "${run}/eve.sock"
check "eve.json can be read" as_user "cat /var/log/suricata/eve.json"
deny "the feed keys cannot be read" as_user "cat ${etc}/keys/abusech"
deny "the settings cannot be changed" as_user "echo x >>${etc}/avd.json"
deny "no file can be added to the settings" as_user "touch ${etc}/new"
deny "the feeds cannot be changed" as_user "touch ${db}/feeds/new"
check "no folder of the file store belongs to the service user" [ -z "$(find "${fs}" -user _karamazov)" ]
check "links left in the file store are gone" [ ! -L "${fs}/ab/planted" ]
deny "no link can be put into the file store" as_user "ln -s ${work}/target ${fs}/ab/x"
deny "root's pidfile cannot be replaced" as_user "rm -f ${run}/karamazov_avd.pid && [ ! -e ${run}/karamazov_avd.pid ]"

deny "the update folder cannot be taken" as_user "touch ${db}/staging/x || rmdir ${db}/staging"
check "the models folder was handed over" owner _karamazov:_karamazov "${db}/models"
check "the old summary cache is gone" [ ! -e "${db}/karamazov.db.summary.json" ]

echo "== a harmful file, stored the way Suricata does it, as root"
/usr/local/bin/python3 - <<'PY'
import hashlib, json, os
marker = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
body = b"MZ" + bytes(4000) + marker
name = hashlib.sha256(body).hexdigest()
folder = f"/var/spool/karamazov/filestore/{name[:2]}"
with open(f"{folder}/{name}.1700000000.1.json", "w", encoding="ascii") as fh:
    json.dump({"timestamp": "2023-11-14T22:13:20.000000+0000", "event_type": "fileinfo", "src_ip": "198.51.100.7",
               "src_port": 80, "dest_ip": "192.0.2.10", "dest_port": 50000, "proto": "TCP", "app_proto": "http",
               "fileinfo": {"filename": "/a.exe", "state": "CLOSED", "stored": True, "size": len(body), "sha256": name}}, fh)
with open(f"{folder}/.new", "wb") as fh:
    fh.write(body)
os.rename(f"{folder}/.new", f"{folder}/{name}")
print(f"{folder}/{name}")
PY
check "the file left the store" wait_for "[ -z \"\$(find ${fs} -type f)\" ]"
check "it is in the quarantine" wait_for "[ \"\$(find ${db}/quarantine -type f ! -name old | wc -l)\" -gt 0 ]"
check "the engine recorded it" wait_for "/usr/local/bin/python3 -c \"
import sqlite3; c = sqlite3.connect('file:${db}/karamazov.db?mode=ro', uri=True)
raise SystemExit(0 if c.execute(\\\"select count(*) from findings where src_ip='198.51.100.7' or dst_ip='198.51.100.7'\\\").fetchone()[0] else 1)\""
check "the enforcer got the ban" wait_for "grep -q 198.51.100.7 ${db}/*.json ${db}/*/*.json || pfctl -a karamazov -t karamazov_ban -T show | grep -q 198.51.100.7"

echo "== jobs of the web UI, started as root the way configd does it"
ui=/usr/local/opnsense/scripts/OPNsense/Karamazov
job() { _what="$1"; shift; if timeout 60 "$@" >"${work}/job" 2>&1 && ! grep -q Traceback "${work}/job"; then ok "${_what}"; else bad "${_what}"; tail -5 "${work}/job"; fi; }
grep_job() { _what="$1"; _text="$2"; shift 2; timeout 60 "$@" >"${work}/job" 2>&1; if grep -q "${_text}" "${work}/job"; then ok "${_what}"; else bad "${_what}"; tail -5 "${work}/job"; fi; }
id="$(/usr/local/bin/python3 -c "
import sqlite3; print(sqlite3.connect('file:${db}/karamazov.db?mode=ro', uri=True).execute('select max(id) from findings').fetchone()[0] or 0)")"
grep_job "events are listed" 198.51.100.7 "${ui}/query_db.py" events --limit=20
job "the summary is made" "${ui}/query_db.py" summary
check "its cache belongs to the service user" owner _karamazov:_karamazov "${db}/karamazov.db.summary.json"
job "a finding is marked as a false alarm" "${ui}/karamazovctl.py" false-alarm "--id=${id}" --set=yes
job "the mark is taken back" "${ui}/karamazovctl.py" false-alarm "--id=${id}" --set=no
job "a finding is confirmed" "${ui}/karamazovctl.py" confirm-attack "--id=${id}" --set=yes
job "silenced findings are listed" "${ui}/karamazovctl.py" silenced
grep_job "the quarantine is listed" sha256 "${ui}/karamazovctl.py" quarantine-list
job "the model is rolled back" "${ui}/karamazovctl.py" ml-rollback --target=factory-default
job "the setup check runs" "${ui}/health.py"
job "a snapshot is made" "${ui}/karamazovctl.py" snapshot
"${ui}/self_test.py" --json >"${work}/job" 2>&1
check "the self-test opens the database and the models" /usr/local/bin/python3 -c "
import json, sys
checks = json.load(open('${work}/job'))['checks']
sys.exit(not (checks['ml_models']['ok'] and checks['sqlite']['ok']))"
cat "${work}/job"
deny "no file of root's is in the models folder" sh -c "find ${db}/models -user root -links 1 | grep ."
deny "no file of the database is root's" sh -c "find ${db} -maxdepth 1 -name 'karamazov.db*' -user root | grep ."

echo "== feeds are read without root"
check "the tests of the separate process pass" sh -c "cd ${root} && /usr/local/bin/python3 -B -m unittest -q tests.test_isolate"
if /usr/local/bin/python3 -B - "${ui}" >"${work}/job" 2>&1 <<'PY'
import os, pwd, subprocess, sys
sys.path.insert(0, sys.argv[1])
import isolate, update_feeds
def work(_ready):
    for path in ("/etc/master.passwd", "/usr/local/etc/karamazov/keys/abusech", "/var/db/karamazov/karamazov.db"):
        try:
            open(path, "rb").close()
            return b"could read " + path.encode()
        except PermissionError:
            pass
    return pwd.getpwuid(os.getuid()).pw_name.encode() + b" " + str(os.getgroups()).encode()
out = isolate.run_isolated(work, max_bytes=1000, timeout_sec=20)
print(out)
assert out.startswith(b"_karamazov_feed [") and b"," not in out, out
try:
    compiled = update_feeds.FeedUpdater()._compile_yara(b'rule a { strings: $a = "root" condition: $a }')
except isolate.IsolatedError as exc:
    if "No such file" not in str(exc):
        raise
    print("skip: yarac is not installed")
else:
    open("/tmp/karamazov-test.yarc", "wb").write(compiled)
    run = subprocess.run(["yara", "-C", "/tmp/karamazov-test.yarc", "/etc/passwd"], capture_output=True, text=True)
    os.unlink("/tmp/karamazov-test.yarc")
    print("yara:", run.stdout, run.stderr)
    assert run.stdout.startswith("a ")
PY
then ok "a feed process is _karamazov_feed and reads nothing private"; else bad "a feed process is _karamazov_feed and reads nothing private"; fi
cat "${work}/job"

echo "== a name beside the database that is a link to root's file"
service karamazov_watchdog stop >/dev/null
service karamazov_heuristics stop >/dev/null
echo "hard links by an ordinary user: $(sysctl security.bsd.hardlink_check_uid security.bsd.hardlink_check_gid | tr '\n' ' ')"
echo private >"${db}/roots-own-file"
chmod 0600 "${db}/roots-own-file"
as_user "rm -f ${db}/karamazov.db-shm; ln ${db}/roots-own-file ${db}/karamazov.db-shm" && echo "the link could be made"
timeout 60 "${ui}/query_db.py" events --limit=1 >/dev/null 2>&1
timeout 60 "${ui}/self_test.py" --json >/dev/null 2>&1
check "root's file kept its owner" owner root:wheel "${db}/roots-own-file"
check "and its content" [ "$(cat "${db}/roots-own-file")" = private ]
service karamazov_heuristics start >/dev/null || bad "karamazov_heuristics starts again"
service karamazov_watchdog start >/dev/null || bad "karamazov_watchdog starts again"
wait_for "[ -S ${run}/eve.sock ]" || bad "the engine listens after that"
check "the link was set aside" owner _karamazov:_karamazov "${db}/karamazov.db-shm"
check "root's file still has its owner" owner root:wheel "${db}/roots-own-file"
rm -f "${db}"/.karamazov.db*

echo "== web filter"
check "the ICAP server answers" sh -c "printf 'OPTIONS icap://127.0.0.1/respmod ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n' | nc -w 3 127.0.0.1 1344 | grep -q 'ICAP/1.0 200'"

if /usr/local/bin/python3 - >"${work}/job" 2>&1 <<'PY'
import os, socket
def ask(body):
    header = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n"
    with socket.create_connection(("127.0.0.1", 1344), timeout=40) as s:
        s.sendall(b"RESPMOD icap://127.0.0.1/respmod ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\n"
                  b"Encapsulated: res-hdr=0, res-body=%d\r\n\r\n" % len(header) + header)
        s.sendall(b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n")
        return s.recv(65536)
marker = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
clean, harmful = ask(b"plain text\n" * 300000), ask(b"MZ" + bytes(3000000) + marker)
print(clean[:200], harmful[:400])
assert clean.startswith(b"ICAP/1.0 204") and b" 403 Forbidden" in harmful
PY
then ok "large downloads are scanned in processes of their own"; else bad "large downloads are scanned in processes of their own"; cat "${work}/job"; fi
if /usr/local/bin/python3 - >"${work}/job" 2>&1 <<'PY'
import ctypes, os, socket, sys
sys.path.insert(0, "/usr/local/libexec/karamazov/karamazov-avd")
from scan_load import ScanProcesses
libc = ctypes.CDLL(None, use_errno=True)
def refused(what):
    try:
        what()
    except OSError:
        return True
    return False
def work(_info, _body, _clamd):
    mode = ctypes.c_uint(0)
    libc.cap_getmode(ctypes.byref(mode))
    return [mode.value, refused(lambda: os.open("/etc/hosts", os.O_RDONLY)), refused(socket.socket), refused(lambda: os.kill(os.getppid(), 0))], b""
apart = ScanProcesses(work, lambda: None)
answer = apart.run({}, b"", 20)[0]
apart.close()
print(answer)
assert answer == [1, True, True, True]
PY
then ok "a scan runs in capability mode"; else bad "a scan runs in capability mode"; cat "${work}/job"; fi
avd="$(cat "${run}/karamazov_avd.pid")"
check "the file scanner has one keeper process" [ "$(pgrep -P "${avd}" | wc -w)" -eq 1 ]
icap="$(cat "${run}/karamazov_icapd.pid")"
keeper="$(pgrep -P "${icap}")"
check "the web filter has one keeper process" [ "$(echo "${keeper}" | wc -w)" -eq 1 ]
began="$(date +%s)"
service karamazov_icapd stop >/dev/null 2>&1 || bad "karamazov_icapd stops"
check "the web filter stops in time" [ "$(($(date +%s) - began))" -le 15 ]
check "the web filter leaves no process behind" sh -c "! kill -0 ${icap} && ! kill -0 ${keeper:-0}"
service karamazov_icapd start >/dev/null 2>&1 || bad "karamazov_icapd starts again"

if suricata -V >"${work}/version" 2>&1; then
  echo "== $(cat "${work}/version")"
  cat >"${work}/s.yaml" <<YAML
%YAML 1.1
---
vars: {address-groups: {HOME_NET: "any", EXTERNAL_NET: "any"}}
outputs:
  - eve-log: {enabled: yes, filetype: regular, filename: ${work}/eve.json, types: [http, files, flow]}
  - eve-log: {enabled: yes, filetype: unix_stream, filename: ${run}/eve.sock, types: [http, files, flow]}
  - file-store: {version: 2, enabled: yes, dir: ${fs}, write-fileinfo: yes, force-filestore: yes, stream-depth: 0, max-size: 100mb}
stream: {checksum-validation: no, reassembly: {depth: 0}}
app-layer: {protocols: {http: {enabled: yes, libhtp: {default-config: {personality: IDS, request-body-limit: 0, response-body-limit: 0}}}}}
pcap: [{interface: lo0, checksum-checks: no}]
# Suricata would switch off checksum offloading, which lo0 does not support completely.
capture: {disable-offloading: no}
YAML
  ifconfig lo0 | grep options >"${work}/lo0"
  suricata -c "${work}/s.yaml" --pcap=lo0 -k none -l /var/log/suricata \
    -S /usr/local/etc/suricata/rules.d/karamazov-custom.rules >"${work}/suricata" 2>&1 &
  suri=$!
  wait_for "grep -q 'Engine started' ${work}/suricata /var/log/suricata/suricata.log" || bad "Suricata starts"
  grep -iE '^(E|error)|<Error>|rules (success|fail)|rule.*loaded' "${work}/suricata" /var/log/suricata/suricata.log | head -20
  before="$(find "${db}/quarantine" -type f | wc -l)"
  mkdir "${work}/www"
  /usr/local/bin/python3 - "${work}/www/b.exe" <<'PY'
import os, sys
marker = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
open(sys.argv[1], "wb").write(b"MZ" + os.urandom(300000) + marker)
PY
  (cd "${work}/www" && exec /usr/local/bin/python3 -m http.server --bind 127.0.0.1 8099 >/dev/null 2>&1) &
  web=$!
  wait_for "sockstat -4l | grep -q ':8099 '"
  check "Suricata left the settings of lo0 alone" [ "$(ifconfig lo0 | grep options)" = "$(cat "${work}/lo0")" ]
  if ! timeout 20 fetch -qo /dev/null http://127.0.0.1:8099/b.exe; then
    bad "the download works"
    ifconfig lo0
    netstat -s -p tcp | grep -i checksum
    netstat -s -p ip | grep -i checksum
  fi
  check "Suricata's stored file was scanned and quarantined" wait_for "[ \"\$(find ${db}/quarantine -type f | wc -l)\" -gt ${before} ]"
  check "nothing is left in the store" wait_for "[ -z \"\$(find ${fs} -type f ! -path '*/tmp/*')\" ]"
  # Suricata's own eve.json is elsewhere, so the engine can know this request only from the socket.
  printf 'GET /b.exe HTTP/1.1\r\nHost: listed.example\r\nConnection: close\r\n\r\n' | nc -w 5 127.0.0.1 8099 >/dev/null
  if ! wait_for "/usr/local/bin/python3 -c \"
import sqlite3; c = sqlite3.connect('file:${db}/karamazov.db?mode=ro', uri=True)
raise SystemExit(0 if c.execute(\\\"select count(*) from findings where detector='threat_intel_domain'\\\").fetchone()[0] else 1)\""; then
    bad "an event from Suricata reaches the engine"
    sockstat -uw | grep -E 'suricata|python'
    grep -c listed.example "${work}/eve.json"
    grep -iE 'eve.sock|warn|error' "${work}/suricata"
  else
    ok "an event from Suricata reaches the engine"
  fi
  ls -ld "${fs}" "${fs}/tmp" "${fs}/00"
  # Not INT: sh starts background jobs with it ignored, and Python then keeps it ignored.
  kill -TERM "${suri}" "${web}" 2>/dev/null
  wait_for "! kill -0 ${suri} && ! kill -0 ${web}" || { bad "Suricata and the web server stop"; kill -KILL "${suri}" "${web}" 2>/dev/null; }
else
  echo "skip Suricata does not run here: $(tail -1 "${work}/version")"
fi

echo "== the enforcer without root"
ask() { /usr/local/bin/python3 -c "
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(20); s.connect('${run}/enforcer.sock')
s.sendall(sys.argv[1].encode() + b'\\n'); print(s.makefile().readline())" "$1"; }
in_table() { pfctl -a karamazov -t "$1" -T show 2>/dev/null | grep -q "$2"; }
ask '{"action": "ban", "ip": "198.51.100.9", "ttl": 3600, "reason": "test"}'
check "the banned address is in the table" in_table karamazov_ban 198.51.100.9
ask '{"action": "ban", "ip": "192.0.2.250"}'
deny "a protected address is not" in_table karamazov_ban 192.0.2.250
ask '{"action": "ban", "ip": "198.51.100.10"}'
ask '{"action": "unban", "ip": "198.51.100.10"}'
deny "an unbanned address is gone from it" in_table karamazov_ban 198.51.100.10
echo 198.51.100.11 >"${db}/feeds/karamazov-blocklist.txt"
ask '{"action": "reload_feed_table"}'
check "a new feed list reaches pf" in_table karamazov_feed_ban 198.51.100.11
check "the bans are saved by root" wait_for "grep -q 198.51.100.9 ${db}/enforcer/bans.json && [ \"\$(stat -f '%Su %Lp' ${db}/enforcer/bans.json)\" = 'root 600' ]"
pfctl -a karamazov -t karamazov_ban -T flush
service karamazov_enforcer restart
check "the bans are back after a restart" wait_for "pfctl -a karamazov -t karamazov_ban -T show | grep -q 198.51.100.9"
check "the old helper is gone" sh -c "! kill -0 ${helper:-0} 2>/dev/null"

echo "== stop and start again"
# Not with timeout(1): it waits for everything the command started, so for the new watchdog too.
begin="$(date +%s)"
service karamazov_watchdog restart
check "the watchdog restarts within ten seconds" [ "$(($(date +%s) - begin))" -le 10 ]
for s in watchdog icapd avd heuristics; do
  check "karamazov_${s} stops" service "karamazov_${s}" stop
done
check "no parser is left" sh -c "! pgrep -u _karamazov ."
check "the learned state is saved by the service user" owner _karamazov:_karamazov "${db}/models/flow-rules.json"
for s in heuristics avd icapd; do service "karamazov_${s}" start >/dev/null || bad "karamazov_${s} starts again"; done
check "the engine listens again" wait_for "[ -S ${run}/eve.sock ]"
for s in icapd avd heuristics enforcer; do service "karamazov_${s}" stop >/dev/null 2>&1; done
check "nothing of the enforcer is left" wait_for "! pgrep -f karamazov_enforcer.py"

echo "== log"
grep -h karamazov /var/log/messages /var/log/daemon.log 2>/dev/null | grep -iE 'error|warn|denied|permission|traceback|not permitted' | tail -30
[ "${failed}" -eq 0 ] || { grep -h karamazov /var/log/messages /var/log/daemon.log 2>/dev/null | tail -60; ls -laR "${run}" "${etc}" "${db}" | head -120; }
rm -rf "${work}"
exit "${failed}"
