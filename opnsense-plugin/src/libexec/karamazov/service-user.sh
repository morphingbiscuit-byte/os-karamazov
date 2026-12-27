# Sourced by the rc.d scripts of the enforcer, which only needs the user to exist, and of the services
# that run as _karamazov: the behaviour engine, the file scanner, the ICAP server and the watchdog.
# Everything here runs as root, before daemon(8) gives up root.
#
# The service user can write in some of these folders, so root never follows a link in them and
# never changes owners recursively there after the first start: FreeBSD lets any user hard-link a
# file of root's, and a later chown would hand that file over.

karamazov_etc="/usr/local/etc/karamazov"
karamazov_db="/var/db/karamazov"
karamazov_spool="/var/spool/karamazov/filestore"

karamazov_make_user()
{
    pw groupshow _karamazov >/dev/null 2>&1 || pw groupadd _karamazov || return 1
    pw usershow _karamazov >/dev/null 2>&1 || \
        pw useradd _karamazov -g _karamazov -d /nonexistent -s /usr/sbin/nologin -c "Karamazov NGFW" || return 1
    # For the feed update only: it downloads and unpacks as this user, which owns nothing.
    pw groupshow _karamazov_feed >/dev/null 2>&1 || pw groupadd _karamazov_feed || return 1
    pw usershow _karamazov_feed >/dev/null 2>&1 || \
        pw useradd _karamazov_feed -g _karamazov_feed -d /nonexistent -s /usr/sbin/nologin -c "Karamazov feeds" || return 1
    # For the enforcer only, so that no other service can touch its process.
    pw groupshow _karamazov_enf >/dev/null 2>&1 || pw groupadd _karamazov_enf || return 1
    pw usershow _karamazov_enf >/dev/null 2>&1 || \
        pw useradd _karamazov_enf -g _karamazov_enf -d /nonexistent -s /usr/sbin/nologin -c "Karamazov enforcer" || return 1
}

# Folders of root's inside the shared one: whatever has such a name and does not belong to root is removed.
karamazov_root_folders()
{
    for _name in feeds custom staging snapshots enforcer; do
        _dir="${karamazov_db}/${_name}"
        if [ -L "${_dir}" ] || { [ -e "${_dir}" ] && [ ! -d "${_dir}" ]; }; then
            rm -f "${_dir}"
        elif [ -d "${_dir}" ] && [ "$(stat -f %u "${_dir}")" != 0 ]; then
            # With the rights of the service user, so that nothing of root's can be removed.
            su -m _karamazov -c "rm -rf '${_dir}'"
        fi
        [ -e "${_dir}" ] || mkdir -m 0750 "${_dir}" || return 1
        [ "$(stat -f '%HT %u' "${_dir}")" = "Directory 0" ] || return 1
        chown -h root:_karamazov "${_dir}"
        chmod -h 0750 "${_dir}"
    done
}

# The models, the marks and what was learned: only processes of the service user open them.
karamazov_models()
{
    _dir="${karamazov_db}/models"
    mkdir -m 0750 "${_dir}" 2>/dev/null
    # Handed over once: the files while the folder is still root's, then the folder.
    if [ "$(stat -f '%HT %u' "${_dir}")" = "Directory 0" ]; then
        find "${_dir}" -maxdepth 1 -type f -links 1 -exec chown -h _karamazov:_karamazov {} +
        chown -h _karamazov:_karamazov "${_dir}"
        chmod -h 0750 "${_dir}"
    fi
    # A cache that an earlier version wrote as root; the service user cannot replace it.
    rm -f "${karamazov_db}/karamazov.db.summary.json"
}

# SQLite cannot open the database when it, or a file beside it, is a link or belongs to someone else, and in the
# sticky folder the engine cannot remove that itself: no finding would be stored again. Nothing is deleted.
karamazov_database()
{
    for _file in karamazov.db karamazov.db-wal karamazov.db-shm; do
        _state="$(ls -ldn "${karamazov_db}/${_file}" 2>/dev/null)" || continue
        case "$(echo "${_state}" | awk '{ print substr($1, 1, 1), $3 }')" in
            "- $(id -u _karamazov)") ;;
            *) logger -t karamazov "${_file} was not made by the engine; set aside"
               mv -f "${karamazov_db}/${_file}" "${karamazov_db}/.${_file}.$(date +%s).$$" ;;
        esac
    done
}

# daemon(8) follows links when it opens the pidfile, so root makes the file first: set -C never opens an existing
# one, and in the sticky folder nobody else can replace it. While a service is stopped the name is free, and rm -f
# removes no folder: one that another service made there would keep this one from ever starting.
karamazov_pidfile()
{
    _try=0
    while [ "${_try}" -lt 20 ]; do
        rm -f "$1" 2>/dev/null
        (set -C; : > "$1") 2>/dev/null && return 0
        rmdir "$1" 2>/dev/null || mv "$1" "${1%/*}/.${1##*/}.$(date +%s).$$.${_try}" 2>/dev/null
        _try=$((_try + 1))
    done
    echo "$1 could not be made" >&2
    return 1
}

# karamazov_service_user <service>: set the folders, hand over old files once.
karamazov_service_user()
{
    karamazov_make_user || return 1
    # Settings and lists: root writes them, the services read them. New files get the folder's group.
    install -d -m 0750 -o root -g _karamazov "${karamazov_etc}"
    karamazov_root_folders || return 1
    for _file in heuristics.json avd.json protected-nets.conf karamazov.json clamd.conf; do
        if [ -f "${karamazov_etc}/${_file}" ]; then
            chown -h root:_karamazov "${karamazov_etc}/${_file}"
            chmod -h g+r "${karamazov_etc}/${_file}"
        fi
    done
    # The feed keys stay with root: the services never need them.
    if [ -d "${karamazov_etc}/keys" ]; then
        chown -h root:wheel "${karamazov_etc}/keys"
        chmod 0700 "${karamazov_etc}/keys"
    fi

    # mkdir follows no link, and what root has just made here cannot be swapped before it is handed over.
    if mkdir -m 0700 "${karamazov_db}/quarantine" 2>/dev/null; then
        chown -h _karamazov:_karamazov "${karamazov_db}/quarantine"
    fi

    # The marks are in a folder that only root can write to, so the service user cannot remove one.
    if [ ! -e "${karamazov_etc}/.$1-without-root" ]; then
        karamazov_hand_over "$1" && : > "${karamazov_etc}/.$1-without-root"
    fi
}

# Once per service, at its first start after an update: files written while it ran as root.
karamazov_hand_over()
{
    if [ "$1" = karamazov_heuristics ]; then
        find "${karamazov_db}" -maxdepth 1 -type f -links 1 -name 'karamazov.db*' \
            -exec chown -h _karamazov:_karamazov {} +
        return
    fi
    chown -h _karamazov:_karamazov "${karamazov_db}/quarantine"
    find "${karamazov_db}/quarantine" -type f -links 1 -exec chown -h _karamazov:_karamazov {} +
    if [ -d "${karamazov_spool}" ]; then
        find "${karamazov_spool}" -type f -links 1 -exec chown -h root:_karamazov {} + -exec chmod -h g+r {} +
    fi
}

# Suricata writes here as root, so the store belongs to root. The scanner reads through its group and
# asks the enforcer to delete what it has scanned.
karamazov_filestore()
{
    install -d -m 0755 /var/spool/karamazov
    install -d -m 0750 -o root -g _karamazov "${karamazov_spool}"
    install -d -m 0750 -o root -g _karamazov "${karamazov_spool}/tmp"
    _dirs=""
    for _a in 0 1 2 3 4 5 6 7 8 9 a b c d e f; do
        for _b in 0 1 2 3 4 5 6 7 8 9 a b c d e f; do
            _dirs="${_dirs} ${karamazov_spool}/${_a}${_b}"
        done
    done
    install -d -m 0750 -o root -g _karamazov ${_dirs}
    # Suricata stores plain files only.
    find "${karamazov_spool}" -mindepth 1 \( -type l -o -type f -links +1 \) -delete
}

# The engine reads eve.json when Suricata does not deliver to the socket.
karamazov_suricata_log()
{
    if [ -d /var/log/suricata ] && [ ! -L /var/log/suricata ]; then
        chown -h root:_karamazov /var/log/suricata
        chmod g+rx /var/log/suricata
        if [ -f /var/log/suricata/eve.json ]; then
            chown -h root:_karamazov /var/log/suricata/eve.json
            chmod -h g+r /var/log/suricata/eve.json
        fi
    fi
}

# clamd's socket is open to its group only.
karamazov_clamav()
{
    if pw groupshow clamav >/dev/null 2>&1; then
        pw groupmod clamav -m _karamazov
    fi
}
