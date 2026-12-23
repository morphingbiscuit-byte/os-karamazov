# Sourced by the rc.d scripts of the enforcer, which only needs the user to exist, and of the services
# that run as _karamazov: the behaviour engine, the file scanner and the ICAP server. Everything here
# runs as root, before daemon(8) gives up root.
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
}

# karamazov_service_user <service>: set the folders, hand over old files once.
karamazov_service_user()
{
    karamazov_make_user || return 1
    # Settings and lists: root writes them, the services read them. New files get the folder's group.
    install -d -m 0750 -o root -g _karamazov "${karamazov_etc}" "${karamazov_db}/feeds" "${karamazov_db}/custom"
    install -d -m 1770 -o root -g _karamazov "${karamazov_db}/models"
    for _file in heuristics.json avd.json protected-nets.conf; do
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
        find "${karamazov_db}/models" -maxdepth 1 -type f -links 1 \
            \( -name adaptive-state.json -o -name flow-rules.json -o -name flow-reservoir.json \) \
            -exec chown -h _karamazov:_karamazov {} +
        return
    fi
    chown -h _karamazov:_karamazov "${karamazov_db}/quarantine"
    find "${karamazov_db}/quarantine" -type f -links 1 -exec chown -h _karamazov:_karamazov {} +
    if [ -d "${karamazov_spool}" ]; then
        find "${karamazov_spool}" -type f -links 1 -exec chown -h root:_karamazov {} + -exec chmod -h g+r {} +
    fi
}

# Suricata writes here as root and follows links, so nobody else may write here. The scanner reads
# through its group and asks the enforcer to delete what it has scanned.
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
    # In 2.1 these folders belonged to the service user: remove any link it could have left in them.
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
