#!/bin/sh
# Sets up the receiver on a Debian or Ubuntu server without another web server. Run as root, next to the program:
#   CGO_ENABLED=0 go build -trimpath -o training-server .     (on your own computer)
#   scp training-server setup.sh root@SERVER:                 and there: sh setup.sh training.example.org
# When port 443 is taken, name another one: sh setup.sh training.example.org 8443. Port 80 must be free for the certificate.
# Before that, the domain must point at the server. Running it again installs a new program and keeps the port. It stops
# before it changes anything when the Caddyfile holds more than this script wrote, unless you say what to do with it:
#   KEEP_CADDY=yes sh setup.sh DOMAIN     leaves Caddy alone
#   MOVE=yes sh setup.sh DOMAIN PORT      moves to another domain or port. Routers go on asking at the old address.
set -eu
DATA=/var/lib/karamazov-training
CADDYFILE=/etc/caddy/Caddyfile
DOMAIN="${1:-}"
# The port of the last time: from its file, or from the Caddyfile of 2.7.0, which wrote no such file.
OLD="$(cat "$DATA/port" 2>/dev/null || true)"
[ -n "$OLD" ] || [ ! -d "$DATA" ] || OLD="$(sed -n 's/^[[:space:]]*https_port \([0-9]*\)$/\1/p' "$CADDYFILE" 2>/dev/null | head -n 1)"
PORT="${2:-${OLD:-443}}"
[ "${KEEP_CADDY:-}" != yes ] || PORT="${OLD:-$PORT}"
case "$DOMAIN" in
	''|*[!A-Za-z0-9.-]*) echo "use: sh setup.sh DOMAIN [PORT]" >&2; exit 2 ;;
esac
case "$PORT" in
	''|0*|*[!0-9]*) echo "not a port: $PORT" >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ -f ./training-server ] || { echo "training-server is not here" >&2; exit 2; }

# Without a "log" line Caddy keeps no list of requests, so no address of a user is stored. Errors of requests go nowhere either.
caddyfile() {
	cat <<EOF
{
	https_port $PORT
	log default {
		exclude http.log.error http.handlers.reverse_proxy
	}
	servers {
		timeouts {
			read_header 5s
			read_body 20s
			idle 60s
		}
	}
}
$DOMAIN {
	tls {
		issuer acme {
			disable_tlsalpn_challenge
		}
	}
	request_body {
		max_size 16KB
	}
	handle /v1/message {
		reverse_proxy 127.0.0.1:8377
	}
	respond 404
}
EOF
}

# Stop before anything is changed when this server already does other work.
if [ ! -d "$DATA" ]; then
	if ss -Hltn | awk '{print $4}' | grep -Eq ":(80|$PORT)\$"; then
		echo "Another program uses port 80 or $PORT on this server. Nothing was changed." >&2; exit 1
	fi
	[ ! -s "$CADDYFILE" ] || { echo "Caddy is already set up on this server. Nothing was changed." >&2; exit 1; }
	NEW=yes
elif [ "${KEEP_CADDY:-}" != yes ]; then
	if [ "$PORT" != "${OLD:-$PORT}" ] && [ "${MOVE:-}" != yes ]; then
		echo "The receiver uses port $OLD and the routers ask there. Nothing was changed. See MOVE at the top of this script." >&2; exit 1
	fi
	if [ "$PORT" != "${OLD:-$PORT}" ] && ss -Hltn | awk '{print $4}' | grep -Eq ":$PORT\$"; then
		echo "Another program uses port $PORT on this server. Nothing was changed." >&2; exit 1
	fi
	# What this script wrote has the sum that it noted, or is what it would write now.
	if [ -s "$CADDYFILE" ] && [ "$(sha256sum < "$CADDYFILE")" != "$(cat "$DATA/caddyfile.sum" 2>/dev/null)" ] &&
		[ "$(cat "$CADDYFILE")" != "$(PORT="${OLD:-$PORT}"; caddyfile)" ]; then
		echo "$CADDYFILE holds something that this script did not write. Nothing was changed." >&2
		echo "To install the new program and leave Caddy alone: KEEP_CADDY=yes sh setup.sh $DOMAIN" >&2; exit 1
	fi
	if [ "${MOVE:-}" != yes ] && [ -s "$CADDYFILE" ] && ! grep -qxF "$DOMAIN {" "$CADDYFILE"; then
		echo "The receiver has another domain so far. Nothing was changed. See MOVE at the top of this script." >&2; exit 1
	fi
fi

install -d -m 0755 -o root -g root "$DATA"
apt-get update -q
# What is installed already is neither upgraded nor restarted.
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
apt-get install -y -q --no-upgrade caddy ufw unattended-upgrades rsync
# The file that the package brings may be replaced, also when this script stops below and is run again.
[ -z "${NEW:-}" ] || [ ! -f "$CADDYFILE" ] || sha256sum < "$CADDYFILE" > "$DATA/caddyfile.sum"
echo "$PORT" > "$DATA/port"

# One user receives, another keeps. The first cannot open what the second has stored.
getent group training-in >/dev/null || groupadd --system training-in
id training-receive >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin -g training-in training-receive
id training-archive >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin --user-group -G training-in training-archive
install -d -m 0700 -o training-receive -g training-in "$DATA/state"
install -d -m 2770 -o training-receive -g training-in "$DATA/incoming"
install -d -m 0700 -o training-archive -g training-archive "$DATA/archive"
[ -f "$DATA/invites" ] || install -m 0640 -o root -g training-in /dev/null "$DATA/invites"
install -m 0755 training-server /usr/local/bin/training-server.new
mv /usr/local/bin/training-server.new /usr/local/bin/training-server

HARDEN="NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
SystemCallArchitectures=native
CapabilityBoundingSet=
UMask=0027"

cat > /etc/systemd/system/training-receive.service <<EOF
[Unit]
Description=Karamazov training data receiver
After=network.target
[Service]
User=training-receive
Group=training-in
ExecStart=/usr/local/bin/training-server serve -data $DATA
Restart=always
RestartSec=5
MemoryMax=256M
ReadWritePaths=$DATA/state $DATA/incoming
InaccessiblePaths=$DATA/archive
IPAddressDeny=any
IPAddressAllow=localhost
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
$HARDEN
[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/training-nightly.service <<EOF
[Unit]
Description=Karamazov training data: archive, deletions, one year limit
[Service]
Type=oneshot
User=training-archive
Group=training-archive
SupplementaryGroups=training-in
ExecStart=/usr/local/bin/training-server nightly -data $DATA
ReadWritePaths=$DATA/incoming $DATA/archive
PrivateNetwork=yes
$HARDEN
EOF

cat > /etc/systemd/system/training-nightly.timer <<EOF
[Unit]
Description=Every night after midnight UTC
[Timer]
OnCalendar=*-*-* 00:20:00 UTC
Persistent=true
[Install]
WantedBy=timers.target
EOF

if [ "${KEEP_CADDY:-}" != yes ]; then
	[ ! -s "$CADDYFILE" ] || cp -p "$CADDYFILE" "$CADDYFILE.before-$(date -u +%Y%m%d%H%M%S)"
	caddyfile > "$CADDYFILE"
	sha256sum < "$CADDYFILE" > "$DATA/caddyfile.sum"
fi

ufw allow 80/tcp >/dev/null
ufw allow "$PORT" >/dev/null
if ufw status | grep -q inactive; then
	# Keep the way in: every port on which this server takes SSH, and the one of this login.
	{ sshd -T 2>/dev/null | awk '$1 == "port" {print $2}'; echo "${SSH_CONNECTION:-}" | awk '{print $4}'; echo 22; } | sort -u | while read -r port; do
		[ -z "$port" ] || ufw allow "$port/tcp" >/dev/null
	done
	# A VPN such as WireGuard waits on UDP. 68 and 546 are the server's own requests for an address.
	OTHER="$({ ss -Hltn | awk '{print $4 " tcp"}' | grep -Ev ":(22|80|$PORT) "
		ss -Hlun | awk '{print $4 " udp"}' | grep -Ev ":(68|546|$PORT) "; } | grep -Ev '^(127\.|\[::1\])' || true)"
	if [ -n "$OTHER" ] && [ "${FIREWALL:-}" != yes ]; then
		echo "The firewall stays off, because these other ports are open and it would close them:"; echo "$OTHER"
		echo "Allow those that you need with \"ufw allow PORT/udp\" or \"/tcp\". Then: FIREWALL=yes sh setup.sh $DOMAIN"
	else
		ufw --force enable >/dev/null
	fi
fi

systemctl daemon-reload
systemctl enable --now training-receive.service training-nightly.timer
systemctl restart training-receive.service
if [ "${KEEP_CADDY:-}" != yes ]; then
	systemctl enable caddy
	systemctl restart caddy
fi
echo "Ready. The address for training_share.py is https://$DOMAIN$([ "$PORT" = 443 ] || echo ":$PORT")/v1"
