#!/bin/sh
# Sets up the receiver on a Debian or Ubuntu server without another web server. Run as root, next to the program:
#   CGO_ENABLED=0 go build -trimpath -o training-server .     (on your own computer)
#   scp training-server setup.sh root@SERVER:                 and there: sh setup.sh training.example.org
# When port 443 is taken, name another one: sh setup.sh training.example.org 8443. Port 80 must be free for the certificate.
# Before that, the domain must point at the server. Running it again is harmless and installs a new program.
set -eu
DOMAIN="${1:-}"
PORT="${2:-443}"
case "$DOMAIN" in
	''|*[!A-Za-z0-9.-]*) echo "use: sh setup.sh DOMAIN [PORT]" >&2; exit 2 ;;
esac
case "$PORT" in
	''|0*|*[!0-9]*) echo "not a port: $PORT" >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
[ -f ./training-server ] || { echo "training-server is not here" >&2; exit 2; }
DATA=/var/lib/karamazov-training

# Stop before anything is changed when this server already does other work.
if [ ! -d "$DATA" ]; then
	if ss -Hltn | awk '{print $4}' | grep -Eq ":(80|$PORT)\$"; then
		echo "Another program uses port 80 or $PORT on this server. Nothing was changed." >&2; exit 1
	fi
	[ ! -s /etc/caddy/Caddyfile ] || { echo "Caddy is already set up on this server. Nothing was changed." >&2; exit 1; }
fi

install -d -m 0755 -o root -g root "$DATA"
apt-get update -q
# What is installed already is neither upgraded nor restarted.
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
apt-get install -y -q --no-upgrade caddy ufw unattended-upgrades rsync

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

# Without a "log" line Caddy keeps no list of requests, so no address of a user is stored. Errors of requests go nowhere either.
cat > /etc/caddy/Caddyfile <<EOF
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

ufw allow 80/tcp >/dev/null
ufw allow "$PORT" >/dev/null
if ufw status | grep -q inactive; then
	# Keep the way in: every port on which this server takes SSH, and the one of this login.
	{ sshd -T 2>/dev/null | awk '$1 == "port" {print $2}'; echo "${SSH_CONNECTION:-}" | awk '{print $4}'; echo 22; } | sort -u | while read -r port; do
		[ -z "$port" ] || ufw allow "$port/tcp" >/dev/null
	done
	OTHER="$(ss -Hltn | awk '{print $4}' | grep -Ev '^(127\.|\[::1\])' | grep -Ev ":(22|80|$PORT)\$" || true)"
	if [ -n "$OTHER" ] && [ "${FIREWALL:-}" != yes ]; then
		echo "The firewall stays off, because these other ports are open and it would close them:"; echo "$OTHER"
		echo "To switch it on anyway: FIREWALL=yes sh setup.sh $DOMAIN $PORT"
	else
		ufw --force enable >/dev/null
	fi
fi

systemctl daemon-reload
systemctl enable --now training-receive.service training-nightly.timer
systemctl restart training-receive.service
systemctl enable caddy
systemctl restart caddy
echo "Ready. The address for training_share.py is https://$DOMAIN$([ "$PORT" = 443 ] || echo ":$PORT")/v1"
