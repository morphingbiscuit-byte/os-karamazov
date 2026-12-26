#!/bin/sh
# Copies new days from the server to your own computer: sh fetch.sh USER@SERVER FOLDER [--confirm-deletions]
# USER is root, or someone who may use sudo without a password.
# A day that you already have is never fetched again. Deletions are applied to your copy and to what prepare.py made of it,
# and days older than a year are removed. When the server lists unusually many deletions, which someone who broke into it
# could do as well, nothing of these routers is removed until you add --confirm-deletions.
set -eu
[ $# = 2 ] || [ "$#:${3:-}" = 3:--confirm-deletions ] || { echo "use: sh fetch.sh USER@SERVER FOLDER [--confirm-deletions]" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$2"
case "$1" in root@*) REMOTE="rsync" ;; *) REMOTE="sudo -n rsync" ;; esac
rsync --rsync-path="$REMOTE" -rt --ignore-existing --include='2*' --exclude='*' "$1:/var/lib/karamazov-training/archive/" "$2/"
for LIST in deleted held; do
	rsync --rsync-path="$REMOTE" -t --ignore-missing-args "$1:/var/lib/karamazov-training/archive/$LIST" "$2/$LIST.new"
	[ ! -f "$2/$LIST.new" ] || mv "$2/$LIST.new" "$2/$LIST"
done
python3 "$HERE/tidy.py" "$2" ${3:+"$3"}
