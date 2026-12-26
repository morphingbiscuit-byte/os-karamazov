#!/bin/sh
# Copies new days from the server to your own computer: sh fetch.sh USER@SERVER FOLDER
# USER is root, or someone who may use sudo without a password.
# A day that you already have is never fetched again, so a break-in on the server cannot change your copy.
# Deletions are applied to your copy, and days older than a year are removed.
set -eu
[ $# = 2 ] || { echo "use: sh fetch.sh USER@SERVER FOLDER" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$2"
case "$1" in root@*) REMOTE="rsync" ;; *) REMOTE="sudo -n rsync" ;; esac
rsync --rsync-path="$REMOTE" -rt --ignore-existing --include='2*' --exclude='*' "$1:/var/lib/karamazov-training/archive/" "$2/"
rsync --rsync-path="$REMOTE" -t --ignore-missing-args "$1:/var/lib/karamazov-training/archive/deleted" "$2/deleted.new"
[ ! -f "$2/deleted.new" ] || mv "$2/deleted.new" "$2/deleted"
python3 "$HERE/tidy.py" "$2"
