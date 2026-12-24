#!/bin/sh
# Copies new days from the server to your own computer: sh fetch.sh root@SERVER FOLDER
# A day that you already have is never fetched again, so a break-in on the server cannot change your copy.
# Deletions are applied to your copy, and days older than a year are removed.
set -eu
[ $# = 2 ] || { echo "use: sh fetch.sh root@SERVER FOLDER" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$2"
rsync -rt --ignore-existing --include='2*' --exclude='*' "$1:/var/lib/karamazov-training/archive/" "$2/"
rsync -t --ignore-missing-args "$1:/var/lib/karamazov-training/archive/deleted" "$2/deleted.new"
[ ! -f "$2/deleted.new" ] || mv "$2/deleted.new" "$2/deleted"
python3 "$HERE/tidy.py" "$2"
