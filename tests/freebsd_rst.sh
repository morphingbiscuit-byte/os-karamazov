#!/bin/sh
# On FreeBSD, as root: karamazov-dpid cannot send a TCP reset from capability mode, its helper process can.
# Uses the loopback interface only.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
src="${root}/daemon/karamazov-dpid"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

cc -std=c11 -O2 -Wall -Wextra -Werror -I"${src}" "${root}/tests/test_rst_helper.c" \
  "${src}/rst_helper.c" "${src}/rst_inject.c" -o "${work}/test"
timeout 20 tcpdump -n -i lo0 -c 1 'src host 192.0.2.1 and tcp[13] = 20' >"${work}/seen" 2>"${work}/log" &
watch=$!
sleep 3
"${work}/test"
if ! wait "${watch}"; then
  echo "FAIL no reset was seen on lo0" >&2
  cat "${work}/log" >&2
  exit 1
fi
cat "${work}/seen"
echo "ok   the reset was seen on lo0"
