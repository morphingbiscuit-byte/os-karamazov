#!/bin/sh
# Fuzz karamazov-dpid. Needs clang. Usage: tests/fuzz/run.sh [seconds per target] [work folder]
# Exit status is not zero if a target crashes, reads out of bounds, leaks, or breaks an invariant.
set -eu
secs=${1:-60}
here=$(cd "$(dirname "$0")" && pwd)
src="$here/../../daemon/karamazov-dpid"
work=${2:-$(mktemp -d)}
core="$src/flow_table.c $src/packet_parse.c $src/dpi_engine.c $src/policy.c $src/rst_inject.c"
flags="-std=c11 -D_GNU_SOURCE -g -O1 -Wall -Wextra -Werror -fno-omit-frame-pointer
       -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all"
mkdir -p "$work/dpid" "$work/policy"
python3 "$here/make_seeds.py" "$work/dpid"
cp "$src"/*.conf* "$work/policy/" 2>/dev/null || true
printf 'ban|7|HTTP|*|*.example|*|40\nalert|*|*|Web|a?b*|*|0\n' > "$work/policy/seed"
# shellcheck disable=SC2086
clang $flags -I"$src" "$here/fuzz_dpid.c" $core -lm -o "$work/fuzz_dpid"
# shellcheck disable=SC2086
clang $flags -I"$src" "$here/fuzz_policy.c" "$src/policy.c" -o "$work/fuzz_policy"
"$work/fuzz_dpid" -max_total_time="$secs" -max_len=4096 -timeout=5 -print_final_stats=1 \
    -artifact_prefix="$work/crash-dpid-" "$work/dpid"
"$work/fuzz_policy" -max_total_time="$secs" -max_len=8192 -timeout=5 -print_final_stats=1 \
    -artifact_prefix="$work/crash-policy-" "$work/policy"
