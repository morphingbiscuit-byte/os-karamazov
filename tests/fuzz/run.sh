#!/bin/sh
# Fuzz karamazov-dpid. Needs clang. Usage: tests/fuzz/run.sh [seconds per target] [work folder]
# With libndpi installed the packets also go through nDPI, which itself is not built with memory checks.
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
clang $flags -I"$src" "$here/fuzz_policy.c" "$src/policy.c" "$src/flow_table.c" -o "$work/fuzz_policy"
# shellcheck disable=SC2046
if printf '#include <ndpi_api.h>\n' | clang $(pkg-config --cflags libndpi 2>/dev/null) -D_DEFAULT_SOURCE -x c -fsyntax-only - 2>/dev/null; then
    # shellcheck disable=SC2046,SC2086
    clang $flags $(make -s -C "$src" print-ndpi-flags HAVE_NDPI=1 CC=clang) -I"$src" "$here/fuzz_dpid.c" $core -lndpi -lpcap -lm -o "$work/fuzz_ndpi"
    mkdir -p "$work/ndpi"
    python3 "$here/make_seeds.py" "$work/ndpi"
    "$work/fuzz_ndpi" -max_total_time="$secs" -max_len=4096 -timeout=10 -rss_limit_mb=4096 -print_final_stats=1 \
        -artifact_prefix="$work/crash-ndpi-" "$work/ndpi"
fi
"$work/fuzz_dpid" -max_total_time="$secs" -max_len=4096 -timeout=5 -print_final_stats=1 \
    -artifact_prefix="$work/crash-dpid-" "$work/dpid"
"$work/fuzz_policy" -max_total_time="$secs" -max_len=8192 -timeout=5 -print_final_stats=1 \
    -artifact_prefix="$work/crash-policy-" "$work/policy"
# With cargo installed: the C and the Rust packet parser must agree on every frame.
if command -v cargo >/dev/null; then
    (cd "$here/../../rust" && cargo build -q --release --locked -p karamazov-packet-ffi)
    # shellcheck disable=SC2086
    clang $flags -fsanitize=fuzzer-no-link -fno-sanitize=fuzzer -I"$src" -Dparse_frame=c_parse -Dparse_knows_link=c_knows \
        -Dparse_l2_l3_l4=c_ethernet -Dread_name=c_names \
        -c "$src/packet_parse.c" -o "$work/c_parse.o"
    # shellcheck disable=SC2086
    clang $flags -I"$src" "$here/fuzz_parity.c" "$work/c_parse.o" "$here/../../rust/target/release/libkaramazov_packet_rs.a" \
        -o "$work/fuzz_parity"
    "$work/fuzz_parity" -max_total_time="$secs" -max_len=4096 -timeout=5 -print_final_stats=1 \
        -artifact_prefix="$work/crash-parity-" "$work/dpid"
    # The unit tests and the first target again with the Rust parser, which also reads QUIC.
    rust="$here/../../rust/target/release/libkaramazov_packet_rs.a"
    make -s -C "$src" test CC=clang RUST_PARSER="$rust"
    # shellcheck disable=SC2086
    clang $flags -DKARAMAZOV_QUIC -I"$src" "$here/fuzz_dpid.c" "$src/flow_table.c" "$src/dpi_engine.c" "$src/policy.c" \
        "$src/rst_inject.c" "$rust" -lm -o "$work/fuzz_quic"
    mkdir -p "$work/quic"
    python3 "$here/make_seeds.py" "$work/quic"
    "$work/fuzz_quic" -max_total_time="$secs" -max_len=4096 -timeout=5 -print_final_stats=1 \
        -artifact_prefix="$work/crash-quic-" "$work/quic"
    # And the two readers of server names on every sequence of segments.
    python3 "$here/make_seeds.py" names "$work/names"
    # shellcheck disable=SC2086
    clang $flags -I"$src" "$here/fuzz_names.c" "$work/c_parse.o" "$here/../../rust/target/release/libkaramazov_packet_rs.a" -o "$work/fuzz_names"
    "$work/fuzz_names" -max_total_time="$secs" -max_len=4500 -timeout=5 -print_final_stats=1 \
        -artifact_prefix="$work/crash-names-" "$work/names"
fi
