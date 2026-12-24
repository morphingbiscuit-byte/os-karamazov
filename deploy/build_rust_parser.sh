#!/usr/bin/env bash
# Build the packet parser of karamazov-dpid in Rust as daemon/karamazov-dpid/rust-parser.a.
# The karamazov-dpid builds (OpenWrt package, deploy/build_pkg.sh) link it when the file is there and use
# packet_parse.c when it is not. Usage: deploy/build_rust_parser.sh ARCH, an OpenWrt architecture or "freebsd".
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="${root}/daemon/karamazov-dpid/rust-parser.a"
case "${1:?architecture}" in
  freebsd) target=x86_64-unknown-freebsd ;;
  x86_64) target=x86_64-unknown-linux-musl ;;
  aarch64_*) target=aarch64-unknown-linux-musl ;;
  arm_cortex-a*vfp*|arm_cortex-a*neon*) target=armv7-unknown-linux-musleabihf ;;
  *) echo "$1: Rust has no ready standard library for this processor, so the C parser is used"; exit 0 ;;
esac
rustup target add "${target}"
cd "${root}/rust"
# Compiled code only: the objects of this project need nothing from Rust's standard library.
RUSTFLAGS="-C target-feature=-crt-static" cargo build --release --locked --target "${target}" -p karamazov-packet-ffi
work="$(mktemp -d)"
(cd "${work}" && ar x "${root}/rust/target/${target}/release/libkaramazov_packet_rs.a" && rm -f "${out}" \
  && ar rcs "${out}" karamazov_packet*.o)
# What is missing here would only show when the package is linked.
if nm -u "${out}" | grep -E '4core|5alloc|3std'; then
  echo "$1: the parser calls the functions of Rust's library named above, which ${out##*/} does not hold" >&2
  exit 1
fi
ls -l "${out}"
