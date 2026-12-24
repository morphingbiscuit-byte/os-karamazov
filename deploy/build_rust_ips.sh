#!/usr/bin/env bash
# Build the intrusion prevention program for OpenWrt as openwrt/karamazov-ips/files/karamazov-ipsd.
# The package karamazov-ips installs that file. Usage: deploy/build_rust_ips.sh ARCH, an OpenWrt architecture.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="${root}/openwrt/karamazov-ips/files/karamazov-ipsd"
case "${1:?architecture}" in
  x86_64) target=x86_64-unknown-linux-musl ;;
  aarch64_*) target=aarch64-unknown-linux-musl ;;
  arm_cortex-a*vfp*|arm_cortex-a*neon*) target=armv7-unknown-linux-musleabihf ;;
  *) echo "$1: Rust has no ready standard library for this processor" >&2; exit 1 ;;
esac
rustup target add "${target}"
cd "${root}/rust"
# A program that needs no library of the router, linked by the linker that comes with Rust.
RUSTFLAGS="-C linker=rust-lld -C target-feature=+crt-static" \
  cargo build --release --locked --target "${target}" -p karamazov-ipsd
cp "target/${target}/release/karamazov-ipsd" "${out}"
ls -l "${out}"
