#!/bin/bash
# Build the static MIPS rootfs dumper (no libc dependency on device).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
source "$ROOT/../tools/mc02_sdk.sh"
OUT=${1:-$ROOT/build/dumper.elf}
mkdir -p "$(dirname "$OUT")"
"$TC/bin/mips-openwrt-linux-uclibc-gcc" -std=gnu99 -EB -mips32r2 -mabi=32 -msoft-float \
  -Os -static -Wl,--gc-sections -o "$OUT" "$ROOT/dump.c" -lpthread
"$TC/bin/mips-openwrt-linux-uclibc-strip" "$OUT"
ls -l "$OUT"
