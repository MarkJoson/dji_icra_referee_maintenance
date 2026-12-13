#!/bin/bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
source "$root/../tools/mc02_sdk.sh"
output=${1:-$root/build/oled-play}
mkdir -p "$(dirname "$output")"
"$TC/bin/mips-openwrt-linux-uclibc-gcc" -std=gnu99 -EB -mips32r2 -mabi=32 \
    -msoft-float -Os -static -s -Wall -Wextra -o "$output" "$root/oled-play.c" -lrt
