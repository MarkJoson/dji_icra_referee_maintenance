#!/bin/bash
# Build the MIPS tools, rebuilt wifiapp, and MC02 maintenance package.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
OUT="$ROOT/build"
REBUILD="$ROOT/../../rebuild_mc02"
source "$ROOT/../tools/mc02_sdk.sh"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
export LC_ALL=C
CC="$TC/bin/mips-openwrt-linux-uclibc-gcc"
STRIP="$TC/bin/mips-openwrt-linux-uclibc-strip"
FLAGS='-Os -EB -mips32r2 -mabi=32 -msoft-float'
mkdir -p "$OUT/vendor" "$OUT/bin"
ARCHIVE="$OUT/vendor/socat-1.8.0.3.tar.bz2"
SHA=01eb017361d95bb3a6941e840b59e4463a3fabf92df4154ed02b16a2ed6a0095
if [ ! -f "$ARCHIVE" ]; then
    curl -fL --connect-timeout 15 --max-time 120 \
        https://deb.debian.org/debian/pool/main/s/socat/socat_1.8.0.3.orig.tar.bz2 -o "$ARCHIVE.part"
    mv "$ARCHIVE.part" "$ARCHIVE"
fi
printf '%s  %s\n' "$SHA" "$ARCHIVE" | sha256sum -c -
"$CC" $FLAGS -std=gnu99 -Wall -Wextra -Werror -static \
    "$ROOT/launch.c" -o "$OUT/bin/launch"
"$STRIP" "$OUT/bin/launch"
SRC="$OUT/vendor/socat-1.8.0.3"
if [ ! -f "$SRC/configure" ]; then tar -xjf "$ARCHIVE" -C "$OUT/vendor"; fi
SIGNATURE=$(printf '%s\n' "$SHA" "$CC" "$FLAGS" "$SOURCE_DATE_EPOCH" 'isolated-cross-build-v1' | sha256sum | cut -d ' ' -f1)
if [ ! -f "$SRC/socat" ] || [ "$(cat "$OUT/socat-build.signature" 2>/dev/null || true)" != "$SIGNATURE" ]; then (
    cd "$SRC"
    # Do not inherit Conda/native include paths or binutils into a cross build.
    CC="$CC" CFLAGS="$FLAGS" CPPFLAGS= LIBS= LDFLAGS=-static \
        AR="$TC/bin/mips-openwrt-linux-uclibc-ar" \
        RANLIB="$TC/bin/mips-openwrt-linux-uclibc-ranlib" \
        ./configure \
            --host=mips-openwrt-linux --disable-openssl --disable-readline \
            --disable-libwrap --disable-ip6 --disable-sctp --disable-dccp \
            --disable-vsock --disable-namespaces --disable-posixmq \
            > "$OUT/configure.log" 2>&1
    make clean > "$OUT/socat-build.log" 2>&1
    make -j2 socat >> "$OUT/socat-build.log" 2>&1
)
    printf '%s\n' "$SIGNATURE" > "$OUT/socat-build.signature"
fi
cp "$SRC/socat" "$OUT/bin/socat"
"$STRIP" "$OUT/bin/socat"

KERNEL=$(printf '%s\n' "$SDK"/build_dir/target-*/linux-ar71xx_generic/linux-3.10.49 | head -1)
NCM="$OUT/usb-ncm"
mkdir -p "$NCM"
cp "$ROOT/usb-ncm/"*.c "$ROOT/usb-ncm/"*.h \
    "$ROOT/usb-ncm/Makefile" "$NCM/"
make -C "$KERNEL" ARCH=mips CROSS_COMPILE="${CC%gcc}" M="$NCM" LDFLAGS= modules
cp "$NCM/u_ether.ko" "$NCM/usb_f_ncm.ko" "$OUT/bin/"

bash "$REBUILD/bin/build-app" --mips
"$STRIP" --strip-all -o "$OUT/bin/wifiapp_v2" "$REBUILD/build/app/mips/wifiapp_v2"

python3 "$ROOT/make_maintenance_pkg.py" "$@"
