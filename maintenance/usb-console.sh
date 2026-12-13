#!/bin/sh
# Enable the maintenance console for this boot using the existing second ACM.
set -eu
umask 077

root=${RM_MAINT_ROOT:-}
state=$root/tmp/rm-maint
inittab=$root/etc/inittab
entry='ttyGS1::askfirst:/bin/ash -i'

if [ ! -c "$root/dev/ttyGS1" ]; then
    [ "${1:-}" != --if-dual ] || exit 0
    echo 'ttyGS1 is absent. Boot with the dual ACM gadget first.' >&2
    exit 1
fi
if [ "$(cat "$root/proc/1/comm")" != init ] ||
   [ "$(readlink "$root/proc/1/exe")" != /bin/busybox ]; then
    echo 'BusyBox init is required.' >&2
    exit 1
fi
[ -f "$inittab" ] && [ ! -L "$inittab" ] || exit 1

mkdir -p "$state"
lock=$state/usb-console.lock
mkdir "$lock" || exit 1
overlay=$state/usb-console.inittab
mounted=0
finish() {
    status=$?
    if [ "$status" -ne 0 ]; then
        if [ "$mounted" = 1 ]; then umount "$inittab" || true; fi
        rm -f "$overlay" || true
    fi
    rmdir "$lock" || true
    exit "$status"
}
trap finish EXIT

if grep -Fxq "$entry" "$inittab"; then
    echo 'ttyGS1 already has the maintenance console configured.'
    exit 0
fi
if grep -Eq '^[[:space:]]*(/dev/)?ttyGS1:' "$inittab"; then
    echo 'ttyGS1 already has a different init entry.' >&2
    exit 1
fi

cat "$inittab" >"$overlay"
printf '\n%s\n' "$entry" >>"$overlay"
# A bind mount uses the /tmp copy for this boot. The on-disk file stays intact.
mount -o bind "$overlay" "$inittab"
mounted=1
kill -HUP 1
echo 'ttyGS1 console enabled for this boot. Open the second COM port and press Enter.'
