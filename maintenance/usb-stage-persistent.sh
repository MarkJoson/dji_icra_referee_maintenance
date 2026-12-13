#!/bin/sh
# Prepare persistent USB startup files for the maintenance install transaction.
set -eu

root=${RM_MAINT_ROOT:-}
stage=$1
startup=$root/etc/robomaster/bin/rm_init.sh
inittab=$root/etc/inittab
skip() { printf '%s\n' "$1"; exit 0; }

[ "$(uname -r)" = 3.10.49 ] || skip skipped_kernel
[ -f "$startup" ] && [ ! -L "$startup" ] || skip skipped_startup
legacy_ncm=0
if grep -v '^[[:space:]]*#' "$startup" | grep -Fq '/etc/robomaster/bin/mc02-usb-ncm/gadget.sh'; then
    legacy_ncm=1
elif grep -Fxq '# RM maintenance: persistent USB NCM.' "$startup"; then
    skip already_persistent
fi
[ -f "$inittab" ] && [ ! -L "$inittab" ] || skip skipped_inittab
cp -p "$startup" "$stage/usb-startup.original"
cp -p "$inittab" "$stage/usb-inittab.original"
source_startup=$stage/usb-startup.original
source_inittab=$stage/usb-inittab.original

if grep -Fxq '# RM maintenance: one-shot USB NCM.' "$source_startup"; then
    # A pending one-shot still has the vendor files in its verified snapshot.
    snapshot=$(sed -n 's/^snapshot=\(usb\.[[:alnum:]]\{6\}\)$/\1/p' "$source_startup")
    [ -n "$snapshot" ] || skip skipped_one_shot
    backup=$root/etc/rm-maint-backups/$snapshot
    expected=$(sed -n 's/^startup_sum=//p' "$source_startup")
    [ -f "$backup/rm_init.sh" ] && [ -n "$expected" ] &&
        [ "$(md5sum "$backup/rm_init.sh" | awk '{print $1}')" = "$expected" ] || skip skipped_one_shot
    expected=$(sed -n 's/^inittab_sum=//p' "$source_startup")
    if [ -n "$expected" ]; then
        [ -f "$backup/inittab" ] &&
            [ "$(md5sum "$backup/inittab" | awk '{print $1}')" = "$expected" ] || skip skipped_one_shot
        awk '$0 !~ /^[[:space:]]*(\/dev\/)?ttyGS1:/' "$backup/inittab" > "$stage/one-shot-inittab"
        cmp -s "$source_inittab" "$stage/one-shot-inittab" || skip skipped_one_shot
        source_inittab=$backup/inittab
    fi
    source_startup=$backup/rm_init.sh
fi

# Migrate the existing NCM invocation or add NCM ahead of the factory ACM fallback.
if [ "$legacy_ncm" = 1 ]; then
    awk '
        $0 == "# RM maintenance: persistent USB NCM." { next }
        NR == 1 { print; print "# RM maintenance: persistent USB NCM."; next }
        $0 !~ /^[[:space:]]*#/ {
            gsub(/\/etc\/robomaster\/bin\/mc02-usb-ncm\/gadget\.sh/, "/etc/rm-maint/usb-ncm-gadget.sh")
        }
        { print }
    ' "$source_startup" > "$stage/usb-startup.text"
else
    awk '
    BEGIN {
        ncm_begin = "    if ! (mkdir -p \"${RM_MAINT_ROOT:-}/tmp/rm-maint\" &&"
        ncm_end = "          sh \"${RM_MAINT_ROOT:-}/etc/rm-maint/usb-ncm-gadget.sh\" > \"${RM_MAINT_ROOT:-}/tmp/rm-maint/usb-gadget.log\" 2>&1)"
    }
    NR == 1 {
        print
        print "# RM maintenance: persistent USB NCM."
        next
    }
    $0 == "    insmod /lib/modules/3.10.49/g_serial.ko vid=65520 pid=8" {
        print ncm_begin
        print ncm_end "; then"
        print "    " $0
        print "    fi"
        matches++
        next
    }
    $0 == "    if ! sh /etc/robomaster/bin/mc02-usb-gadget.sh > /tmp/mc02-usb-gadget.log 2>&1; then" {
        print ncm_begin
        print ncm_end " &&"
        sub(/^    if /, "       ")
        matches++
    }
    { print }
    END { exit matches != 1 }
    ' "$source_startup" > "$stage/usb-startup.text" || skip skipped_startup
fi
sh -n "$stage/usb-startup.text" || skip skipped_startup
awk '
    $0 == "ttyGS1::askfirst:/bin/ash -i" {
        print "::once:/bin/sh /etc/rm-maint/usb-console.sh --if-dual"
        entries++
        next
    }
    /^[[:space:]]*(\/dev\/)?ttyGS1:/ { exit 1 }
    { print }
    END { if (entries > 1) exit 1 }
' "$source_inittab" > "$stage/usb-inittab.text" || skip skipped_inittab

cp -p "$stage/usb-startup.original" "$stage/usb-startup"
cat "$stage/usb-startup.text" > "$stage/usb-startup"
if ! cmp -s "$stage/usb-inittab.original" "$stage/usb-inittab.text"; then
    cp -p "$stage/usb-inittab.original" "$stage/usb-inittab"
    cat "$stage/usb-inittab.text" > "$stage/usb-inittab"
fi
printf '%s\n' persistent
