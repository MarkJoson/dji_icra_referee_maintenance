#!/bin/sh
# Run at boot after loading ci_hdrc and usb_f_acm, in place of g_serial.
set -eu
umask 077

if [ ! -d /sys/class/udc/ci_hdrc ] || [ -e /sys/class/tty/ttyGS0 ]; then
    echo 'A free ci_hdrc and no existing ttyGS0 are required.' >&2
    exit 1
fi

mount_dir=$(mktemp -d /tmp/mc02-gadget.XXXXXX)
gadget=$mount_dir/usb_gadget/mc02
config=$gadget/configs/c.2
mounted=0

cleanup() {
    status=$?
    if [ "$status" -eq 0 ]; then return; fi
    if [ "$mounted" = 1 ]; then
        rm -f "$config/acm.diag" "$config/acm.rmtool"
        rmdir "$gadget/functions/acm.diag" "$gadget/functions/acm.rmtool" \
              "$config/strings/0x409" "$config" "$gadget/strings/0x409" "$gadget" 2>/dev/null || :
        umount "$mount_dir" || :
    fi
    rmdir "$mount_dir" 2>/dev/null || :
}
trap cleanup EXIT

mount -t configfs configfs "$mount_dir"
mounted=1
mkdir "$gadget"
printf '%s\n' 0xfff0 >"$gadget/idVendor"
printf '%s\n' 0x0008 >"$gadget/idProduct"
printf '%s\n' 0x0200 >"$gadget/bcdUSB"
printf '%s\n' 0x0310 >"$gadget/bcdDevice"
printf '%s\n' 0xef >"$gadget/bDeviceClass"
printf '%s\n' 0x02 >"$gadget/bDeviceSubClass"
printf '%s\n' 0x01 >"$gadget/bDeviceProtocol"

mkdir "$gadget/strings/0x409"
printf '%s\n' RoboMaster >"$gadget/strings/0x409/manufacturer"
printf '%s\n' 'RoboMaster MC02' >"$gadget/strings/0x409/product"
mkdir "$config"
mkdir "$config/strings/0x409"
printf '%s\n' 'CDC ACM config' >"$config/strings/0x409/configuration"
printf '%s\n' 0xc0 >"$config/bmAttributes"
printf '%s\n' 2 >"$config/MaxPower"

# Allocate the factory port first so wifiapp and RMTool keep ttyGS0.
mkdir "$gadget/functions/acm.rmtool"
mkdir "$gadget/functions/acm.diag"
ln -s "$gadget/functions/acm.rmtool" "$config/acm.rmtool"
ln -s "$gadget/functions/acm.diag" "$config/acm.diag"
printf 'ConfigFS gadget: %s\n' "$gadget"
printf '%s\n' ci_hdrc >"$gadget/UDC"
