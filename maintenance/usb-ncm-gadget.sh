#!/bin/sh
# Run during boot before binding the controller to another gadget.
set -eu
umask 077
root=${RM_MAINT_ROOT:-}
state=$root/tmp/rm-maint

if [ ! -d "$root/sys/class/udc/ci_hdrc" ] || [ -e "$root/sys/class/tty/ttyGS0" ]; then
    echo 'A free ci_hdrc and no existing ttyGS0 are required.' >&2
    exit 1
fi

base=$(CDPATH= cd "$(dirname "$0")" && pwd)
module_dir=$base/bin
mkdir -p "$state"
mount_dir=$(mktemp -d "$root/tmp/mc02-gadget.XXXXXX")
gadget=$mount_dir/usb_gadget/mc02
config=$gadget/configs/c.2
mounted=0
ether_loaded=0
ncm_loaded=0

cleanup() {
    status=$?
    if [ "$status" -eq 0 ]; then return; fi
    if [ "$mounted" = 1 ]; then
        if [ -e "$gadget/UDC" ]; then printf '\n' >"$gadget/UDC" || true; fi
        rm -f "$config/ncm.usb0" "$config/acm.rmtool" || true
        rmdir "$gadget/functions/ncm.usb0" "$gadget/functions/acm.rmtool" \
              "$config/strings/0x409" "$config" "$gadget/strings/0x409" "$gadget" 2>/dev/null || :
        umount "$mount_dir" || :
    fi
    if [ "$ncm_loaded" = 1 ]; then rmmod usb_f_ncm || true; fi
    if [ "$ether_loaded" = 1 ]; then rmmod u_ether || true; fi
    rmdir "$mount_dir" 2>/dev/null || :
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

insmod "$module_dir/u_ether.ko"
ether_loaded=1
insmod "$module_dir/usb_f_ncm.ko"
ncm_loaded=1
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
printf '%s\n' 'CDC ACM and NCM' >"$config/strings/0x409/configuration"
printf '%s\n' 0xc0 >"$config/bmAttributes"
printf '%s\n' 2 >"$config/MaxPower"

# Allocate the factory port first so wifiapp and RMTool keep ttyGS0.
mkdir "$gadget/functions/acm.rmtool"
mkdir "$gadget/functions/ncm.usb0"
if [ -s "$base/usb-mac" ]; then
    read -r mac_suffix < "$base/usb-mac"
    printf '02%s\n' "$mac_suffix" > "$gadget/functions/ncm.usb0/host_addr"
    printf '06%s\n' "$mac_suffix" > "$gadget/functions/ncm.usb0/dev_addr"
fi
ln -s "$gadget/functions/acm.rmtool" "$config/acm.rmtool"
ln -s "$gadget/functions/ncm.usb0" "$config/ncm.usb0"
printf 'ConfigFS gadget: %s\n' "$gadget"
printf '%s\n' ci_hdrc >"$gadget/UDC"
ifname=$(cat "$gadget/functions/ncm.usb0/ifname" 2>/dev/null) || ifname=
ifname=${ifname:-usb0}
printf 'Network interface: %s\n' "$ifname"
ip addr flush dev "$ifname" 2>/dev/null || true
ip addr add 192.168.77.1/30 dev "$ifname"
ip link set dev "$ifname" up

dhcp_conf=$state/usb-udhcpd.conf
awk -v device="$ifname" -v state="$state" '
    $1 == "interface" { $2 = device }
    $1 == "lease_file" { $2 = state "/usb-udhcpd.leases" }
    $1 == "pidfile" { $2 = state "/usb-udhcpd.pid" }
    { print }
' "$base/usb-udhcpd.conf" > "$dhcp_conf"
touch "$state/usb-udhcpd.leases"

(
    trap - EXIT HUP INT TERM
    while [ -d "$gadget/functions/ncm.usb0" ]; do
        udhcpd -f "$dhcp_conf" || true
        sleep 1
    done
) </dev/null >"$state/usb-network.log" 2>&1 &
