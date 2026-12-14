#!/bin/sh
# Check the maintenance Wi-Fi once per boot, after the vendor app settles.
ROOT=${RM_MAINT_ROOT:-}
. "$ROOT/etc/rm-maint/common.sh"
if { [ -z "$ROOT" ] || [ -e "$ROOT/sys/class/gpio/gpio14/value" ]; } &&
   [ -x "$BASE/bin/launch" ]; then
    "$BASE/bin/launch" --watch-switch "$ROOT" </dev/null >> "$STATE/app-switch.log" 2>&1 &
fi
mkdir "$STATE/wifi.once" 2>/dev/null || exit 0
exec >> "$STATE/wifi.log" 2>&1

# Self-heal missing Ed25519/ECDSA SSH host keys if a prior upgrade was
# interrupted before runtime.sh completed; fast no-op once configured.
if [ ! -f "$STATE/runtime.status" ] && [ -x "$ROOT/usr/sbin/sshd" ] &&
   [ -f "$ROOT/etc/ssh/sshd_config" ]; then
    configure_ssh_host_keys >> "$STATE/ssh.log" 2>&1 || status ssh_host_keys failed
fi

wifi_mode() {
    [ "$(cat "$ROOT/etc/robomaster/config/api_mode" 2>/dev/null | tr -d ' \t\r\n')" = 0 ]
}
wifi_mode || { status wifi skipped_api_mode_enabled; exit 0; }

app_identity() {
    for p in "$PROC"/[0-9]*; do
        name=$(cat "$p/comm" 2>/dev/null) || continue
        case "$name" in wifiapp|wifiapp_v2) ;; *) continue ;; esac
        started=$(stamp "${p##*/}")
        [ -n "$started" ] || continue
        printf '%s:%s\n' "${p##*/}" "$started"
    done
}

is_manager() {
    case "$1" in
        wpa_supplicant|udhcpc|dhclient|dhcpcd|hostapd|wpa_cli|iwd|connmand|NetworkManager|netifd) return 0 ;;
        *) return 1 ;;
    esac
}

manager_command() {
    args=$(tr '\000' '\n' 2>/dev/null < "$1/cmdline") || return 1
    program=$(printf '%s\n' "$args" | sed -n '1p')
    case "${program##*/}" in
        busybox|sh|ash|bash) program=$(printf '%s\n' "$args" | sed -n '2p') ;;
    esac
    is_manager "${program##*/}"
}

# Any unidentified manager is a reason to skip, including placeholder SSIDs.
wireless_free() {
    [ -d "$ROOT/sys/class/net/wlan0" ] || { reason=no_interface; return 1; }
    link=$(iw dev wlan0 link 2>/dev/null) || { reason=unknown_link; return 1; }
    case "$link" in
        *'Connected to '*) reason=already_connected; return 1 ;;
        'Not connected.'*) ;;
        *) reason=unknown_link; return 1 ;;
    esac
    for p in "$PROC"/[0-9]*; do
        name=$(cat "$p/comm" 2>/dev/null) || continue
        if is_manager "$name" || manager_command "$p"; then
            reason=manager_present
            return 1
        fi
    done
    # An existing address may belong to an unrecognised static configuration.
    addr=$(ip -4 addr show dev wlan0 2>/dev/null) || { reason=unknown_address; return 1; }
    case "$addr" in *'inet '*) reason=existing_address; return 1 ;; esac
    return 0
}

status wifi waiting_for_app
elapsed=0
stable=0
previous=
while [ "$elapsed" -lt 120 ]; do
    current=$(app_identity)
    if [ -n "$current" ] && [ "$current" = "$previous" ]; then
        stable=$((stable + 1))
    else
        stable=0
    fi
    previous=$current
    if [ "$stable" -ge 5 ]; then break; fi
    sleep 1
    elapsed=$((elapsed + 1))
done
[ "$stable" -ge 5 ] || { status wifi app_timeout; exit 0; }
sleep 30
[ "$(app_identity)" = "$previous" ] || { status wifi app_changed; exit 0; }
wireless_free || { status wifi "skipped_$reason"; exit 0; }
[ -s "$BASE/wpa.conf" ] || { status wifi missing_config; exit 1; }
# Repeat immediately before starting because there is no shared vendor lock.
wireless_free || { status wifi "skipped_$reason"; exit 0; }
wifi_mode || { status wifi skipped_api_mode_enabled; exit 0; }
ifconfig wlan0 up || { status wifi interface_failed; exit 1; }
wpa_supplicant -D nl80211 -i wlan0 -c "$BASE/wpa.conf" </dev/null >> "$STATE/wpa.log" 2>&1 &
record_pid wpa $!
sleep 1
owned_alive wpa || { status wifi supplicant_failed; exit 1; }
# Keep an existing DHCP client if one appeared after the wireless checks.
for p in "$PROC"/[0-9]*; do
    name=$(cat "$p/comm" 2>/dev/null) || continue
    case "$name" in
        udhcpc|dhclient|dhcpcd) status wifi using_existing_dhcp; exit 0 ;;
    esac
done
udhcpc -f -i wlan0 -t 1 -T 1 -A 5 -R -H Robot_1 </dev/null >> "$STATE/dhcp.log" 2>&1 &
record_pid dhcp $!
status wifi connection_requested
