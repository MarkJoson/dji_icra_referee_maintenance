#!/bin/sh
# RMDump side-install: keep /usr/bin/wifiapp (and its appmd5) untouched.
# Side-install the dumper and start its services.  wifiapp/appmd5 stay intact;
# no boot hook: each use is triggered by another firmware flash.
SRC_APP_BIN_PATH=/tmp/file2.bin
RMDUMP=/usr/bin/rmdump
SRC_ERRNO_CSV_PATH=/tmp/file3.bin
DST_ERRNO_CSV_PATH=/etc/robomaster/config/module_state_errno.csv
WPA_CONF=/tmp/RM-wpa.conf

# rm_deamon reports upgrade status over WiFi UDP to 192.168.1.2.  USB carries
# commands only, so a flash with wlan0 down dies at "upgrading".  If there is
# no address, bring the dump AP up here before returning; an existing link is
# left untouched.
if [ -z "$RMD_NO_WIFI_UP" ] && ! ifconfig wlan0 2>/dev/null | grep -q 'inet '; then
    echo "wlan0 is down, bringing up dump wifi."
    killall -q wpa_supplicant
    killall -q udhcpc
    ifconfig wlan0 down
    rmmod ath9k
    rmmod ath9k_common
    rmmod ath9k_hw
    rmmod ath
    rmmod mac80211
    rmmod cfg80211
    insmod /lib/modules/3.10.49/cfg80211
    insmod /lib/modules/3.10.49/mac80211
    insmod /lib/modules/3.10.49/ath.ko default_country=1
    insmod /lib/modules/3.10.49/ath9k_hw.ko
    insmod /lib/modules/3.10.49/ath9k_common.ko
    insmod /lib/modules/3.10.49/ath9k.ko
    ifconfig wlan0 up
    printf 'network={\n scan_ssid=1\n key_mgmt=WPA-PSK\n proto=RSN WPA\n pairwise=CCMP TKIP\n ssid="%s"\n psk="%s"\n}\n' \
        "${RMD_SSID:-RMDump}" "${RMD_PSK:-12345678}" > "$WPA_CONF"
    wpa_supplicant -B -D nl80211 -i wlan0 -c "$WPA_CONF"
    ifconfig wlan0 192.168.1.50 netmask 255.255.255.0
    for i in $(seq 1 15); do
        ping -c1 -W1 192.168.1.2 >/dev/null 2>&1 && break
    done
fi

if [ -f "$DST_ERRNO_CSV_PATH" ] && [ -f "$SRC_ERRNO_CSV_PATH" ]; then
    echo "copy errno csv"
    cp "$SRC_ERRNO_CSV_PATH" "$DST_ERRNO_CSV_PATH"
fi

if [ -f "$SRC_APP_BIN_PATH" ]; then
    echo "install rmdump side binary."
    # a previous flash may still be running from the same path: stop it and
    # unlink first so cp never hits ETXTBSY and the new process can bind.
    killall -q rmdump
    rm -f "$RMDUMP"
    if ! chmod +x "$SRC_APP_BIN_PATH"; then
        echo "chmod source failed."
        exit 1
    fi
    if ! cp "$SRC_APP_BIN_PATH" "$RMDUMP"; then
        echo "copy failed."
        exit 1
    fi
    if ! chmod +x "$RMDUMP"; then
        echo "chmod target failed."
        exit 1
    fi
else
    echo "$SRC_APP_BIN_PATH is not exist."
    exit 1
fi

echo "success."
echo "start dumper in background."
( sleep 2; exec /usr/bin/rmdump ) </dev/null >/tmp/rmdump.log 2>&1 &
sync
