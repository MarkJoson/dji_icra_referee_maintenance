#!/bin/sh
ROOT=${RM_MAINT_ROOT:-}
. "$ROOT/etc/rm-maint/common.sh"

# rm_deamon only runs `killall -q wifiapp`, which misses wifiapp_v2 and leaves
# its OLED frozen on "Updating..." after an upgrade. Terminate any running
# wifiapp_v2 so either --watch-switch respawns the new binary or rm_deamon
# resumes stock wifiapp.
refresh_upgraded_v2() {
    for p in "$PROC"/[0-9]*; do
        [ -r "$p/comm" ] || continue
        name=$(cat "$p/comm" 2>/dev/null) || continue
        [ "$name" = wifiapp_v2 ] || continue
        if [ -n "$ROOT" ]; then
            exe=$(readlink "$p/exe" 2>/dev/null) || exe=
            case "$exe" in
                "$ROOT"/*) ;;
                *)
                    cmd=$(tr '\000' ' ' < "$p/cmdline" 2>/dev/null) || cmd=
                    case "$cmd" in
                        *"$ROOT"/*) ;;
                        *) continue ;;
                    esac
                    ;;
            esac
        fi
        kill -TERM "${p##*/}" 2>/dev/null || :
    done
}

runtime_lock=$STATE/runtime.lock
if [ "${1:-}" != --runtime-locked ]; then
    exec "$BASE/bin/launch" --lock-runtime "$ROOT"
fi

runtime_lock_done=$runtime_lock.done.$$
release_runtime_lock() {
    rm -rf "$runtime_lock_done" &&
        mv "$runtime_lock" "$runtime_lock_done" &&
        rm -rf "$runtime_lock_done"
}

# The launcher holds the kernel lock while we inspect and replace the directory.
# Allow a previous release time to publish its owner record during upgrades.
runtime_owner_alive() {
    pid_file=$runtime_lock/pid
    if [ ! -r "$pid_file" ]; then pid_file=$runtime_lock/owner.pid; fi
    if [ ! -s "$pid_file" ]; then
        sleep 1
        pid_file=$runtime_lock/pid
        if [ ! -r "$pid_file" ]; then pid_file=$runtime_lock/owner.pid; fi
    fi
    [ -r "$pid_file" ] && read -r owner owner_stamp < "$pid_file" || return 1
    case "$owner" in ''|0|*[!0-9]*) return 1 ;; esac
    current_stamp=$(stamp "$owner" /proc)
    [ -n "$current_stamp" ] && { [ -z "$owner_stamp" ] || [ "$current_stamp" = "$owner_stamp" ]; }
}

if ! mkdir "$runtime_lock" 2>/dev/null; then
    [ -d "$runtime_lock" ] || exit 1
    runtime_owner_alive && exit 0
    release_runtime_lock && mkdir "$runtime_lock" || exit 1
fi
trap 'release_runtime_lock' EXIT
trap 'exit 1' HUP INT TERM
printf '%s %s\n' "$$" "$(stamp "$$" /proc)" > "$runtime_lock/pid.new" &&
    mv "$runtime_lock/pid.new" "$runtime_lock/pid" || exit 1

# Keep errexit active inside host key setup and handle its result afterward.
if listening 22; then ssh_up=1; else ssh_up=0; fi
configure_ssh_host_keys "$ssh_up" >> "$STATE/ssh.log" 2>&1
if [ "$?" -ne 0 ]; then status ssh_host_keys failed; fi

# Preserve existing SSH listeners and authentication settings.
if listening 22; then
    status ssh existing_listener
else
    host_key=$ROOT/etc/ssh/ssh_host_rsa_key
    mkdir -p "$ROOT/var/empty"
    chmod 700 "$ROOT/var/empty"
    if [ ! -e "$host_key" ]; then
        ssh-keygen -q -N '' -t rsa -b 2048 -f "$host_key" >> "$STATE/ssh.log" 2>&1 || status ssh host_key_failed
    fi
    if [ -s "$host_key" ] && "$ROOT/usr/sbin/sshd" -t -f "$ROOT/etc/ssh/sshd_config" >> "$STATE/ssh.log" 2>&1; then
        if listening 22; then
            status ssh existing_listener
        else
            "$ROOT/usr/sbin/sshd" -D -e -f "$ROOT/etc/ssh/sshd_config" </dev/null >> "$STATE/ssh.log" 2>&1 &
            record_pid ssh $!
            if wait_listener ssh 22; then status ssh started; else status ssh start_failed; fi
        fi
    else
        status ssh validation_failed
    fi
fi

tcp_usb='TCP4-LISTEN:60012,bind=192.168.77.1,so-bindtodevice=usb0,range=192.168.77.2/32,reuseaddr,fork,max-children=4'
tcp_matches() {
    tr '\000' '\n' < "$PROC/$1/cmdline" 2>/dev/null | grep -Fxq "$2"
}

# Retire an active listener from the older package by its PID, start time
# and original listen argument. Leave unrelated port owners in place.
if owned_alive tcp && tcp_matches "$recorded_pid" 'TCP4-LISTEN:60012,bind=0.0.0.0,reuseaddr,fork,max-children=4'; then
    kill "$recorded_pid" 2>/dev/null || :
    attempt=0
    while listening 60012 && [ "$attempt" -lt 3 ]; do
        sleep 1
        attempt=$((attempt + 1))
    done
fi
if owned_alive tcp && tcp_matches "$recorded_pid" "$tcp_usb" && listening 60012; then
    status tcp already_running
elif listening 60012; then
    status tcp port_in_use
elif ! ip -4 addr show dev usb0 2>/dev/null | grep -Fq 'inet 192.168.77.1/30 '; then
    status tcp usb_unavailable
else
    "$BASE/bin/socat" "$tcp_usb" EXEC:/bin/ash,stderr </dev/null >> "$STATE/tcp.log" 2>&1 &
    record_pid tcp $!
    if wait_listener tcp 60012; then status tcp started; else status tcp start_failed; fi
fi

refresh_upgraded_v2
status runtime finished
trap - EXIT HUP INT TERM
release_runtime_lock || exit 1
exec 9>&-
if { [ -z "$ROOT" ] || [ -e "$ROOT/sys/class/gpio/gpio14/value" ]; } &&
   [ -x "$BASE/bin/launch" ]; then
    "$BASE/bin/launch" --watch-switch "$ROOT" </dev/null >> "$STATE/app-switch.log" 2>&1 &
fi
# Network setup is attempted only once per boot, including repeated installs.
sh "$BASE/boot-wifi.sh" </dev/null >/dev/null 2>&1 &
