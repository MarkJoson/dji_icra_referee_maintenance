#!/bin/sh
ROOT=${RM_MAINT_ROOT:-}
. "$ROOT/etc/rm-maint/common.sh"

# Add missing device host keys and validate the configuration before reloading it.
configure_ssh_host_keys() (
    set -eu
    directory=$ROOT/etc/ssh
    config=$directory/sshd_config
    sshd=$ROOT/usr/sbin/sshd
    [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
    [ -f "$config" ] && [ ! -L "$config" ] || exit 1

    work=$(mktemp -d "$directory/.rm-maint-ssh.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    mkdir -p "$ROOT/var/empty"
    chmod 700 "$ROOT/var/empty"
    cp -p "$config" "$work/original"

    # Prepend global directives so Match blocks keep their existing scope.
    for type in ed25519 ecdsa; do
        key=$directory/ssh_host_${type}_key
        [ ! -L "$key" ] && [ ! -L "$key.pub" ] || exit 1
        if [ ! -e "$key" ]; then
            ssh-keygen -q -t "$type" -N '' -f "$work/$type"
            mv -f "$work/$type" "$key"
            mv -f "$work/$type.pub" "$key.pub"
        fi
        [ -s "$key" ] && [ -f "$key" ] || exit 1
        if ! awk -v key="$key" 'tolower($1) == "hostkey" && $2 == key { found=1 } END { exit !found }' "$work/original"; then
            printf 'HostKey %s\n' "$key" >> "$work/extra"
        fi
    done
    if [ ! -s "$work/extra" ]; then
        status ssh_host_keys already_configured
        exit 0
    fi

    # Retain the stock RSA identity when converting implicit defaults.
    if ! awk 'tolower($1) == "hostkey" { found=1 } END { exit !found }' "$work/original"; then
        rsa=$directory/ssh_host_rsa_key
        if [ -s "$rsa" ]; then printf 'HostKey %s\n' "$rsa" >> "$work/extra"; fi
    fi
    cp -p "$work/original" "$work/new"
    cat "$work/extra" "$work/original" > "$work/new"
    "$sshd" -t -f "$work/new"
    cmp -s "$config" "$work/original"
    if [ -r "$STATE/backup.path" ]; then
        read -r backup < "$STATE/backup.path"
        if [ -d "$backup" ] && [ ! -e "$backup/sshd_config" ]; then
            cp -p "$work/original" "$backup/sshd_config"
        fi
    fi
    mv -f "$work/new" "$config"
    sync

    # Reload only the vendor or maintenance SSH master with this config.
    if listening 22; then
        for command_line in "$PROC"/[0-9]*/cmdline; do
            [ -r "$command_line" ] || continue
            command=$(tr '\000' ' ' < "$command_line" 2>/dev/null) || continue
            case "$command" in
                "$sshd -D -f $config "|"$sshd -D -e -f $config ")
                    pid_dir=${command_line%/cmdline}
                    if [ "$(readlink "$pid_dir/exe" 2>/dev/null)" = "$sshd" ] &&
                       kill -HUP "${pid_dir##*/}"; then
                        status ssh_host_keys reloaded
                        exit 0
                    fi
                    ;;
            esac
        done
        status ssh_host_keys ready_on_restart
    else
        status ssh_host_keys configured
    fi
)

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
configure_ssh_host_keys >> "$STATE/ssh.log" 2>&1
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
