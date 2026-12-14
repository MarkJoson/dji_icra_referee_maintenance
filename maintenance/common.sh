# Shared by runtime.sh and wifi.sh. ROOT is empty on the device.
ROOT=${RM_MAINT_ROOT:-}
BASE=$ROOT/etc/rm-maint
STATE=$ROOT/tmp/rm-maint
PROC=$ROOT/proc
umask 077
mkdir -p "$STATE"

status() {
    printf '%s\n' "$2" > "$STATE/$1.status.new.$$"
    mv "$STATE/$1.status.new.$$" "$STATE/$1.status"
}

# Process start time makes stale pid files harmless after PID reuse.
stamp() { sed 's/^.*) //' "${2:-$PROC}/$1/stat" 2>/dev/null | awk '{print $20}'; }
owned_alive() {
    [ -r "$STATE/$1.pid" ] || return 1
    read -r recorded_pid recorded_stamp < "$STATE/$1.pid"
    [ -n "$recorded_stamp" ] && [ "$(stamp "$recorded_pid")" = "$recorded_stamp" ]
}
record_pid() { printf '%s %s\n' "$2" "$(stamp "$2")" > "$STATE/$1.pid"; }

# No port probes or packets: inspect both IPv4 and IPv6 listening sockets.
listening() {
    for table in "$PROC/net/tcp" "$PROC/net/tcp6"; do
        if [ -r "$table" ] && awk -v port="$(printf '%04X' "$1")" '
            $4 == "0A" { split($2, a, ":"); if (a[2] == port) found=1 }
            END { exit !found }
        ' "$table"; then
            return 0
        fi
    done
    return 1
}

wait_listener() {
    attempt=0
    while [ "$attempt" -lt 5 ]; do
        owned_alive "$1" || return 1
        listening "$2" && return 0
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

# Add missing Ed25519/ECDSA host keys and validate sshd_config before reloading.
# Safe to call both after install (runtime.sh) and on boot (boot-wifi.sh) so an
# interrupted upgrade self-heals on the next boot.
configure_ssh_host_keys() (
    set -eu
    ssh_listening=${1:-}
    directory=$ROOT/etc/ssh
    config=$directory/sshd_config
    sshd=$ROOT/usr/sbin/sshd
    [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
    [ -f "$config" ] && [ ! -L "$config" ] || exit 1
    [ -x "$sshd" ] || exit 1

    lock=$STATE/ssh-host-keys.lock
    mkdir "$lock" 2>/dev/null || exit 0
    work=
    trap 'if [ -n "$work" ]; then rm -rf "$work"; fi; rmdir "$lock" 2>/dev/null || true' EXIT
    trap 'exit 1' HUP INT TERM

    # Fast path: skip flash work when both modern host keys are already active.
    if [ -s "$directory/ssh_host_ed25519_key" ] && [ ! -L "$directory/ssh_host_ed25519_key" ] &&
       [ -s "$directory/ssh_host_ecdsa_key" ] && [ ! -L "$directory/ssh_host_ecdsa_key" ] &&
       awk -v k1="$directory/ssh_host_ed25519_key" -v k2="$directory/ssh_host_ecdsa_key" '
           tolower($1) == "hostkey" && $2 == k1 { f1=1 }
           tolower($1) == "hostkey" && $2 == k2 { f2=1 }
           END { exit !(f1 && f2) }
       ' "$config"; then
        status ssh_host_keys already_configured
        exit 0
    fi

    work=$(mktemp -d "$directory/.rm-maint-ssh.XXXXXX")
    mkdir -p "$ROOT/var/empty"
    chmod 700 "$ROOT/var/empty"
    cp -p "$config" "$work/original"

    # Prepend global directives so Match blocks keep their existing scope.
    for type in ed25519 ecdsa; do
        key=$directory/ssh_host_${type}_key
        [ ! -L "$key" ] && [ ! -L "$key.pub" ] || exit 1
        if [ ! -s "$key" ]; then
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
        sync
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
    if [ "$ssh_listening" = 1 ] || { [ -z "$ssh_listening" ] && listening 22; }; then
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
