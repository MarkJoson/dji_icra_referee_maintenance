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
