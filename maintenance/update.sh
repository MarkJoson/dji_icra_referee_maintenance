#!/bin/sh
# Package checksums and provisioning values are added by make_maintenance_pkg.py.
set -eu
umask 077
ROOT=${RM_MAINT_ROOT:-}
STATE=$ROOT/tmp/rm-maint
BASE=$ROOT/etc/rm-maint
STAGE=$ROOT/etc/.rm-maint-stage.$$
BACKUPS=$ROOT/etc/rm-maint-backups
BACKUP=
SSH_DIR=$ROOT/root/.ssh
HOOK=$ROOT/etc/robomaster/bin/rm_delay_init.sh
USB_STARTUP=$ROOT/etc/robomaster/bin/rm_init.sh
INITTAB=$ROOT/etc/inittab
mkdir -p "$STATE"
chmod 700 "$STATE"
mkdir "$STATE/install.lock" 2>/dev/null || { echo 'maintenance install already active'; exit 1; }
exec > "$STATE/install.log" 2>&1
committed=0
stage_created=0
base_installing=0
ssh_installing=0
hook_installed=0
password_installed=0
usb_locked=0
usb_startup_installed=0
inittab_installed=0
PASSWORD_FILE=

result() { printf '%s\n' "$1" > "$STATE/install.status"; }
checksum() { md5sum "$1" | awk '{print $1}'; }

# The install lock protects every staging directory used by this installer.
clean_previous_staging() {
    for directory in "$ROOT/etc"/.rm-maint-stage.*; do
        [ -d "$directory" ] && [ ! -L "$directory" ] || continue
        name=${directory##*/}
        case "${name#.rm-maint-stage.}" in ''|*[!0-9]*) continue ;; esac
        printf 'Removing unused staging directory %s\n' "$directory"
        rm -rf "$directory" || return 1
    done
}

# Run in command substitution so the USB setup can exit with its own status.
stage_usb_startup() {
@USB_STAGE@
}

remove_console_overlay() {
    mountinfo=$ROOT/proc/self/mountinfo
    if [ -r "$mountinfo" ] && awk -v target="$INITTAB" '
        $5 == target && $4 ~ /\/(mc02-usb-console\.lock\/inittab|usb-console\.inittab)/ { found=1 }
        END { exit !found }
    ' "$mountinfo"; then
        umount "$INITTAB"
    fi
}

usb_reservation() {
    [ -f "$1" ] && grep -Fxq '# RM maintenance: one-shot USB NCM.' "$1" || return 0
    sed -n 's/^snapshot=\(usb\.[[:alnum:]]\{6\}\)$/\1/p' "$1"
}

prune_backups() {
    original_startup=
    original_inittab=
    for directory in "$BACKUPS"/*; do
        [ -d "$directory" ] && [ ! -L "$directory" ] || continue
        if [ -f "$directory/rm_init.sh" ] &&
            ! grep -Eq '^# RM maintenance: (persistent|one-shot) USB NCM\.$' "$directory/rm_init.sh" &&
            { [ -z "$original_startup" ] || [ "$directory" -ot "$original_startup" ]; }; then
            original_startup=$directory
        fi
        if [ -f "$directory/inittab" ] &&
            ! grep -Fxq '::once:/bin/sh /etc/rm-maint/usb-console.sh --if-dual' "$directory/inittab" &&
            { [ -z "$original_inittab" ] || [ "$directory" -ot "$original_inittab" ]; }; then
            original_inittab=$directory
        fi
    done
    reservations=$(
        usb_reservation "$USB_STARTUP"
        usb_reservation "$BACKUP/rm_init.sh"
        if [ -n "$original_inittab" ]; then usb_reservation "$original_inittab/rm_init.sh"; fi
    )
    for directory in "$BACKUPS"/*; do
        [ -d "$directory" ] && [ ! -L "$directory" ] || continue
        case "$directory" in "$BACKUP"|"$original_startup"|"$original_inittab") continue ;; esac
        if printf '%s\n' "$reservations" | grep -Fxq "${directory##*/}"; then continue; fi
        rm -rf "$directory" || true
    done
}

restore_directory() {
    # A missing staged source proves that the rename installed the new directory.
    if [ "$1" = 1 ] && [ ! -e "$2" ]; then rm -rf "$3" || return 1; fi
    if [ -d "$4" ]; then
        [ ! -e "$3" ] && [ ! -L "$3" ] && mv "$4" "$3"
    fi
}

rollback() {
    failed=0
    if [ "$inittab_installed" = 1 ]; then
        cp -p "$BACKUP/inittab" "$INITTAB.restore" && mv "$INITTAB.restore" "$INITTAB" || failed=1
    fi
    if [ "$usb_startup_installed" = 1 ]; then
        cp -p "$BACKUP/rm_init.sh" "$USB_STARTUP.restore" && mv "$USB_STARTUP.restore" "$USB_STARTUP" || failed=1
    fi
    if [ "$password_installed" = 1 ]; then
        cp -p "$BACKUP/password-file" "$PASSWORD_FILE.restore" && mv "$PASSWORD_FILE.restore" "$PASSWORD_FILE" || failed=1
    fi
    if [ "$hook_installed" = 1 ]; then
        cp -p "$BACKUP/rm_delay_init.sh" "$HOOK.restore" && mv "$HOOK.restore" "$HOOK" || failed=1
    fi
    if [ -n "$BACKUP" ]; then
        restore_directory "$ssh_installing" "$STAGE/ssh" "$SSH_DIR" "$BACKUP/ssh" || failed=1
        restore_directory "$base_installing" "$STAGE/bundle" "$BASE" "$BACKUP/maintenance" || failed=1
    fi
    if [ "$failed" = 0 ]; then
        if [ -n "$BACKUP" ]; then rm -rf "$BACKUP" || true; fi
        result failed_rolled_back
    else
        result failed_rollback_incomplete
    fi
}
finish() {
    rc=$?
    trap - EXIT HUP INT TERM || true
    if [ "$committed" != 1 ]; then rollback || true; fi
    if [ "$stage_created" = 1 ]; then rm -rf "$STAGE" || true; fi
    if [ "$usb_locked" = 1 ]; then rmdir "$STATE/usb-next-boot.lock" || true; fi
    rmdir "$STATE/install.lock" || true
    exit "$rc"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM
result validating

# Reject ambiguous target types rather than following links into unrelated files.
for path in "$ROOT/etc" "$ROOT/root" "$ROOT/etc/robomaster/bin"; do
    [ -d "$path" ] && [ ! -L "$path" ] || { echo 'invalid target directory'; exit 1; }
done
for path in "$BASE" "$SSH_DIR" "$BACKUPS"; do
    [ ! -L "$path" ] || { echo 'symlink target rejected'; exit 1; }
    if [ -e "$path" ]; then [ -d "$path" ] || exit 1; fi
done
if [ -e "$SSH_DIR/authorized_keys" ] || [ -L "$SSH_DIR/authorized_keys" ]; then
    [ -f "$SSH_DIR/authorized_keys" ] && [ ! -L "$SSH_DIR/authorized_keys" ] || exit 1
fi
[ -f "$HOOK" ] && [ ! -L "$HOOK" ] || { echo 'unexpected vendor startup script'; exit 1; }
[ -x "$ROOT/usr/sbin/sshd" ] || { echo 'OpenSSH is required'; exit 1; }
[ -f "$ROOT/etc/passwd" ] && [ ! -L "$ROOT/etc/passwd" ] || exit 1
[ "$(awk -F: '$1=="root" && $3==0 {n++} END {print n+0}' "$ROOT/etc/passwd")" = 1 ] || exit 1
if [ "$(awk -F: '$1=="root" {print $2}' "$ROOT/etc/passwd")" = x ]; then
    PASSWORD_FILE=$ROOT/etc/shadow
else
    PASSWORD_FILE=$ROOT/etc/passwd
fi
[ -f "$PASSWORD_FILE" ] && [ ! -L "$PASSWORD_FILE" ] || { echo 'invalid password file'; exit 1; }
[ "$(awk -F: '$1=="root" {n++} END {print n+0}' "$PASSWORD_FILE")" = 1 ] || exit 1
[ "$(checksum "$ROOT/tmp/file2.bin")" = '@LAUNCHER_MD5@' ] || { echo 'launcher checksum mismatch'; exit 1; }
[ "$(checksum "$ROOT/tmp/file3.bin")" = '@ARCHIVE_MD5@' ] || { echo 'archive checksum mismatch'; exit 1; }
clean_previous_staging || { echo 'could not clean up old staging directories'; exit 1; }
available=$(df -Pk "$ROOT/etc" | awk 'END {print $4}')
case "$available" in ''|*[!0-9]*) exit 1 ;; esac
[ "$available" -ge @NEEDED_KIB@ ] || { echo 'insufficient storage'; exit 1; }

mkdir "$STAGE"
stage_created=1
mkdir "$STAGE/bundle" "$STAGE/ssh"
tar -xzf "$ROOT/tmp/file3.bin" -C "$STAGE/bundle"
cp "$ROOT/tmp/file2.bin" "$STAGE/bundle/bin/launch"
chmod 700 "$STAGE/bundle/bin/launch" "$STAGE/bundle/bin/socat"
chmod 600 "$STAGE/bundle/wpa.conf"
password_hash=@ROOT_PASSWORD_HASH@
case "$password_hash" in '$1$'*) ;; *) echo 'unsupported password hash'; exit 1 ;; esac
cp -p "$PASSWORD_FILE" "$STAGE/password-file"
password_before=$(checksum "$PASSWORD_FILE")
password_day=$(date +%s)
case "$password_day" in ''|*[!0-9]*) password_day=1 ;; *) password_day=$((password_day / 86400));; esac
[ "$password_day" -gt 0 ] || password_day=1
is_shadow=0
[ "$PASSWORD_FILE" != "$ROOT/etc/shadow" ] || is_shadow=1
awk -F: -v OFS=: -v hash="$password_hash" -v day="$password_day" -v shadow="$is_shadow" \
    '$1=="root" {$2=hash; if (shadow) $3=day} {print}' "$PASSWORD_FILE" > "$STAGE/password.text"
cat "$STAGE/password.text" > "$STAGE/password-file"
if [ "$PASSWORD_FILE" = "$ROOT/etc/shadow" ]; then chmod 600 "$STAGE/password-file"; else chmod 644 "$STAGE/password-file"; fi
for script in common.sh runtime.sh boot-wifi.sh usb-ncm-gadget.sh usb-console.sh; do
    sh -n "$STAGE/bundle/$script"
done
# Share the lock with USB reservations from versions installed before this upgrade.
mkdir "$STATE/usb-next-boot.lock" || { echo 'USB setup already active'; exit 1; }
usb_locked=1
remove_console_overlay
usb_status=$(stage_usb_startup "$STAGE")
if [ -f "$BASE/usb-mac" ] && [ ! -L "$BASE/usb-mac" ]; then
    cp -p "$BASE/usb-mac" "$STAGE/bundle/usb-mac"
elif [ "$usb_status" = persistent ] || [ "$usb_status" = already_persistent ]; then
    mac_suffix=$(hexdump -n 5 -v -e '5/1 ":%02x"' "$ROOT/dev/urandom")
    printf '%s\n' "$mac_suffix" | grep -Eq '^(:[a-f0-9]{2}){5}$' || { echo 'USB MAC generation failed'; exit 1; }
    printf '%s\n' "$mac_suffix" > "$STAGE/bundle/usb-mac"
fi
if [ -d "$SSH_DIR" ]; then cp -pR "$SSH_DIR/." "$STAGE/ssh/"; fi
touch "$STAGE/ssh/authorized_keys"
# Compare key type and base64 blob, including entries with authorized_keys options.
key_type=@SSH_KEY_TYPE@
key_blob=@SSH_KEY_BLOB@
if ! awk -v type="$key_type" -v blob="$key_blob" '
    /^[[:space:]]*#/ {next}
    { for (i=1;i<NF;i++) if ($i==type && $(i+1)==blob) found=1 }
    END {exit !found}
' "$STAGE/ssh/authorized_keys"; then
    # A leading newline also handles an existing last line without a newline.
    printf '\n%s %s\n' "$key_type" "$key_blob" >> "$STAGE/ssh/authorized_keys"
fi
chmod 700 "$STAGE/ssh"
chmod 600 "$STAGE/ssh/authorized_keys"

# Replace only our exact blocks. Preserve all vendor/custom startup commands.
cp -p "$HOOK" "$STAGE/hook"
hook_before=$(checksum "$HOOK")
awk '
    $0 == "# RM maintenance: boot-time default Wi-Fi only." {
        marker=$0
        if (getline > 0) {
            if ($0 == "/etc/rm-maint/bin/launch --wifi \"$$\" \"\"") next
            print marker; print; next
        }
        print marker; next
    }
    $0 == "# RMD Wi-Fi autoconnect: allow vendor initialization to finish first." {
        marker=$0
        if (getline > 0) {
            if ($0 == "( sleep 30; sh /etc/robomaster/bin/rmd-autowifi.sh ) </dev/null >/tmp/rmd-autowifi.log 2>&1 &") next
            print marker; print; next
        }
        print marker; next
    }
    {print}
' "$HOOK" > "$STAGE/hook.text"
printf '%s\n' '# RM maintenance: boot-time default Wi-Fi only.' \
    '/etc/rm-maint/bin/launch --wifi "$$" ""' >> "$STAGE/hook.text"
if ! cmp -s "$STAGE/hook.text" "$HOOK"; then
    cat "$STAGE/hook.text" > "$STAGE/hook"
    sh -n "$STAGE/hook"
    hook_changed=1
else
    hook_changed=0
fi

mkdir -p "$BACKUPS"
chmod 700 "$BACKUPS"
BACKUP=$(mktemp -d "$BACKUPS/@BUILD_ID@.$$.XXXXXX")
cp -p "$HOOK" "$BACKUP/rm_delay_init.sh"
cp -p "$PASSWORD_FILE" "$BACKUP/password-file"
if [ -f "$STAGE/usb-startup" ]; then
    cmp -s "$STAGE/usb-startup.original" "$USB_STARTUP" &&
        cmp -s "$STAGE/usb-inittab.original" "$INITTAB" || { echo 'USB startup files changed during staging'; exit 1; }
    cp -p "$STAGE/usb-startup.original" "$BACKUP/rm_init.sh"
fi
if [ -f "$STAGE/usb-inittab" ]; then cp -p "$STAGE/usb-inittab.original" "$BACKUP/inittab"; fi
printf '%s\n' "$PASSWORD_FILE" > "$BACKUP/password-path"
[ "$(checksum "$HOOK")" = "$hook_before" ] || { echo 'startup script changed during staging'; exit 1; }
[ "$(checksum "$PASSWORD_FILE")" = "$password_before" ] || { echo 'password file changed during staging'; exit 1; }
result installing
if [ -d "$BASE" ]; then mv "$BASE" "$BACKUP/maintenance"; fi
base_installing=1
mv "$STAGE/bundle" "$BASE"
if [ -d "$SSH_DIR" ]; then mv "$SSH_DIR" "$BACKUP/ssh"; fi
ssh_installing=1
mv "$STAGE/ssh" "$SSH_DIR"
if [ "$hook_changed" = 1 ]; then
    hook_installed=1
    mv "$STAGE/hook" "$HOOK"
fi
password_installed=1
mv "$STAGE/password-file" "$PASSWORD_FILE"
if [ -f "$STAGE/usb-startup" ]; then
    usb_startup_installed=1
    mv "$STAGE/usb-startup" "$USB_STARTUP"
fi
if [ -f "$STAGE/usb-inittab" ]; then
    inittab_installed=1
    mv "$STAGE/usb-inittab" "$INITTAB"
fi
sync
# The detached child waits for this installer PID to disappear before exec.
"$BASE/bin/launch" "$$" "$ROOT"
committed=1
printf '%s\n' "$BACKUP" > "$STATE/backup.path"
prune_backups
printf '%s\n' "$usb_status" > "$STATE/usb-ncm.status"
result installed
echo 'maintenance installed; runtime results are in /tmp/rm-maint/'
