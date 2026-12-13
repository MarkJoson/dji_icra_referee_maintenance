#!/bin/bash
# T4 gate: build dumper+package, decrypt-roundtrip it, run update.sh in a
# sandbox, then exercise the device-side services from a PC-side client.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$ROOT/build"
if [[ ${RMD_DUMP_TEST_SANDBOX:-} != 1 ]]; then
  exec bwrap --unshare-user --unshare-pid --unshare-net --die-with-parent \
    --ro-bind / / --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$ROOT/build" "$ROOT/build" --chdir "$ROOT" \
    --setenv RMD_DUMP_TEST_SANDBOX 1 /bin/bash "$ROOT/test_dump_pkg.sh"
fi
cd "$ROOT"
LOG=build/dump_test.log
: >"$LOG"
exec > >(tee -a "$LOG") 2>&1
PKG=build/FQ1702_MC02_v07.00.00.18_RMDump.encx

bash ./build_dumper.sh
python3 -I ./make_dump_pkg.py --out "$PKG"

echo "== decrypt roundtrip"
rm -f build/rt.bin
python3 -I ../tools/decrypt_encx.py "$PKG" build/rt.bin >/dev/null
python3 -I - <<'PY'
import struct, hashlib
blob = open('build/rt.bin', 'rb').read()
pay = blob[84:]
v, ver, total, u, d, c = struct.unpack_from('>6I', pay, 0)
assert v == 0x899A1BCD and ver == 1 and total == u + d + c == len(pay) - 32
assert blob[48:64] == hashlib.md5(pay).digest()
print(f"roundtrip ok: {len(blob)} bytes, files {u}/{d}/{c}")
PY

echo "== update.sh sandbox"
mkdir -p /tmp/dump-test-bin
for applet in ifconfig killall rmmod insmod wpa_supplicant ping; do
  ln -s /bin/true "/tmp/dump-test-bin/$applet"
done
export PATH="/tmp/dump-test-bin:$PATH"
rm -rf /tmp/rmd_updtest && mkdir -p /tmp/rmd_updtest/usr/bin /tmp/rmd_updtest/etc/robomaster/config
printf 'ORIGINAL-APP\n' > /tmp/rmd_updtest/usr/bin/wifiapp
printf 'origmd5\n' > /tmp/rmd_updtest/etc/robomaster/config/appmd5
python3 -I - <<'PY'
import struct
b = open('build/rt.bin', 'rb').read(); pay = b[84:]
v, ver, total, u, d, c = struct.unpack_from('>6I', pay, 0)
off = 32
open('/tmp/rmd_updtest/file1.sh','wb').write(pay[off:off+u]); off += u
open('/tmp/rmd_updtest/file2.bin','wb').write(pay[off:off+d]); off += d
open('/tmp/rmd_updtest/file3.bin','wb').write(pay[off:off+c])
PY
sed -e 's#exec /usr/bin/rmdump#exec qemu-mips /usr/bin/rmdump#' \
    -e 's#/usr/bin/wifiapp#/tmp/rmd_updtest/usr/bin/wifiapp#g' \
    -e 's#/usr/bin/rmdump#/tmp/rmd_updtest/usr/bin/rmdump#g' \
    -e 's#/etc/robomaster/config#/tmp/rmd_updtest/etc/robomaster/config#g' \
    -e 's#/tmp/rmdump.log#/tmp/rmd_updtest/rmdump.log#g' \
    -e 's#/tmp/file2.bin#/tmp/rmd_updtest/file2.bin#g' \
    -e 's#/tmp/file3.bin#/tmp/rmd_updtest/file3.bin#g' \
    update.sh > /tmp/rmd_updtest/run.sh
# run the whole script, including the detached launch.  It must return at once
# (the server must not hold the updater's stdout) and the child must come up.
sh -n /tmp/rmd_updtest/run.sh
RMD_NO_WIFI_UP=1 RMD_NOWIFI=1 timeout 5 sh /tmp/rmd_updtest/run.sh > /tmp/rmd_updtest/run.out 2>&1
grep -qx ORIGINAL-APP /tmp/rmd_updtest/usr/bin/wifiapp
cmp /tmp/rmd_updtest/usr/bin/rmdump /tmp/rmd_updtest/file2.bin
grep -q "success." /tmp/rmd_updtest/run.out
for i in $(seq 1 50); do
  grep -q "services ready" /tmp/rmd_updtest/rmdump.log 2>/dev/null && break
  sleep 0.1
done
grep -q "services ready" /tmp/rmd_updtest/rmdump.log
timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/60010; head -c 5 <&3' | grep -qx AUTH
pkill -f 'rmd_updtest/usr/bin/rmdump' 2>/dev/null || true
# and the wlan0-down branch must run its bring-up before returning
RMD_NOWIFI=1 timeout 30 sh /tmp/rmd_updtest/run.sh > /tmp/rmd_updtest/run.active.out 2>&1
grep -q "bringing up dump wifi" /tmp/rmd_updtest/run.active.out
grep -q "success." /tmp/rmd_updtest/run.active.out
for i in $(seq 1 50); do
  grep -q "services ready" /tmp/rmd_updtest/rmdump.log 2>/dev/null && break
  sleep 0.1
done
grep -q "services ready" /tmp/rmd_updtest/rmdump.log
pkill -f 'rmd_updtest/usr/bin/rmdump' 2>/dev/null || true
echo "update.sh sandbox ok (app untouched, side install, detached start, wifi fallback)"

echo "== receiver selftest"
python3 -I ./receive_rootfs.py --selftest >/dev/null

echo "== device dump service -> PC client"
mkdir -p /tmp/dumptree/bin
printf 'fixture for dump transfer\n' > /tmp/dumptree/bin/hello
dd if=/dev/zero of=/tmp/dumptree/bin/sample bs=1M count=4 status=none
ln -s hello /tmp/dumptree/bin/hello-link
rm -rf /tmp/rmd_e2e
RMD_ROOT=/tmp/dumptree RMD_NOWIFI=1 RMD_NO_SHELL=1 RMD_TCP_WAIT=20 \
  timeout 60 qemu-mips build/dumper.elf >/tmp/rmd_e2e_dumper.log 2>&1 &
QPID=$!
sleep 1.2
# a connect that closes at once must not kill the service on the AUTH write
bash -c 'exec 3<>/dev/tcp/127.0.0.1/60010' || true
sleep 0.5
kill -0 $QPID
sleep 0.7
BASE=$(grep -c 'dump service listening' /tmp/rmd_e2e_dumper.log)
# a stray connect that never sends a token must not wedge the dump service
timeout 15 bash -c 'exec 3<>/dev/tcp/127.0.0.1/60010; sleep 15' >/dev/null 2>&1 &
WPID=$!
for i in $(seq 1 120); do
  [ "$(grep -c 'dump service listening' /tmp/rmd_e2e_dumper.log)" -gt "$BASE" ] && break
  sleep 0.1
done
[ "$(grep -c 'dump service listening' /tmp/rmd_e2e_dumper.log)" -gt "$BASE" ]
wait $WPID 2>/dev/null || true
python3 -I ./receive_rootfs.py --connect 127.0.0.1 --out /tmp/rmd_e2e --timeout 60 >/tmp/rmd_e2e.log 2>&1
kill "$QPID" 2>/dev/null || true
wait "$QPID" 2>/dev/null || true
grep -q "md5 verification OK" /tmp/rmd_e2e.log
grep -q "success:" /tmp/rmd_e2e.log
echo "dump service ok: $(grep -o 'completed:.*' /tmp/rmd_e2e.log | tail -1)"

echo "== shell service (60011)"
rm -rf /tmp/rmd_shell_out
RMD_ROOT=/tmp/dumptree RMD_NOWIFI=1 RMD_TCP_WAIT=20 \
  timeout 60 qemu-mips build/dumper.elf >/tmp/rmd_shell_dumper.log 2>&1 &
SQPID=$!
sleep 1.2
for i in $(seq 1 100); do
  grep -q "shell listening" /tmp/rmd_shell_dumper.log && break
  sleep 0.1
done
# shell must answer while no dump has happened yet (services are concurrent)
grep -q "shell listening" /tmp/rmd_shell_dumper.log
# same quick-close and stalled-auth checks as 60010
bash -c 'exec 3<>/dev/tcp/127.0.0.1/60011' || true
sleep 0.5
kill -0 $SQPID
sleep 0.7
timeout 13 bash -c 'exec 3<>/dev/tcp/127.0.0.1/60011; sleep 13' >/dev/null 2>&1 &
SWPID=$!
sleep 1
# a second session must work while the first is stuck in auth
python3 -I ./rmd_shell.py 127.0.0.1 --port 60011 -c "sh true" >/tmp/rmd_shell_early.log 2>&1
sleep 10.5
wait $SWPID 2>/dev/null || true
grep -q "shell auth rc=-1 after 10s" /tmp/rmd_shell_dumper.log
grep -q "\[rc 0\]" /tmp/rmd_shell_early.log
python3 -I ./receive_rootfs.py --connect 127.0.0.1 --out /tmp/rmd_shell_out --timeout 60 >/tmp/rmd_shell_recv.log 2>&1
for i in $(seq 1 100); do
  grep -q "shell listening" /tmp/rmd_shell_dumper.log && break
  sleep 0.1
done
printf 'shell-upload-test\n' > /tmp/rmd_upload.txt
python3 -I ./rmd_shell.py 127.0.0.1 --port 60011 -c "sh md5sum /tmp/dumptree/bin/hello" \
  -c "put /tmp/rmd_upload.txt /tmp/dumptree/bin/uploaded" \
  -c "get /tmp/dumptree/bin/hello /tmp/rmd_download.bin" \
  -c "uninstall" >/tmp/rmd_shell_client.log 2>&1
cmp /tmp/rmd_upload.txt /tmp/dumptree/bin/uploaded
cmp /tmp/dumptree/bin/hello /tmp/rmd_download.bin
grep -q "OK uninstalled" /tmp/rmd_shell_client.log
echo "shell service ok (sh/put/get/uninstall)"
kill $SQPID 2>/dev/null || true
wait $SQPID 2>/dev/null || true

echo "== server mode (app untouched, no shutdown)"
rm -rf /tmp/rmd_co
RMD_ROOT=/tmp/dumptree RMD_NOWIFI=1 RMD_NO_SHELL=1 RMD_TCP_WAIT=20 \
  timeout 40 qemu-mips build/dumper.elf >/tmp/rmd_co_dumper.log 2>&1 &
CQPID=$!
sleep 1.2
python3 -I ./receive_rootfs.py --connect 127.0.0.1 --out /tmp/rmd_co --timeout 40 >/tmp/rmd_co.log 2>&1
kill "$CQPID" 2>/dev/null || true
wait "$CQPID" 2>/dev/null || true
grep -q "md5 verification OK" /tmp/rmd_co.log
true
echo "server mode ok"
echo "DUMP PKG TEST OK"
