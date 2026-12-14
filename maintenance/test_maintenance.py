#!/usr/bin/env python3
"""Isolated tests: no device access and no host Wi-Fi commands.

Run after build_maintenance.sh. test_maintenance_network.py separately checks
real OpenSSH and QEMU-MIPS socat in a private namespace (no host listeners).
"""
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import warnings

SRC = Path(__file__).resolve().parent
BUILD = SRC / "build"
sys.path.insert(0, str(SRC.parent / "tools"))
from decrypt_encx import decrypt
from pack_encx import crc16

HOOK = '#!/bin/sh\nsleep 30\n/etc/ssh/sshd_init.sh &\n'
OLD_HOOK = ('# RMD Wi-Fi autoconnect: allow vendor initialization to finish first.\n'
            '( sleep 30; sh /etc/robomaster/bin/rmd-autowifi.sh ) </dev/null >/tmp/rmd-autowifi.log 2>&1 &\n')


def write(path, text, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


def executable(path, text):
    write(path, '#!/bin/sh\n' + text, 0o700)


def stop_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    proc.wait(timeout=5)


def wait_until(predicate, timeout=4):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.01)
    raise AssertionError(f'Timed out waiting for {predicate}')


class MaintenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = tempfile.TemporaryDirectory(prefix='rm-maint-tests-')
        cls.native_launcher = Path(cls.shared.name) / 'launch'
        subprocess.run(['gcc', '-std=gnu99', '-Wall', '-Wextra', '-Werror',
                        str(SRC / 'launch.c'), '-o', str(cls.native_launcher)], check=True)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', ResourceWarning)  # Existing shared decryptor's open().read().
            cls.decoded, cls.header = decrypt(str(BUILD / 'FQ1702_MC02_v07.00.00.19_Maintenance.encx'))

    @classmethod
    def tearDownClass(cls):
        cls.shared.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='rm-maint-case-')
        self.root = Path(self.temp.name)
        self.state = self.root / 'tmp/rm-maint'
        self.base = self.root / 'etc/rm-maint'
        self.stubs = self.root / 'stubs'
        self.stubs.mkdir()
        self.env = os.environ.copy()
        self.env['RM_MAINT_ROOT'] = str(self.root)
        self.env['PATH'] = str(self.stubs) + ':/usr/bin:/bin'
        self.env.pop('RMD_WIFI_UP', None)
        self.processes = []

    def tearDown(self):
        for proc in self.processes:
            stop_group(proc)
        self.temp.cleanup()

    def run_script(self, script, timeout=8):
        proc = subprocess.Popen(['/bin/sh', str(script)], env=self.env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        self.processes.append(proc)
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out.decode(), err.decode()

    def install_fixture(self):
        for path in ('root/.ssh', 'etc/robomaster/bin', 'etc/ssh', 'usr/sbin', 'tmp'):
            (self.root / path).mkdir(parents=True, exist_ok=True)
        write(self.root / 'root/.ssh/authorized_keys', '# existing entry without newline')
        write(self.root / 'root/.ssh/keep', 'do not change')
        write(self.root / 'etc/passwd', 'root:x:0:0:root:/root:/bin/ash\nother:x:99:99::/:/bin/false\n')
        write(self.root / 'etc/shadow', 'root:OLD_HASH:0:0:99999:7:::\nother:KEEP:19000:0:99999:7:::\n')
        write(self.root / 'etc/robomaster/bin/rm_delay_init.sh', HOOK + OLD_HOOK, 0o775)
        write(self.root / 'usr/bin/wifiapp', 'original application')
        write(self.root / 'etc/robomaster/config/appmd5', 'original checksum')
        write(self.root / 'etc/robomaster/config/param.dat', 'original params')
        executable(self.root / 'usr/sbin/sshd', 'exit 0\n')
        executable(self.stubs / 'sync', 'exit 0\n')
        # Replace only the launcher with a test recorder, then update its digest.
        launcher = b'#!/bin/sh\nprintf "%s\\n" "$*" >> "$RM_MAINT_ROOT/tmp/launch.calls"\n'
        (self.root / 'tmp/file2.bin').write_bytes(launcher)
        (self.root / 'tmp/file2.bin').chmod(0o700)
        shutil.copyfile(BUILD / 'payload.tar.gz', self.root / 'tmp/file3.bin')
        script = (BUILD / 'update.sh').read_text().replace(
            hashlib.md5((BUILD / 'bin/launch').read_bytes()).hexdigest(), hashlib.md5(launcher).hexdigest())
        write(self.root / 'tmp/file1.bin', script)
        return self.root / 'tmp/file1.bin'

    def usb_boot_fixture(self, dual=False):
        startup = self.root / 'etc/robomaster/bin/rm_init.sh'
        inittab = self.root / 'etc/inittab'
        factory = '    insmod /lib/modules/3.10.49/g_serial.ko vid=65520 pid=8\n'
        if dual:
            factory = ('    if ! sh /etc/robomaster/bin/mc02-usb-gadget.sh > /tmp/mc02-usb-gadget.log 2>&1; then\n'
                       f'    {factory}    fi\n')
        write(startup, '#!/bin/sh\n' + factory, 0o775)
        write(inittab, '::sysinit:/etc/init.d/rcS\n' + ('ttyGS1::askfirst:/bin/ash -i\n' if dual else ''))
        executable(self.stubs / 'uname', 'echo 3.10.49\n')
        executable(self.stubs / 'hexdump', 'exec busybox hexdump "$@"\n')
        executable(self.stubs / 'insmod', 'echo legacy >> "$RM_MAINT_ROOT/tmp/usb.calls"\n')
        write(self.root / 'dev/urandom', 'abcde')
        return startup, inittab

    def reserve_legacy_usb_boot(self, startup, inittab):
        backup = self.root / 'etc/rm-maint-backups/usb.a1B2c3'
        backup.mkdir(parents=True)
        for path in (startup, inittab):
            shutil.copyfile(path, backup / path.name)
        startup_sum = hashlib.md5(startup.read_bytes()).hexdigest()
        inittab_sum = hashlib.md5(inittab.read_bytes()).hexdigest()
        write(startup, '#!/bin/sh\n# RM maintenance: one-shot USB NCM.\n'
              f'snapshot={backup.name}\nstartup_sum={startup_sum}\ninittab_sum={inittab_sum}\n', 0o775)
        write(inittab, '::sysinit:/etc/init.d/rcS\n')
        return backup

    def test_package_layout_and_roundtrip(self):
        manifest = json.loads((BUILD / 'manifest.json').read_text())
        self.assertEqual(manifest['file'], 'FQ1702_MC02_v07.00.00.19_Maintenance.encx')
        self.assertEqual(manifest['app_version'], '7.0.0.19')
        self.assertEqual(self.header['app_version'], '7.0.0.19')
        self.assertEqual(self.header['crc16'], crc16(self.decoded[:82]))
        payload = self.decoded[84:]
        magic, version, size, a, b, c, z1, z2 = struct.unpack_from('>8I', payload)
        self.assertEqual((magic, version, z1, z2), (0x899A1BCD, 1, 0, 0))
        self.assertEqual(size, a + b + c)
        self.assertEqual(len(payload), 32 + size)
        self.assertEqual(payload[32:32+a], (BUILD / 'update.sh').read_bytes())
        self.assertEqual(payload[32+a:32+a+b], (BUILD / 'bin/launch').read_bytes())
        self.assertEqual(payload[32+a+b:], (BUILD / 'payload.tar.gz').read_bytes())
        with tarfile.open(fileobj=io.BytesIO(payload[32+a+b:]), mode='r:gz') as tf:
            self.assertEqual(set(tf.getnames()), {
                'bin', 'bin/socat', 'bin/wifiapp_v2', 'wpa.conf', 'runtime.sh',
                'common.sh', 'boot-wifi.sh',
                'bin/u_ether.ko', 'bin/usb_f_ncm.ko',
                'usb-ncm-gadget.sh', 'usb-udhcpd.conf', 'usb-console.sh',
            })
            for module in ('u_ether.ko', 'usb_f_ncm.ko'):
                data = tf.extractfile(f'bin/{module}').read()
                self.assertEqual(data, (BUILD / 'bin' / module).read_bytes())
                self.assertEqual(data[:6], b'\x7fELF\x01\x02')
                self.assertEqual(struct.unpack_from('>HH', data, 16), (1, 8))
            wifiapp = tf.extractfile('bin/wifiapp_v2').read()
            self.assertEqual(wifiapp, (BUILD / 'bin/wifiapp_v2').read_bytes())
            self.assertEqual(wifiapp[:6], b'\x7fELF\x01\x02')
            self.assertEqual(struct.unpack_from('>HH', wifiapp, 16), (2, 8))
            self.assertNotIn(b'12345678', tf.extractfile('wpa.conf').read())
            gadget = tf.extractfile('usb-ncm-gadget.sh').read()
            self.assertIn(b'ip addr flush dev "$ifname"', gadget)
            self.assertIn(b'ip addr add 192.168.77.1/30 dev "$ifname"', gadget)
            self.assertNotIn(b'ip addr replace', gadget)
            self.assertNotIn(b'[:space:]', tf.extractfile('boot-wifi.sh').read())

    def test_install_leaves_unverified_old_usb_reservation_intact(self):
        script = self.install_fixture()
        startup, inittab = self.usb_boot_fixture(dual=True)
        backup = self.reserve_legacy_usb_boot(startup, inittab)
        write(backup / 'rm_init.sh', '# modified since the original reservation\n')
        inittab_before = inittab.read_bytes()
        startup_before = startup.read_bytes()

        self.assertEqual(self.run_script(script)[0], 0)
        self.assertEqual((self.state / 'usb-ncm.status').read_text().strip(), 'skipped_one_shot')
        self.assertEqual(startup.read_bytes(), startup_before)
        self.assertEqual(inittab.read_bytes(), inittab_before)

    def test_install_persists_ncm_across_boots_and_preserves_mac(self):
        script = self.install_fixture()
        startup, inittab = self.usb_boot_fixture()
        startup_before = startup.read_bytes()
        inittab_before = inittab.read_bytes()
        self.assertEqual(self.run_script(script)[0], 0)
        self.assertEqual((self.state / 'usb-ncm.status').read_text().strip(), 'persistent')
        backup = Path((self.state / 'backup.path').read_text().strip())
        self.assertEqual((backup / 'rm_init.sh').read_bytes(), startup_before)
        self.assertEqual(inittab.read_bytes(), inittab_before)
        installed_startup = startup.read_bytes()
        mac = self.base / 'usb-mac'
        self.assertEqual(mac.read_text().strip(), ':61:62:63:64:65')
        write(self.root / 'dev/urandom', 'vwxyz')
        self.assertEqual(self.run_script(script)[0], 0)
        self.assertEqual((self.state / 'usb-ncm.status').read_text().strip(), 'already_persistent')
        self.assertEqual(mac.read_text().strip(), ':61:62:63:64:65')
        executable(self.base / 'usb-ncm-gadget.sh', 'echo ncm >> "$RM_MAINT_ROOT/tmp/usb.calls"\n')
        for _ in range(2):
            shutil.rmtree(self.state)
            self.assertEqual(self.run_script(startup)[0], 0)
            self.assertTrue((self.state / 'usb-gadget.log').exists())
            self.assertEqual(startup.read_bytes(), installed_startup)
        executable(self.base / 'usb-ncm-gadget.sh', 'exit 1\n')
        self.assertEqual(self.run_script(startup)[0], 0)
        self.assertEqual((self.root / 'tmp/usb.calls').read_text().splitlines(), ['ncm', 'ncm', 'legacy'])

    def test_install_migrates_pending_one_shot_on_dual_acm(self):
        script = self.install_fixture()
        startup, inittab = self.usb_boot_fixture(dual=True)
        self.reserve_legacy_usb_boot(startup, inittab)
        old_tools = ('usb-next-boot.sh', 'usb-startup.awk', 'wifi.sh', 'ssh-host-keys.sh')
        for name in old_tools:
            write(self.base / name, '# previously installed\n')

        self.assertEqual(self.run_script(script)[0], 0)
        self.assertEqual((self.state / 'usb-ncm.status').read_text().strip(), 'persistent')
        self.assertIn('# RM maintenance: persistent USB NCM.', startup.read_text())
        self.assertIn('! sh /etc/robomaster/bin/mc02-usb-gadget.sh', startup.read_text())
        self.assertIn('::once:/bin/sh /etc/rm-maint/usb-console.sh --if-dual', inittab.read_text())
        for name in old_tools:
            self.assertFalse((self.base / name).exists())

    def test_reinstall_keeps_stock_usb_restore_files(self):
        script = self.install_fixture()
        startup, inittab = self.usb_boot_fixture(dual=True)
        original = (startup.read_bytes(), inittab.read_bytes())
        self.assertEqual(self.run_script(script)[0], 0)
        first = Path((self.state / 'backup.path').read_text().strip())
        self.assertEqual(self.run_script(script)[0], 0)
        latest = Path((self.state / 'backup.path').read_text().strip())
        self.assertNotEqual(first, latest)
        self.assertTrue(latest.is_dir())
        self.assertEqual((first / 'rm_init.sh').read_bytes(), original[0])
        self.assertEqual((first / 'inittab').read_bytes(), original[1])

    def test_install_migrates_existing_usb_ncm(self):
        script = self.install_fixture()
        startup, inittab = self.usb_boot_fixture(dual=True)
        old = '/etc/robomaster/bin/mc02-usb-ncm/gadget.sh'
        write(startup, startup.read_text().replace('/etc/robomaster/bin/mc02-usb-gadget.sh', old), 0o775)
        self.assertEqual(self.run_script(script)[0], 0)
        self.assertEqual((self.state / 'usb-ncm.status').read_text().strip(), 'persistent')
        self.assertIn('/etc/rm-maint/usb-ncm-gadget.sh', startup.read_text())
        self.assertNotIn(old, startup.read_text())
        self.assertIn('/etc/rm-maint/usb-console.sh --if-dual', inittab.read_text())
        self.assertTrue((self.base / 'usb-mac').exists())

    def test_install_preserves_unrecognized_usb_setup(self):
        script = self.install_fixture()
        startup, inittab = self.usb_boot_fixture(dual=True)
        content = startup.read_text().replace('mc02-usb-gadget.sh', 'custom-usb-gadget.sh')
        write(startup, content, 0o775)
        inittab_before = inittab.read_bytes()
        self.assertEqual(self.run_script(script)[0], 0)
        self.assertEqual((self.state / 'usb-ncm.status').read_text().strip(), 'skipped_startup')
        self.assertEqual(startup.read_text(), content)
        self.assertEqual(inittab.read_bytes(), inittab_before)
        self.assertFalse((self.base / 'usb-mac').exists())

    def test_install_idempotence_permissions_and_vendor_preservation(self):
        script = self.install_fixture()
        before = {str(p): p.read_bytes() for p in (self.root / 'usr/bin/wifiapp',
                  self.root / 'etc/robomaster/config/appmd5', self.root / 'etc/robomaster/config/param.dat')}
        rc, _, err = self.run_script(script)
        self.assertEqual(rc, 0, err)
        keys = (self.root / 'root/.ssh/authorized_keys').read_bytes()
        self.assertTrue(keys.startswith(b'# existing entry without newline\n'))
        self.assertEqual((self.root / 'root/.ssh').stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.root / 'root/.ssh/authorized_keys').stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.base / 'wpa.conf').stat().st_mode & 0o777, 0o600)
        rebuilt = self.base / 'bin/wifiapp_v2'
        self.assertEqual(rebuilt.read_bytes(), (BUILD / 'bin/wifiapp_v2').read_bytes())
        self.assertEqual(rebuilt.stat().st_mode & 0o777, 0o700)
        new_shadow = (self.root / 'etc/shadow').read_text()
        self.assertIn('other:KEEP:19000:0:99999:7:::', new_shadow)
        self.assertTrue(new_shadow.startswith('root:$1$'))
        self.assertGreater(int(new_shadow.splitlines()[0].split(':')[2]), 0)
        self.assertEqual((self.root / 'etc/shadow').stat().st_mode & 0o777, 0o600)
        hook = (self.root / 'etc/robomaster/bin/rm_delay_init.sh').read_bytes()
        self.assertNotIn(b'rmd-autowifi.sh', hook)
        self.assertEqual(hook.count(b'/etc/rm-maint/bin/launch --wifi'), 1)
        self.assertIn(b'/etc/ssh/sshd_init.sh &', hook)
        rc, _, err = self.run_script(script)
        self.assertEqual(rc, 0, err)
        self.assertEqual((self.root / 'root/.ssh/authorized_keys').read_bytes(), keys)
        self.assertEqual((self.root / 'etc/robomaster/bin/rm_delay_init.sh').read_bytes(), hook)
        for name, content in before.items(): self.assertEqual(Path(name).read_bytes(), content)

    def test_password_rollback_when_launcher_fails(self):
        script = self.install_fixture()
        startup, inittab = self.usb_boot_fixture(dual=True)
        startup_before = startup.read_bytes()
        inittab_before = inittab.read_bytes()
        original = (self.root / 'etc/shadow').read_bytes()
        old_launcher = (self.root / 'tmp/file2.bin').read_bytes()
        bad_launcher = b'#!/bin/sh\nexit 1\n'
        (self.root / 'tmp/file2.bin').write_bytes(bad_launcher)
        script.write_text(script.read_text().replace(hashlib.md5(old_launcher).hexdigest(), hashlib.md5(bad_launcher).hexdigest()))
        self.assertNotEqual(self.run_script(script)[0], 0)
        self.assertEqual((self.root / 'etc/shadow').read_bytes(), original)
        self.assertEqual(startup.read_bytes(), startup_before)
        self.assertEqual(inittab.read_bytes(), inittab_before)
        self.assertEqual((self.state / 'install.status').read_text().strip(), 'failed_rolled_back')

    def test_password_without_shadow(self):
        script = self.install_fixture()
        write(self.root / 'etc/passwd', 'root:OLD_HASH:0:0:root:/root:/bin/ash\nother:x:99:99::/:/bin/false\n')
        (self.root / 'etc/shadow').unlink()
        self.assertEqual(self.run_script(script)[0], 0)
        passwd = (self.root / 'etc/passwd').read_text()
        self.assertTrue(passwd.startswith('root:$1$'))
        self.assertIn('other:x:99:99::/:/bin/false', passwd)

    def test_existing_key_with_options_is_not_duplicated(self):
        script = self.install_fixture()
        authorized_keys = self.root / 'root/.ssh/authorized_keys'
        self.assertEqual(self.run_script(script)[0], 0)
        key = authorized_keys.read_text().splitlines()[-1]
        self.assertTrue(key.startswith(('ssh-', 'ecdsa-sha2-')))
        existing = 'no-port-forwarding ' + key + ' keep-comment\n'
        write(authorized_keys, existing)
        self.assertEqual(self.run_script(script)[0], 0)
        self.assertEqual(authorized_keys.read_text(), existing)

    def test_unknown_hook_block_preserved(self):
        script = self.install_fixture()
        original = HOOK + OLD_HOOK.replace('sleep 30;', 'sleep 90;')
        write(self.root / 'etc/robomaster/bin/rm_delay_init.sh', original)
        self.assertEqual(self.run_script(script)[0], 0)
        self.assertTrue((self.root / 'etc/robomaster/bin/rm_delay_init.sh').read_text().startswith(original))

    def test_checksum_failure_changes_nothing(self):
        script = self.install_fixture()
        original = (self.root / 'root/.ssh/authorized_keys').read_bytes()
        stale = self.root / 'etc/.rm-maint-stage.9000001/unfinished'
        write(stale, 'still present until a valid package starts staging')
        (self.root / 'tmp/file3.bin').write_bytes(b'bad')
        self.assertNotEqual(self.run_script(script)[0], 0)
        self.assertEqual((self.root / 'root/.ssh/authorized_keys').read_bytes(), original)
        self.assertFalse(self.base.exists())
        self.assertTrue(stale.is_file())
        self.assertFalse((self.root / 'tmp/launch.calls').exists())

    def test_reinstall_cleans_stale_staging_before_checking_space(self):
        script = self.install_fixture()
        stale = self.root / 'etc/.rm-maint-stage.9000001'
        unmanaged = self.root / 'etc/.rm-maint-stage.manual.9000002'
        link = self.root / 'etc/.rm-maint-stage.9000003'
        earlier_backup = self.root / 'etc/rm-maint-backups/earlier/keep'
        write(stale / 'bundle/unfinished', 'interrupted installation')
        write(unmanaged / 'keep', 'manual directory')
        link.symlink_to(unmanaged)
        write(earlier_backup, 'previous backup')
        write(self.base / 'old-only', 'previous installed bundle')
        executable(self.stubs / 'df',
                   '[ ! -e "$RM_MAINT_ROOT/etc/.rm-maint-stage.9000001" ] || exit 1\n'
                   'exec /bin/df "$@"\n')

        self.assertEqual(self.run_script(script)[0], 0)
        self.assertFalse(stale.exists())
        self.assertEqual((unmanaged / 'keep').read_text(), 'manual directory')
        self.assertTrue(link.is_symlink())
        self.assertFalse(earlier_backup.exists())
        self.assertFalse((self.base / 'old-only').exists())
        backup = Path((self.state / 'backup.path').read_text().strip())
        self.assertEqual((backup / 'maintenance/old-only').read_text(), 'previous installed bundle')

    def test_mid_install_failure_restores_all_targets(self):
        script = self.install_fixture()
        write(self.base / 'old', 'previous release')
        original_hook = (self.root / 'etc/robomaster/bin/rm_delay_init.sh').read_bytes()
        original_keys = (self.root / 'root/.ssh/authorized_keys').read_bytes()
        # Fail exactly the final hook rename, after bundle and keys were replaced.
        executable(self.stubs / 'mv', 'case "$1" in */.rm-maint-stage.*/hook) exit 1;; esac\nexec /bin/mv "$@"\n')
        self.assertNotEqual(self.run_script(script)[0], 0)
        self.assertEqual((self.base / 'old').read_text(), 'previous release')
        self.assertEqual((self.root / 'root/.ssh/authorized_keys').read_bytes(), original_keys)
        self.assertEqual((self.root / 'etc/robomaster/bin/rm_delay_init.sh').read_bytes(), original_hook)
        self.assertEqual((self.state / 'install.status').read_text().strip(), 'failed_rolled_back')
        self.assertFalse((self.state / 'install.lock').exists())
        self.assertEqual(list((self.root / 'etc/rm-maint-backups').iterdir()), [])

    def test_interrupt_after_rename_restores_maintenance_and_keys(self):
        script = self.install_fixture()
        write(self.base / 'old', 'previous release')
        original_keys = (self.root / 'root/.ssh/authorized_keys').read_bytes()
        executable(self.stubs / 'mv', '''
/bin/mv "$@" || exit "$?"
case "$1:$2" in
    */.rm-maint-stage.*/"$RM_TEST_INTERRUPT_MOVE":*|*:*rm-maint-backups/*/"$RM_TEST_INTERRUPT_MOVE")
        kill -TERM "$PPID" ;;
esac
''')
        for step in ('maintenance', 'ssh', 'bundle'):
            with self.subTest(step=step):
                self.env['RM_TEST_INTERRUPT_MOVE'] = step
                self.assertNotEqual(self.run_script(script)[0], 0)
                self.assertEqual((self.base / 'old').read_text(), 'previous release')
                self.assertEqual((self.root / 'root/.ssh/authorized_keys').read_bytes(), original_keys)
                self.assertEqual((self.state / 'install.status').read_text().strip(), 'failed_rolled_back')
                self.assertFalse((self.state / 'install.lock').exists())

    def runtime_fixture(self, target_launcher=False):
        (self.base / 'bin').mkdir(parents=True)
        if target_launcher:
            shutil.copy2(BUILD / 'bin/launch', self.base / 'bin/launch.mips')
            executable(self.base / 'bin/launch', '''
exec qemu-mips "$RM_MAINT_ROOT/etc/rm-maint/bin/launch.mips" "$@"
''')
        else:
            shutil.copy2(self.native_launcher, self.base / 'bin/launch')
        for name in ('common.sh', 'runtime.sh'):
            shutil.copyfile(SRC / name, self.base / name)
        write(self.base / 'boot-wifi.sh', 'exit 0\n')
        write(self.root / 'proc/net/tcp', '0: 00000000:0016 00000000:0000 0A\n')
        return self.base / 'runtime.sh'

    def test_runtime_leaves_lock_alone_during_owner_handoff(self):
        script = self.runtime_fixture()
        lock = self.state / 'runtime.lock'
        lock.mkdir(parents=True)
        self.env['RM_TEST_OWNER'] = str(os.getpid())
        executable(self.stubs / 'sleep', '''
printf '%s\n' "$RM_TEST_OWNER" > "$RM_MAINT_ROOT/tmp/rm-maint/runtime.lock/owner.pid"
''')
        self.assertEqual(self.run_script(script)[0], 0)
        self.assertTrue(lock.is_dir())
        self.assertFalse((self.state / 'runtime.status').exists())

    def test_runtime_recovers_lock_after_owner_is_killed(self):
        script = self.runtime_fixture(target_launcher=True)
        lock = self.state / 'runtime.lock'
        marker = self.root / 'runtime-paused'
        executable(self.stubs / 'ip', '''
if [ ! -e "$RM_MAINT_ROOT/runtime-paused" ]; then
    touch "$RM_MAINT_ROOT/runtime-paused"
    exec /bin/sleep 30
fi
''')
        owner = subprocess.Popen(['/bin/sh', str(script)], env=self.env, start_new_session=True)
        self.processes.append(owner)
        deadline = time.monotonic() + 3
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(marker.exists())
        pid_file = lock / 'pid'
        self.assertEqual(int(pid_file.read_text().split()[0]), owner.pid)
        self.assertEqual(self.run_script(script)[0], 0)
        self.assertFalse((self.state / 'runtime.status').exists())
        owner.kill()
        self.assertEqual(owner.wait(timeout=3), -signal.SIGKILL)
        self.assertTrue(lock.is_dir())
        self.assertEqual(self.run_script(script)[0], 0)
        self.assertEqual((self.state / 'runtime.status').read_text().strip(), 'finished')
        self.assertFalse(lock.exists())

    def switch_fixture(self, gpio=True):
        self.state.parent.mkdir(exist_ok=True)
        self.gpio = self.root / 'sys/class/gpio/gpio14/value'
        if gpio:
            write(self.gpio, '1\n')
        self.stock = self.root / 'usr/bin/wifiapp'
        self.v2 = self.base / 'bin/wifiapp_v2'
        self.daemon = self.root / 'usr/bin/rm_deamon'
        for path in (self.stock, self.v2, self.daemon):
            executable(path, '''
printf '%s\n' "$$" >> "$RM_MAINT_ROOT/${0##*/}.starts"
echo "started ${0##*/}"
echo "stderr ${0##*/}" >&2
trap 'exit 0' TERM INT
while :; do sleep 0.05; done
''')
        self.switch = [str(self.native_launcher), '--watch-switch', str(self.root)]

    def start_switch_process(self, args):
        proc = subprocess.Popen(args, env=self.env, start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        self.processes.append(proc)
        return proc

    def start_watcher(self):
        proc = self.start_switch_process(self.switch)
        lock = self.state / 'app-switch.lock'

        def locked():
            if not lock.exists():
                return False
            with lock.open('r+') as handle:
                try:
                    fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return True
            return False

        wait_until(locked)
        time.sleep(0.1)
        return proc

    def send_clicks(self, count=5, press=0.085, gap=0.085):
        with self.gpio.open('r+b', buffering=0) as gpio:
            for _ in range(count):
                os.pwrite(gpio.fileno(), b'0', 0)
                time.sleep(press)
                os.pwrite(gpio.fileno(), b'1', 0)
                time.sleep(gap)

    def app_starts(self, path):
        history = self.root / (path.name + '.starts')
        return [int(pid) for pid in history.read_text().split()] if history.exists() else []

    def test_app_switch_round_trip_and_single_instance(self):
        self.switch_fixture()
        stock = self.start_switch_process([self.stock])
        wait_until(lambda: self.app_starts(self.stock))
        watcher = self.start_watcher()
        duplicate = subprocess.run(self.switch, env=self.env, timeout=1)
        self.assertEqual(duplicate.returncode, 0)
        self.assertIsNone(stock.poll())

        watcher.send_signal(signal.SIGHUP)
        watcher.send_signal(signal.SIGPIPE)
        self.send_clicks()
        v2 = wait_until(lambda: self.app_starts(self.v2))[0]
        self.assertEqual(stock.wait(timeout=2), 0)
        log = self.state / 'wifiapp_v2.log'
        wait_until(lambda: 'stderr wifiapp_v2' in log.read_text())
        self.assertIn('started wifiapp_v2', log.read_text())
        self.assertIn('stderr wifiapp_v2', log.read_text())
        self.send_clicks()
        self.assertEqual(self.app_starts(self.stock), [stock.pid])
        self.assertEqual(self.app_starts(self.v2), [v2])

        time.sleep(0.8)
        self.send_clicks()
        stock_pids = wait_until(lambda: pids if len(pids := self.app_starts(self.stock)) == 2 else [])
        self.assertNotEqual(stock_pids[-1], stock.pid)
        self.assertFalse(Path(f'/proc/{v2}').exists())
        watcher.terminate()
        self.assertEqual(watcher.wait(timeout=2), 0)
        self.assertTrue(Path(f'/proc/{stock_pids[-1]}').exists())

    def test_app_switch_reopens_gpio_when_apps_reexport_it(self):
        self.switch_fixture()
        self.env['RM_TEST_GPIO'] = str(self.gpio)
        self.stock.write_text(self.stock.read_text().replace(
            "trap 'exit 0' TERM INT", """trap 'rm "$RM_TEST_GPIO"; exit 0' TERM INT""",
        ))
        self.v2.write_text(self.v2.read_text().replace(
            '#!/bin/sh\n', '#!/bin/sh\nprintf "1\\n" > "$RM_TEST_GPIO"\n', 1,
        ))
        stock = self.start_switch_process([self.stock])
        wait_until(lambda: self.app_starts(self.stock))
        self.start_watcher()

        # Unlike sysfs, a regular file can still return its last value
        # after unlink. Keep it readable to exercise the forced reopen.
        with self.gpio.open('rb') as original_gpio:
            self.send_clicks()
            wait_until(lambda: self.app_starts(self.v2))
            self.assertEqual(stock.wait(timeout=2), 0)
            self.assertNotEqual(self.gpio.stat().st_ino, os.fstat(original_gpio.fileno()).st_ino)
            self.assertEqual(original_gpio.read(), b'1\n')
            time.sleep(1.55)
            self.send_clicks()
            wait_until(lambda: len(self.app_starts(self.stock)) == 2)

    def test_app_switch_reopens_gpio_after_eof(self):
        self.switch_fixture()
        self.start_watcher()
        # EOF on the old descriptor simulates reading an unexported GPIO.
        os.truncate(self.gpio, 0)
        self.gpio.unlink()
        write(self.gpio, '1\n')
        time.sleep(0.65)
        self.send_clicks()
        wait_until(lambda: self.app_starts(self.v2))

    def test_app_switch_rejects_long_press_and_slow_clicks(self):
        self.switch_fixture()
        stock = self.start_switch_process([self.stock])
        self.start_watcher()
        self.send_clicks(count=4)
        self.send_clicks(count=1, press=0.65)
        self.assertEqual(self.app_starts(self.v2), [])
        self.send_clicks(gap=0.65)
        self.assertEqual(self.app_starts(self.v2), [])
        # Every release is within 600 ms of the previous one, but the
        # series takes over 2.5 s from the first press to the final release.
        self.send_clicks(count=1, press=0.43, gap=0.45)
        self.send_clicks(count=4, press=0.09, gap=0.48)
        self.assertEqual(self.app_starts(self.v2), [])
        self.assertIsNone(stock.poll())

    def test_app_switch_recovers_after_gpio_export_and_app_exit(self):
        self.switch_fixture(gpio=False)
        self.switch[:1] = ['qemu-mips', str(BUILD / 'bin/launch')]
        self.gpio = self.root / 'gpio14-exported'
        self.env['RM_MAINT_GPIO_BACK'] = str(self.gpio)
        self.v2.write_text(self.v2.read_text().replace(
            "trap 'exit 0' TERM INT",
            """printf '1\\n' > "$RM_MAINT_GPIO_BACK"
trap 'rm "$RM_MAINT_GPIO_BACK"; exit 0' TERM INT""",
        ))
        watcher = self.start_watcher()
        write(self.gpio, '1\n')
        time.sleep(0.6)
        self.send_clicks()
        first = wait_until(lambda: self.app_starts(self.v2))[0]
        os.kill(first, signal.SIGTERM)
        v2_pids = wait_until(lambda: pids if len(pids := self.app_starts(self.v2)) == 2 else [])
        self.assertNotEqual(v2_pids[1], first)
        self.assertFalse(Path(f'/proc/{first}').exists())

        def watching_reexported_gpio():
            for fd in Path(f'/proc/{watcher.pid}/fd').iterdir():
                try:
                    if fd.samefile(self.gpio):
                        return True
                except FileNotFoundError:
                    continue
            return False

        wait_until(watching_reexported_gpio)
        stray = self.start_switch_process([self.stock])
        self.assertEqual(stray.wait(timeout=3), 0)
        watcher.send_signal(signal.SIGINT)
        self.assertEqual(watcher.wait(timeout=2), 0)
        self.assertTrue(Path(f'/proc/{v2_pids[1]}').exists())

    def test_app_switch_adopts_v2_and_leaves_vendor_supervisor_running(self):
        self.switch_fixture()
        daemon = self.start_switch_process([self.daemon])
        v2 = self.start_switch_process([self.v2])
        wait_until(lambda: self.app_starts(self.daemon) and self.app_starts(self.v2))
        self.start_watcher()
        self.assertEqual(self.app_starts(self.v2), [v2.pid])
        self.send_clicks()
        self.assertEqual(v2.wait(timeout=2), 0)
        self.assertIsNone(daemon.poll())
        self.assertEqual(self.app_starts(self.stock), [])

    def test_boot_wifi_starts_switch_watcher_in_api_mode(self):
        self.switch_fixture()
        shutil.copyfile(SRC / 'common.sh', self.base / 'common.sh')
        shutil.copyfile(SRC / 'boot-wifi.sh', self.base / 'boot-wifi.sh')
        executable(self.base / 'bin/launch', '''
printf '%s\n' "$*" > "$RM_MAINT_ROOT/app-watch.args"
''')
        self.assertEqual(self.run_script(self.base / 'boot-wifi.sh')[0], 0)
        marker = self.root / 'app-watch.args'
        wait_until(marker.exists)
        self.assertEqual(marker.read_text().strip(), f'--watch-switch {self.root}')
        self.assertEqual((self.state / 'wifi.status').read_text().strip(), 'skipped_api_mode_enabled')

    def test_runtime_starts_switch_watcher_with_exported_gpio(self):
        script = self.runtime_fixture()
        gpio = self.root / 'sys/class/gpio/gpio14/value'
        write(gpio, '1\n')
        launcher = self.base / 'bin/launch'
        launcher.rename(self.base / 'bin/native-launch')
        executable(launcher, '''
case "$1" in
    --watch-switch) printf '%s\n' "$*" > "$RM_MAINT_ROOT/app-watch.args" ;;
    *) exec "$RM_MAINT_ROOT/etc/rm-maint/bin/native-launch" "$@" ;;
esac
''')
        self.assertEqual(self.run_script(script)[0], 0)
        marker = self.root / 'app-watch.args'
        wait_until(marker.exists)
        self.assertEqual(marker.read_text().strip(), f'--watch-switch {self.root}')

    def fake_process(self, pid, name, args=None):
        directory = self.root / 'proc' / str(pid)
        write(directory / 'comm', name + '\n')
        write(directory / 'stat', f'{pid} ({name}) S ' + '0 ' * 18 + '12345 0\n')
        (directory / 'cmdline').write_bytes((args or name).replace(' ', '\0').encode())

    def wifi_fixture(self, app=True):
        self.base.mkdir(parents=True)
        for name in ('common.sh', 'boot-wifi.sh'):
            shutil.copyfile(SRC / name, self.base / name)
        write(self.base / 'wpa.conf', 'network={\n ssid="test"\n}\n')
        write(self.root / 'etc/robomaster/config/api_mode', ' \t0 \n')
        (self.root / 'sys/class/net/wlan0').mkdir(parents=True)
        (self.root / 'proc').mkdir()
        if app: self.fake_process(100, 'wifiapp')
        executable(self.stubs / 'sleep', 'exit 0\n')
        executable(self.stubs / 'iw', 'echo "Not connected."\n')
        executable(self.stubs / 'ip', 'echo "wlan0: UP"\n')
        executable(self.stubs / 'ifconfig', 'echo "ifconfig $*" >> "$RM_MAINT_ROOT/actions"\n')
        # Synthetic daemon process records make PID tracking exercise the real code.
        for name in ('wpa_supplicant', 'udhcpc'):
            executable(self.stubs / name, f'''
echo '{name}' >> "$RM_MAINT_ROOT/actions"
mkdir -p "$RM_MAINT_ROOT/proc/$$"
echo '{name}' > "$RM_MAINT_ROOT/proc/$$/comm"
cat /proc/$$/stat > "$RM_MAINT_ROOT/proc/$$/stat"
exec /bin/sleep 60
''')
        # Let newly forked synthetic daemons publish their /proc fixture.
        executable(self.stubs / 'sleep', 'exec /bin/sleep 0.005\n')
        executable(self.stubs / 'sed', '''
case "$2" in "$RM_MAINT_ROOT"/proc/*/stat)
    if [ ! -r "$2" ]; then exec /bin/sed "$1" "${2#"$RM_MAINT_ROOT"}"; fi ;;
esac
exec /bin/sed "$@"
''')

    def wifi_state(self):
        rc, _, err = self.run_script(self.base / 'boot-wifi.sh')
        self.assertEqual(rc, 0, err)
        return (self.state / 'wifi.status').read_text().strip()

    def test_connected_wifi_untouched(self):
        self.wifi_fixture()
        executable(self.stubs / 'iw', 'echo "Connected to aa:bb:cc:dd:ee:ff"\n')
        self.assertEqual(self.wifi_state(), 'skipped_already_connected')
        self.assertFalse((self.root / 'actions').exists())

    def test_real_placeholder_and_ambiguous_managers_untouched(self):
        self.wifi_fixture()
        for name, args in [('wpa_supplicant', 'wpa_supplicant -i wlan0 -c real.conf'),
                           ('wpa_supplicant', 'wpa_supplicant -i wlan0 -c uNkNoWn1297nxiFwp2Lk'),
                           ('hostapd', 'hostapd config'), ('udhcpc', 'udhcpc -i wlan0'),
                           ('busybox', 'busybox udhcpc -i wlan0')]:
            with self.subTest(name=name, args=args):
                self.fake_process(101, name, args)
                self.assertEqual(self.wifi_state(), 'skipped_manager_present')
                self.assertFalse((self.root / 'actions').exists())
                (self.state / 'wifi.once').rmdir()

    def test_idle_radio_starts_once_without_waiting_for_ap(self):
        self.wifi_fixture(app=False)
        self.fake_process(100, 'wifiapp_v2')
        self.fake_process(101, 'logger', 'logger wpa_supplicant status')
        self.fake_process(102, 'gone')
        (self.root / 'proc/102/comm').unlink()
        rc, _, err = self.run_script(self.base / 'boot-wifi.sh')
        self.assertEqual(rc, 0, err)
        self.assertEqual((self.state / 'wifi.status').read_text().strip(), 'connection_requested')
        time.sleep(.03)
        actions = (self.root / 'actions').read_text()
        self.assertEqual(actions.splitlines(), ['ifconfig wlan0 up', 'wpa_supplicant', 'udhcpc'])
        self.assertEqual(self.run_script(self.base / 'boot-wifi.sh')[0], 0)
        self.assertEqual((self.root / 'actions').read_text(), actions)
        self.assertFalse((self.state / 'tcp.pid').exists())

    def test_api_mode_skips_maintenance_wifi(self):
        self.wifi_fixture()
        mode = self.root / 'etc/robomaster/config/api_mode'
        mode.unlink()
        self.assertEqual(self.wifi_state(), 'skipped_api_mode_enabled')
        for content in ('1\n', 'garbled\n'):
            (self.state / 'wifi.once').rmdir()
            write(mode, content)
            self.assertEqual(self.wifi_state(), 'skipped_api_mode_enabled')
        self.assertFalse((self.root / 'actions').exists())

    def test_missing_app_times_out_without_network_changes(self):
        self.wifi_fixture(app=False)
        self.assertEqual(self.wifi_state(), 'app_timeout')
        self.assertFalse((self.root / 'actions').exists())

    def test_static_address_and_unknown_link_are_preserved(self):
        self.wifi_fixture()
        executable(self.stubs / 'ip', 'echo "inet 192.168.1.9/24"\n')
        self.assertEqual(self.wifi_state(), 'skipped_existing_address')
        (self.state / 'wifi.once').rmdir()
        executable(self.stubs / 'iw', 'exit 1\n')
        self.assertEqual(self.wifi_state(), 'skipped_unknown_link')
        self.assertFalse((self.root / 'actions').exists())

    def test_manager_appearing_during_final_check_wins(self):
        self.wifi_fixture()
        executable(self.stubs / 'iw', '''
count=$(cat "$RM_MAINT_ROOT/iw.count" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$RM_MAINT_ROOT/iw.count"
if [ "$count" -eq 2 ]; then
    mkdir -p "$RM_MAINT_ROOT/proc/101"
    echo hostapd > "$RM_MAINT_ROOT/proc/101/comm"
fi
echo 'Not connected.'
''')
        self.assertEqual(self.wifi_state(), 'skipped_manager_present')
        self.assertFalse((self.root / 'actions').exists())

    def test_launcher_releases_fds_and_waits_for_installer(self):
        self.state.mkdir(parents=True)
        # Probe runs after exec and cannot accidentally count Python's own fd scans.
        executable(self.base / 'runtime.sh', '''
echo $$ > "$RM_MAINT_ROOT/child.pid"
ls -l /proc/$$/fd > "$RM_MAINT_ROOT/child.fds"
echo runtime > "$RM_MAINT_ROOT/mode"
echo done > "$RM_MAINT_ROOT/started"
''')
        (self.base / 'boot-wifi.sh').write_text((self.base / 'runtime.sh').read_text().replace('echo runtime', 'echo wifi'))
        r, w = os.pipe()
        tty_master, tty_slave = os.openpty()
        first, second = socket.socketpair()
        installer = self.root / 'installer.py'
        write(installer, '''import os,subprocess,sys,time
subprocess.run([sys.argv[1],str(os.getpid()),sys.argv[2]],check=True,close_fds=False)
open(sys.argv[2]+"/launcher.returned","w").write("ok")
time.sleep(.3)
assert not os.path.exists(sys.argv[2]+"/started")
''')
        # For both native and actual target launcher, check the same resource handoff.
        for command in ([str(self.native_launcher)], ['qemu-mips', str(BUILD / 'bin/launch')],
                        [str(self.native_launcher), '--wifi'], ['qemu-mips', str(BUILD / 'bin/launch'), '--wifi']):
            with self.subTest(command=command):
                (self.root / 'started').unlink(missing_ok=True)
                # Tiny wrapper lets the installer invoke the QEMU binary with argv.
                wrapper = self.root / 'invoke'
                import shlex
                executable(wrapper, 'exec ' + shlex.join(command) + ' "$@"\n')
                proc = subprocess.Popen([sys.executable, str(installer), str(wrapper), str(self.root)],
                                        pass_fds=(w, tty_slave, first.fileno()),
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                _, err = proc.communicate(timeout=4)
                self.assertEqual(proc.returncode, 0, err)
                for _ in range(150):
                    if (self.root / 'started').exists(): break
                    time.sleep(.02)
                self.assertTrue((self.root / 'started').exists())
                self.assertEqual((self.root / 'mode').read_text().strip(), 'wifi' if '--wifi' in command else 'runtime')
                fds = (self.root / 'child.fds').read_text()
                for fd in (w, tty_slave, first.fileno()):
                    target = os.readlink(f'/proc/self/fd/{fd}')
                    self.assertNotIn(target, fds)
        os.close(w)
        self.assertTrue(select.select([r], [], [], .5)[0])
        self.assertEqual(os.read(r, 1), b'')
        os.close(r); os.close(tty_master); os.close(tty_slave)
        first.close(); second.close()


    def test_boot_heals_missing_or_empty_ssh_host_keys_idempotently(self):
        self.wifi_fixture()
        write(self.root / 'etc/robomaster/config/api_mode', '1\n')
        write(self.root / 'etc/ssh/sshd_config', 'HostKey /etc/ssh/ssh_host_rsa_key\n')
        write(self.root / 'etc/ssh/ssh_host_rsa_key', 'rsa-key\n', 0o600)
        write(self.root / 'etc/ssh/ssh_host_ed25519_key', '', 0o600)
        executable(self.root / 'usr/sbin/sshd', 'exit 0\n')
        executable(self.stubs / 'ssh-keygen', '''
out=
while [ "$#" -gt 0 ]; do
    if [ "$1" = -f ]; then out=$2; shift 2; continue; fi
    shift
done
echo "keygen:$out" >> "$RM_MAINT_ROOT/keygen.log"
printf 'private-key\n' > "$out"
printf 'public-key\n' > "$out.pub"
''')
        rc, _, err = self.run_script(self.base / 'boot-wifi.sh')
        self.assertEqual(rc, 0, err)
        self.assertEqual((self.state / 'ssh_host_keys.status').read_text().strip(), 'configured')
        self.assertEqual((self.state / 'wifi.status').read_text().strip(), 'skipped_api_mode_enabled')
        cfg = (self.root / 'etc/ssh/sshd_config').read_text()
        self.assertIn(f'HostKey {self.root}/etc/ssh/ssh_host_ed25519_key', cfg)
        self.assertIn(f'HostKey {self.root}/etc/ssh/ssh_host_ecdsa_key', cfg)
        self.assertTrue((self.root / 'etc/ssh/ssh_host_ed25519_key').stat().st_size > 0)
        self.assertTrue((self.root / 'etc/ssh/ssh_host_ecdsa_key').stat().st_size > 0)
        first_log = (self.root / 'keygen.log').read_text()
        self.assertEqual(len(first_log.splitlines()), 2)
        (self.state / 'wifi.once').rmdir()
        rc, _, err = self.run_script(self.base / 'boot-wifi.sh')
        self.assertEqual(rc, 0, err)
        self.assertEqual((self.state / 'ssh_host_keys.status').read_text().strip(), 'already_configured')
        self.assertEqual((self.root / 'keygen.log').read_text(), first_log)

    def test_runtime_terminates_preupgrade_wifiapp_v2(self):
        script = self.runtime_fixture()
        v2 = self.base / 'bin/wifiapp_v2'
        executable(v2, 'exec /bin/sleep 30\n')
        proc = subprocess.Popen([str(v2)], env=self.env, start_new_session=True)
        self.processes.append(proc)
        # Runtime fixture uses real /proc for live child detection when pointed at /proc.
        self.root.joinpath('proc', str(proc.pid)).mkdir(parents=True, exist_ok=True)
        write(self.root / f'proc/{proc.pid}/comm', 'wifiapp_v2\n')
        write(self.root / f'proc/{proc.pid}/cmdline', f'{v2}\0')
        rc, _, err = self.run_script(script)
        self.assertEqual(rc, 0, err)
        self.assertEqual(proc.wait(timeout=3), -signal.SIGTERM)


if __name__ == '__main__':
    unittest.main(verbosity=2)
