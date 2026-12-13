#!/usr/bin/env python3
"""Build a reproducible MC02 maintenance encx; never read a private key."""
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "build"
TEMPLATE = ROOT.parent.parent / "裁判系统固件/FQ1702_MC02_v07.00.00.18_20211122.encx"
APP_VERSION = (7, 0, 0, 19)
APP_VERSION_TEXT = ".".join(str(part) for part in APP_VERSION)
PACKAGE_NAME = "FQ1702_MC02_v" + ".".join(f"{part:02d}" for part in APP_VERSION) + "_Maintenance.encx"
sys.path.insert(0, str(ROOT.parent / "tools"))
from decrypt_encx import decrypt
from pack_encx import HDR, pack


def default_public_key():
    config = subprocess.run(["ssh", "-G", "rm-mc02"], check=True, capture_output=True, text=True).stdout
    for line in config.splitlines():
        if line.startswith("identityfile "):
            key = Path(os.path.expanduser(shlex.split(line)[1] + ".pub"))
            if key.is_file():
                return key
    raise ValueError("No public key for rm-mc02; supply --pubkey (private keys are never read)")


def public_key(path):
    lines = [line for line in path.read_text().splitlines() if line.strip() and not line.lstrip().startswith('#')]
    if len(lines) != 1:
        raise ValueError("Expected exactly one OpenSSH public key")
    parts = lines[0].split()
    if len(parts) < 2 or not parts[0].startswith(("ssh-", "ecdsa-sha2-")):
        raise ValueError("Expected one OpenSSH public key")
    data = base64.b64decode(parts[1], validate=True)
    if len(data) < 4:
        raise ValueError("Invalid public key")
    size = struct.unpack_from(">I", data)[0]
    if data[4:4 + size] != parts[0].encode():
        raise ValueError("Public key type mismatch")
    subprocess.run(["ssh-keygen", "-l", "-f", str(path)], check=True, capture_output=True)
    return f"{parts[0]} {parts[1]}\n".encode()


def wifi_config(ssid, secret):
    raw = ssid.encode()
    if not 1 <= len(raw) <= 32 or "\0" in ssid:
        raise ValueError("SSID must contain 1..32 UTF-8 bytes, without NUL")
    if len(secret) == 64 and all(c in "0123456789abcdefABCDEF" for c in secret):
        psk = secret.lower()
    elif 8 <= len(secret.encode()) <= 63:
        psk = hashlib.pbkdf2_hmac("sha1", secret.encode(), raw, 4096, 32).hex()
    else:
        raise ValueError("RMD_PSK must be an 8..63-byte passphrase or 64 hex digits")
    return ("network={\n scan_ssid=1\n key_mgmt=WPA-PSK\n proto=RSN WPA\n"
            f" pairwise=CCMP TKIP\n ssid={raw.hex()}\n psk={psk}\n}}\n").encode()


def archive(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        directory = tarfile.TarInfo("bin")
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o700
        tf.addfile(directory)
        for name, (data, mode) in sorted(files.items()):
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(data), mode
            tf.addfile(entry, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


def mips_elf(path):
    data = path.read_bytes()
    if len(data) < 52 or data[:6] != b"\x7fELF\x01\x02" or struct.unpack_from(">H", data, 18)[0] != 8:
        raise ValueError(f"Not a big-endian MIPS32 ELF: {path}")
    return data


def static_mips(path):
    data = mips_elf(path)
    phoff = struct.unpack_from(">I", data, 28)[0]
    phsize, count = struct.unpack_from(">HH", data, 42)
    if any(struct.unpack_from(">I", data, phoff + i * phsize)[0] in (2, 3) for i in range(count)):
        raise ValueError(f"Expected static ELF without interpreter/dynamic segment: {path}")
    return data


def mips_module(path):
    data = mips_elf(path)
    if struct.unpack_from(">H", data, 16)[0] != 1:
        raise ValueError(f"Expected relocatable MIPS kernel module: {path}")
    return data


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pubkey", type=Path)
    ap.add_argument("--ssid", default=os.environ.get("RMD_SSID") or "RMDump")
    ap.add_argument("--template", type=Path, default=TEMPLATE)
    ap.add_argument("--out", type=Path, default=OUT / PACKAGE_NAME)
    args = ap.parse_args()
    key = public_key(args.pubkey or default_public_key())
    launcher = static_mips(OUT / "bin/launch")
    wifiapp = mips_elf(OUT / "bin/wifiapp_v2")
    if struct.unpack_from(">H", wifiapp, 16)[0] != 2:
        raise ValueError("Expected the rebuild_mc02 MIPS executable for wifiapp_v2")
    files = {name: ((ROOT / name).read_bytes(), 0o600)
             for name in ("common.sh", "runtime.sh", "boot-wifi.sh", "usb-ncm-gadget.sh",
                          "usb-udhcpd.conf", "usb-console.sh")}
    files.update({f"bin/{name}": (mips_module(OUT / "bin" / name), 0o600)
                  for name in ("u_ether.ko", "usb_f_ncm.ko")})
    files.update({"bin/socat": (static_mips(OUT / "bin/socat"), 0o700),
                  "bin/wifiapp_v2": (wifiapp, 0o700),
                  "wpa.conf": (wifi_config(args.ssid, os.environ.get("RMD_PSK") or "12345678"), 0o600)})
    # Match the device's existing MD5-crypt format. stdin avoids argv/log leaks.
    root_hash = subprocess.run(['openssl', 'passwd', '-1', '-salt', 'rmmaint1', '-stdin'],
                               input=b'123\n', capture_output=True, check=True).stdout
    key_type, key_blob = key.decode("ascii").split()
    usb_stage = (ROOT / "usb-stage-persistent.sh").read_text()
    payload_archive = archive(files)
    archive_md5 = hashlib.md5(payload_archive).hexdigest()
    script = (ROOT / "update.sh").read_text()
    build_id = hashlib.md5(payload_archive + key + root_hash + usb_stage.encode()).hexdigest()[:16]
    for token, value in {"BUILD_ID": build_id, "LAUNCHER_MD5": hashlib.md5(launcher).hexdigest(),
                         "ARCHIVE_MD5": archive_md5, "ROOT_PASSWORD_HASH": shlex.quote(root_hash.decode().strip()),
                         "SSH_KEY_TYPE": shlex.quote(key_type), "SSH_KEY_BLOB": shlex.quote(key_blob),
                         "USB_STAGE": usb_stage.rstrip(),
                         "NEEDED_KIB": str((sum(len(d) for d, _ in files.values()) + len(launcher)) // 1024 + 1024)}.items():
        script = script.replace(f"@{token}@", value)
    script = script.encode()
    subprocess.run(["sh", "-n"], input=script, check=True)
    body = script + launcher + payload_archive
    table = struct.pack(">8I", 0x899A1BCD, 1, len(body), len(script), len(launcher), len(payload_archive), 0, 0)
    template, info = decrypt(str(args.template))
    if info["hardware_code"] != 0x01000100:
        raise ValueError("Template is not MC02")
    header = bytearray(template[:HDR.size])
    struct.pack_into("<I", header, 4, int.from_bytes(bytes(APP_VERSION), "big"))  # app_version
    result = pack(bytes(header) + table + body)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(result)
    args.out.chmod(0o600)  # Contains a Wi-Fi credential (derived PSK).
    decoded, package_info = decrypt(str(args.out))
    if package_info["app_version"] != APP_VERSION_TEXT or decoded[HDR.size:] != table + body:
        raise ValueError("Package roundtrip mismatch")
    for name, data in (("update.sh", script), ("payload.tar.gz", payload_archive)):
        path = OUT / name
        path.write_bytes(data)
        path.chmod(0o600)
    manifest = {"file": args.out.name, "app_version": APP_VERSION_TEXT, "sha256": hashlib.sha256(result).hexdigest(),
                "bytes": len(result), "components": [len(script), len(launcher), len(payload_archive)],
                "socat_version": "1.8.0.3", "tcp_port": 60012, "tcp_interface": "usb0",
                "boot_hook": "wifi_only", "usb_ncm": "persistent",
                "wifiapp_v2": {"path": "/etc/rm-maint/bin/wifiapp_v2",
                               "sha256": hashlib.sha256(wifiapp).hexdigest(), "bytes": len(wifiapp)}}
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
