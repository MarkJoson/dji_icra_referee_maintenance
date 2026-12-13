#!/usr/bin/env python3
"""Decrypt DJI RoboMaster .encx firmware containers.

Scheme recovered from RoboMaster Tool 2 (RMTools 11.0.0.26_stu,
FirmwareCryptUtility/EnCrypt/AES2):

  file := AES(header_struct || 0-padding to 256) || AES(payload padded to 256)
          || MD5(everything before the MD5)          (16 bytes, plain)

AES-128-CBC, zero IV, chain reset at every 256-byte chunk. Key is the
first 16 bytes of the tool's global kTable.  Header is IMAGE_HEADER
(pack=4, 84 bytes); image_plaintext_digest holds MD5 of the plaintext
payload; image_size is the unpadded plaintext length.

Usage: python3 -I decrypt_encx.py FILE.encx [OUT.bin]
"""
import hashlib
import struct
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = bytes.fromhex("91709ad326672ac382b66927e6d88421")
HEADER_LEN = 256
TAIL_LEN = 16
HDR_STRUCT = struct.Struct("<9I3I32sHH")
assert HDR_STRUCT.size == 84


def aes_cbc_zero_iv(data: bytes) -> bytes:
    if len(data) % 16:
        raise ValueError("ciphertext not block aligned")
    out = bytearray()
    for off in range(0, len(data), 256):
        dec = Cipher(algorithms.AES(KEY), modes.CBC(b"\0" * 16)).decryptor()
        out += dec.update(data[off:off + 256]) + dec.finalize()
    return bytes(out)


def version(v: int) -> str:
    return ".".join(str((v >> s) & 0xFF) for s in (24, 16, 8, 0))


def decrypt(path: str) -> tuple[bytes, dict]:
    raw = open(path, "rb").read()
    if len(raw) < HEADER_LEN + TAIL_LEN or (len(raw) - HEADER_LEN - TAIL_LEN) % 16:
        raise ValueError("bad container size")
    body, trailer = raw[:-TAIL_LEN], raw[-TAIL_LEN:]
    if hashlib.md5(body).digest() != trailer:
        raise ValueError("container MD5 mismatch")

    hdr_plain = aes_cbc_zero_iv(raw[:HEADER_LEN])
    fields = HDR_STRUCT.unpack(hdr_plain[:HDR_STRUCT.size])
    info = {
        "image_format_version": version(fields[0]),
        "app_version": version(fields[1]),
        "app_startup_address": fields[2],
        "app_param_address": fields[3],
        "image_type": fields[4],
        "image_write_addr": fields[5],
        "image_size": fields[6],
        "hardware_code": fields[7],
        "security_information": fields[8],
        "reserved1": list(fields[9:12]),
        "plaintext_md5": fields[12][:16].hex(),
        "reserved2": fields[13],
        "crc16": fields[14],
    }

    size = info["image_size"]
    padded = (size + 255) // 256 * 256
    cipher = raw[HEADER_LEN:HEADER_LEN + padded]
    if len(cipher) != padded:
        raise ValueError("payload shorter than image_size")
    if len(raw) != HEADER_LEN + padded + TAIL_LEN:
        raise ValueError("trailing/structure size mismatch")
    plain = aes_cbc_zero_iv(cipher)[:size]
    if hashlib.md5(plain).digest() != fields[12][:16]:
        raise ValueError("payload MD5 mismatch vs header digest")
    return hdr_plain[:HDR_STRUCT.size] + plain, info


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    src = sys.argv[1]
    dst = sys.argv[2] if len(sys.argv) > 2 else src.rsplit(".", 1)[0] + ".bin"
    blob, info = decrypt(src)
    hwid = info["hardware_code"]
    print(f"{src}:")
    print(f"  format={info['image_format_version']} app={info['app_version']} "
          f"image_type={info['image_type']} size={info['image_size']} "
          f"hw=0x{hwid:08x} (module 0x{hwid >> 24:02x} sub 0x{(hwid >> 16) & 0xFF:02x} "
          f"mcu 0x{(hwid >> 8) & 0xFF:02x} periph 0x{hwid & 0xFF:02x}) "
          f"start=0x{info['app_startup_address']:08x} write=0x{info['image_write_addr']:08x} "
          f"sec={info['security_information']} crc16=0x{info['crc16']:04x}")
    open(dst, "wb").write(blob)
    print(f"  wrote {dst} ({len(blob)} bytes, md5 verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
