#!/usr/bin/env python3
"""Pack a decrypted blob (84-byte IMAGE_HEADER + plaintext payload) back into .encx.

Inverse of decrypt_encx.py, matching RoboMaster Tool 2 EncryptPack:
  pad header to 256 zero -> AES-128-CBC(zero IV, chain reset every 256 B)
  || payload padded to 256 -> same AES
  || MD5(all preceding ciphertext)

Before encrypting, image_size and image_plaintext_digest are refreshed and the
header CRC16 over bytes 0..81 is recomputed. security_information is forced to 1.

Usage: python3 -I pack_encx.py BLOB.bin OUT.encx
       (BLOB.bin = 84-byte header + real plaintext, as produced by decrypt_encx.py)
"""
import hashlib
import struct
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = bytes.fromhex("91709ad326672ac382b66927e6d88421")
HEADER_LEN = 256
HDR = struct.Struct("<9I3I32sHH")
CRC_OFF = 82
CRC_INIT = 0x1862


def _crc_table() -> list[int]:
    tab = []
    for i in range(256):
        w = i
        for _ in range(8):
            w = (w >> 1) ^ (0x8408 if w & 1 else 0)
        tab.append(w & 0xFFFF)
    return tab


TAB = _crc_table()


def crc16(data: bytes) -> int:
    w = CRC_INIT
    for b in data:
        w = (w >> 8) ^ TAB[(w ^ b) & 0xFF]
    return w


def aes_cbc_zero_iv(data: bytes) -> bytes:
    if len(data) % 256:
        raise ValueError("data must be padded to 256")
    out = bytearray()
    for off in range(0, len(data), 256):
        enc = Cipher(algorithms.AES(KEY), modes.CBC(b"\0" * 16)).encryptor()
        out += enc.update(data[off:off + 256]) + enc.finalize()
    return bytes(out)


def pack(blob: bytes) -> bytes:
    if len(blob) < HDR.size:
        raise ValueError("blob shorter than header")
    hdr = bytearray(blob[:HDR.size])
    payload = blob[HDR.size:]
    size = len(payload)

    struct.pack_into("<I", hdr, 24, size)          # image_size
    struct.pack_into("<I", hdr, 32, 1)             # security_information
    hdr[48:64] = hashlib.md5(payload).digest()     # image_plaintext_digest
    hdr[64:80] = b"\0" * 16
    struct.pack_into("<H", hdr, CRC_OFF, crc16(bytes(hdr[:CRC_OFF])))

    header_block = bytes(hdr) + b"\0" * (HEADER_LEN - HDR.size)
    payload_padded = payload + b"\0" * ((-size) % 256)
    body = aes_cbc_zero_iv(header_block) + aes_cbc_zero_iv(payload_padded)
    return body + hashlib.md5(body).digest()


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    blob = open(sys.argv[1], "rb").read()
    out = pack(blob)
    open(sys.argv[2], "wb").write(out)
    print(f"wrote {sys.argv[2]} ({len(out)} bytes, payload {len(blob) - HDR.size})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
