#!/usr/bin/env python3
"""Build the RMDump rootfs-return firmware .encx for MC02.

Payload layout (MC02 update container, 32-byte table + concatenated files):
    u32 magic=0x899a1bcd, u32 version=1, u32 total_len_after_table,
    u32 update.sh size, u32 file2 (dumper) size, u32 file3 (errno csv) size,
    2 x u32 zero, then update.sh || dumper || csv

Outer IMAGE_HEADER is taken from the stock MC02 package (keeps format/version/
hardware_code), with size, plaintext digest and CRC refreshed by pack_encx.py.

Usage: python3 -I make_dump_pkg.py [--dumper ELF] [--csv CSV] [--out OUT]
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TEMPLATE = ROOT.parent.parent / "裁判系统固件" / "FQ1702_MC02_v07.00.00.18_20211122.encx"
DEFAULT_OUT = ROOT / "build" / "FQ1702_MC02_v07.00.00.18_RMDump.encx"
CSV = ROOT / "module_state_errno.csv"
SCRIPT = ROOT / "update.sh"
DUMPER = ROOT / "build" / "dumper.elf"
sys.path.insert(0, str(ROOT.parent / "tools"))
from decrypt_encx import decrypt
from pack_encx import pack


def build_payload(script: bytes, dumper: bytes, csv: bytes) -> bytes:
    body = script + dumper + csv
    table = struct.pack(">8I", 0x899A1BCD, 1, len(body), len(script), len(dumper), len(csv), 0, 0)
    assert len(table) == 32
    return table + body


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dumper", type=Path, default=DUMPER)
    ap.add_argument("--csv", type=Path, default=CSV)
    ap.add_argument("--script", type=Path, default=SCRIPT)
    ap.add_argument("--template", type=Path, default=TEMPLATE)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    a = ap.parse_args()

    for p in (a.dumper, a.csv, a.script, a.template):
        if not p.is_file():
            raise SystemExit(f"missing input: {p}")
    script, dumper, csv = a.script.read_bytes(), a.dumper.read_bytes(), a.csv.read_bytes()
    if not script.startswith(b"#!/bin/sh\n"):
        raise SystemExit("update.sh does not start with #!/bin/sh")
    if dumper[:4] != b"\x7fELF":
        raise SystemExit("dumper is not an ELF file")
    if not script or len(script) > 0x10000:
        raise SystemExit("update.sh size out of range")
    payload = build_payload(script, dumper, csv)
    template, info = decrypt(str(a.template))
    if info["hardware_code"] != 0x01000100:
        raise SystemExit(f"template hardware_code {info['hardware_code']:#x} is not MC02")

    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_bytes(pack(template[:84] + payload))
    decoded, info = decrypt(str(a.out))
    if decoded[84:] != payload or info["hardware_code"] != 0x01000100:
        raise SystemExit("encx roundtrip mismatch")
    print(f"ok: {a.out}")
    print(f"    payload={len(payload)} (script {len(script)}, dumper {len(dumper)}, csv {len(csv)})")
    print(f"    md5(payload)={hashlib.md5(payload).hexdigest()}")
    print(f"    encx={a.out.stat().st_size} bytes, header hw=0x01000100")
    return 0


if __name__ == "__main__":
    sys.exit(main())
