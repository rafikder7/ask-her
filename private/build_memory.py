#!/usr/bin/env python3
"""build_memory.py — 16 MiB public/memory.raw.

Layout:
  0x0000  first 64 bytes (ELF header) of public/backup_tool  (binwalk bait)
  0x1000  decoy area: "decoy_fragment" XOR 0x5a, plus decoy "4b33"/"1f33"
  0x2000  8-byte marker == first 8 bytes of the pcap client random
  0x2008  48-byte master secret XORed with SHA256("4b32"+"9a7f"+"c0de") stream
  0x2038  CRC32(master secret), little endian
  0x2040  real fragment "4b32" XOR 0x5a
  0x2050  decoy fragment "4b33" XOR 0x5a

Requires private/pcap_meta.json (from build_pcap.py)."""
import hashlib
import json
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
PUBLIC = os.path.join(BASE, "public")
PRIVATE = HERE
os.makedirs(PUBLIC, exist_ok=True)

XOR_KEY = 0x5A
SIZE = 16 * 1024 * 1024
OFF_ELF = 0x0000
OFF_DECOY = 0x1000
OFF_MARKER = 0x2000
OFF_SECRET = 0x2008
OFF_CRC = 0x2038
OFF_FRAG_A = 0x2040
OFF_DECOY_A = 0x2050


def obf(b):
    return bytes(x ^ XOR_KEY for x in b)


def keystream(frag_a, frag_b, frag_c, n=48):
    d = hashlib.sha256((frag_a + frag_b + frag_c).encode()).digest()
    return (d * (n // len(d) + 2))[:n]


def main():
    meta = json.load(open(os.path.join(PRIVATE, "pcap_meta.json")))
    ms = bytes.fromhex(meta["master_secret"])
    marker = bytes.fromhex(meta["marker"])
    assert len(ms) == 48 and len(marker) == 8

    tool = open(os.path.join(PUBLIC, "backup_tool"), "rb").read()
    mem = bytearray(os.urandom(SIZE))

    mem[OFF_ELF:OFF_ELF + 64] = tool[:64]
    mem[OFF_DECOY:OFF_DECOY + 14] = obf(b"decoy_fragment")
    mem[OFF_DECOY + 32:OFF_DECOY + 36] = obf(b"4b33")
    mem[OFF_DECOY + 64:OFF_DECOY + 68] = obf(b"1f33")

    ks = keystream("4b32", "9a7f", "c0de", len(ms))
    mem[OFF_MARKER:OFF_MARKER + 8] = marker
    mem[OFF_SECRET:OFF_SECRET + 48] = bytes(a ^ b for a, b in zip(ms, ks))
    mem[OFF_CRC:OFF_CRC + 4] = struct.pack("<I", zlib.crc32(ms) & 0xFFFFFFFF)
    mem[OFF_FRAG_A:OFF_FRAG_A + 4] = obf(b"4b32")
    mem[OFF_DECOY_A:OFF_DECOY_A + 4] = obf(b"4b33")

    out = os.path.join(PUBLIC, "memory.raw")
    open(out, "wb").write(mem)
    print(f"[OK] wrote {out} ({SIZE} bytes); marker={marker.hex()}")


if __name__ == "__main__":
    main()
