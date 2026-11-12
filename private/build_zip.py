#!/usr/bin/env python3
"""build_zip.py — public/backup_corrupted.zip.

Creates a normal deflate ZIP (README.txt, backup_tool, notes.png,
session.dat) and then destroys the central directory: the bytes from the
central-directory offset onward are overwritten with random data and the file
is truncated so no EOCD survives.  Only the four local-file-header signatures
(PK\\x03\\x04) remain.

session.dat (512 bytes) carries fragment B ("9a7f" XOR 0x5a) at offset 64.
"""
import os
import struct
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
PUBLIC = os.path.join(BASE, "public")
PRIVATE = HERE
os.makedirs(PUBLIC, exist_ok=True)

XOR_KEY = 0x5A


def main():
    readme = os.path.join(PUBLIC, "README_challenge.txt")
    tool = os.path.join(PUBLIC, "backup_tool")
    png = os.path.join(PUBLIC, "notes.png")
    for f in (readme, tool, png):
        if not os.path.exists(f):
            raise SystemExit(f"missing prerequisite: {f}")

    session = os.path.join(PRIVATE, "session.dat")
    frag_b = bytes(b ^ XOR_KEY for b in b"9a7f")
    payload = bytearray(os.urandom(512))
    payload[64:68] = frag_b
    open(session, "wb").write(bytes(payload))

    zpath = os.path.join(PUBLIC, "backup_corrupted.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(readme, "README.txt")
        z.write(tool, "backup_tool")
        z.write(png, "notes.png")
        z.write(session, "session.dat")

    raw = open(zpath, "rb").read()
    eocd = raw.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise SystemExit("EOCD not found")
    cd_size, cd_off = struct.unpack("<II", raw[eocd + 12:eocd + 20])

    body = raw[:cd_off]
    # overwrite the central directory with random bytes, drop the EOCD
    rnd = bytearray(os.urandom(cd_size + 22))
    # make sure the random wipe cannot accidentally recreate a signature
    for sig in (b"PK\x01\x02", b"PK\x05\x06"):
        while sig in rnd:
            i = rnd.find(sig)
            rnd[i:i + 4] = os.urandom(4)
    out = body + bytes(rnd)
    open(zpath, "wb").write(out)

    check = open(zpath, "rb").read()
    n_local = check.count(b"PK\x03\x04")
    assert n_local == 4, f"expected 4 local headers, found {n_local}"
    assert b"PK\x01\x02" not in check
    assert b"PK\x05\x06" not in check
    print(f"[OK] wrote {zpath} ({len(check)} bytes): 4 local headers, "
          f"no central directory, no EOCD")


if __name__ == "__main__":
    main()
