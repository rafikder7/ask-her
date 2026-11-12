#!/usr/bin/env python3
"""verify_all.py — full verification suite for *Ask Her*.

Prints one [PASS]/[FAIL] line per check; exits 0 only if every check passes.
"""
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
PUBLIC = os.path.join(BASE, "public")
PRIVATE = HERE

sys.path.insert(0, HERE)
import build_pcap as bp  # pcap parsing helpers

XOR_KEY = 0x5A
FLAG = open(os.path.join(PRIVATE, "secret_flag.txt")).read().strip()
META = json.load(open(os.path.join(PRIVATE, "pcap_meta.json")))

PASS, FAIL = [], []


def check(desc):
    def deco(fn):
        try:
            fn()
            print(f"[PASS] {desc}")
            PASS.append(desc)
        except Exception as e:
            print(f"[FAIL] {desc} — {e}")
            FAIL.append(desc)
        return fn
    return deco


def obf(b):
    return bytes(x ^ XOR_KEY for x in b)


def keystream(a, b, c, n=48):
    d = hashlib.sha256((a + b + c).encode()).digest()
    return (d * (n // len(d) + 2))[:n]


def run(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def ascii_strings(data, minlen=4):
    cur = bytearray()
    for byte in data:
        if 32 <= byte < 127:
            cur.append(byte)
        else:
            if len(cur) >= minlen:
                yield cur.decode()
            cur = bytearray()
    if len(cur) >= minlen:
        yield cur.decode()


def read_server_appdata():
    """Return (plaintext_bytes, record_seq, client_random, server_random)."""
    cap = bp.parse_pcap(os.path.join(PUBLIC, "traffic.pcap"))
    l3 = bp.l3_offset(cap)
    port = None
    parsed = []
    for p in cap["pkts"]:
        pk = bp.Pkt(p["data"], l3)
        if not pk.ok:
            continue
        parsed.append(pk)
    # find the server port from the ServerHello direction (first packets)
    # simpler: the port used is the higher, non-ephemeral-looking one; detect
    # from the TLS records: client has ClientHello, server has ServerHello.
    streams = {}
    for pk in parsed:
        streams.setdefault((pk.sport, pk.dport), bytearray())
    # group by direction pair: port that appears as sport in ServerHello is server
    server_port = None
    for pk in parsed:
        if pk.payload[:1] == b"\x16" and pk.payload[5:6] == b"\x02":
            server_port = pk.sport
            break
    if server_port is None:
        raise RuntimeError("no ServerHello")
    server = [p for p in parsed if p.sport == server_port]
    client = [p for p in parsed if p.dport == server_port]
    buf = bytearray()
    for p in server:
        buf += p.payload
    recs = bp.tls_records(bytes(buf))
    seen_ccs, seq, app = False, 0, None
    for r in recs:
        if r["type"] == 20:
            seen_ccs = True
            continue
        if not seen_ccs:
            continue
        if r["type"] == 23:
            app = (r["body"], seq)
            break
        if r["type"] in (22, 21):
            seq += 1
    if app is None:
        raise RuntimeError("no app-data record")
    body, app_seq = app

    cr = bytes.fromhex(META["client_random"])
    sr = bytes.fromhex(META["server_random"])
    ms = bytes.fromhex(META["master_secret"])
    kb = bp.prf_sha256(ms, b"key expansion", sr + cr, 2 * 20 + 2 * 16)
    server_mac, server_key = kb[20:40], kb[56:72]
    # RFC 7366 Encrypt-then-MAC: record body = IV || ciphertext || MAC(20)
    fragment, mac = body[:-20], body[-20:]
    exp = hmac.new(server_mac,
                   struct.pack(">Q", app_seq) + b"\x17\x03\x03" +
                   struct.pack(">H", len(fragment)) + fragment,
                   hashlib.sha1).digest()
    if mac != exp:
        raise RuntimeError("record MAC mismatch")
    iv, enc = fragment[:16], fragment[16:]
    dec = subprocess.run(["openssl", "enc", "-d", "-aes-128-cbc", "-nosalt",
                          "-K", server_key.hex(), "-iv", iv.hex()],
                         input=enc, capture_output=True, check=True).stdout
    pad = dec[-1] + 1
    plaintext = dec[:-pad]
    return plaintext, app_seq, cr, sr


# ----------------------------------------------------------------- checks
@check("1. no plaintext flag in any public artifact / binary")
def c1():
    needle = FLAG.encode()
    for name in sorted(os.listdir(PUBLIC)):
        p = os.path.join(PUBLIC, name)
        if os.path.isfile(p):
            assert needle not in open(p, "rb").read(), f"flag found in {name}"
    tool = open(os.path.join(PUBLIC, "backup_tool"), "rb").read()
    for s in ascii_strings(tool):
        assert "ingehack" not in s.lower(), "flag fragment in strings"


@check("2. fragments are XOR-obfuscated in .data (no plaintext)")
def c2():
    r = run(["objdump", "-s", "-j", ".data", os.path.join(PUBLIC, "backup_tool")])
    assert r.returncode == 0, "objdump failed"
    hexbytes = bytearray()
    for line in r.stdout.splitlines():
        m = re.match(r"\s*[0-9a-f]+ ([0-9a-f ]+)\s+.*", line)
        if m:
            hexbytes += bytes.fromhex(m.group(1).replace(" ", ""))
    blob = bytes(hexbytes)
    assert obf(b"decoy_fragment") in blob, "obfuscated decoy_fragment missing from .data"
    assert obf(b"BACKUP_KEY_A") in blob, "obfuscated BACKUP_KEY_A missing from .data"
    for s in ascii_strings(open(os.path.join(PUBLIC, "backup_tool"), "rb").read()):
        assert "decoy_fragment" not in s, "plaintext decoy_fragment in binary"
        assert "BACKUP_KEY_A" not in s, "plaintext BACKUP_KEY_A in binary"
        assert s not in ("4b32", "4b33"), f"plaintext fragment in binary: {s}"


@check("3. --version and usage output")
def c3():
    tool = os.path.join(PUBLIC, "backup_tool")
    r = run([tool, "--version"])
    assert r.stdout.strip() == "backup_tool v1.3", r.stdout
    r = run([tool, "--help"])
    assert "Usage: backup_tool" in r.stdout, r.stdout
    r = run([tool])
    assert "Usage: backup_tool" in r.stdout, r.stdout


@check("4. keygen: decoy 4b33 by default, real 4b32 with BACKUP_KEY_A")
def c4():
    tool = os.path.join(PUBLIC, "backup_tool")
    env = dict(os.environ)
    env.pop("BACKUP_KEY_A", None)
    r = run([tool, "--keygen"], env=env)
    assert r.stdout.strip() == "Key fragment A: 4b33", r.stdout
    env["BACKUP_KEY_A"] = "1"
    r = run([tool, "--keygen"], env=env)
    assert r.stdout.strip() == "Key fragment A: 4b32", r.stdout


@check("5. memory.raw: 16 MiB, marker, encrypted secret + CRC32")
def c5():
    mem = open(os.path.join(PUBLIC, "memory.raw"), "rb").read()
    assert len(mem) == 16 * 1024 * 1024, f"size {len(mem)}"
    marker = bytes.fromhex(META["marker"])
    assert mem[0x2000:0x2008] == marker, "marker mismatch at 0x2000"
    assert obf(b"4b32") == mem[0x2040:0x2044], "real fragment A missing at 0x2040"
    a = "4b32"
    b = "9a7f"
    c = "c0de"
    ks = keystream(a, b, c)
    enc = mem[0x2008:0x2008 + 48]
    ms = bytes(x ^ y for x, y in zip(enc, ks))
    crc = struct.unpack("<I", mem[0x2038:0x203c])[0]
    assert (zlib.crc32(ms) & 0xFFFFFFFF) == crc, "CRC32 of master secret mismatch"


@check("6. notes.png: alpha pixels carry c0de (XOR 0x5a)")
def c6():
    from PIL import Image
    img = Image.open(os.path.join(PUBLIC, "notes.png")).convert("RGBA")
    px = img.load()
    a1, a2 = px[512, 700][3], px[513, 700][3]
    assert (a1, a2) == (0x9A, 0x84), (hex(a1), hex(a2))
    assert bytes([a1 ^ XOR_KEY, a2 ^ XOR_KEY]).hex() == "c0de"
    raw = open(os.path.join(PUBLIC, "notes.png"), "rb").read()
    assert b"c0de" not in raw


@check("7. backup_corrupted.zip: 4 local headers, no central dir/EOCD")
def c7():
    p = os.path.join(PUBLIC, "backup_corrupted.zip")
    raw = open(p, "rb").read()
    assert raw.count(b"PK\x03\x04") == 4, "local header count"
    assert b"PK\x01\x02" not in raw, "central directory signature present"
    assert b"PK\x05\x06" not in raw, "EOCD present"
    r = run(["unzip", "-l", p])
    assert r.returncode != 0, "unzip -l unexpectedly succeeded"


@check("8. pcap: TLS 1.2, cipher suite 0x002f (AES128-SHA)")
def c8():
    plaintext, seq, cr, sr = read_server_appdata()
    cap = bp.parse_pcap(os.path.join(PUBLIC, "traffic.pcap"))
    l3 = bp.l3_offset(cap)
    server_port = None
    for p in cap["pkts"]:
        pk = bp.Pkt(p["data"], l3)
        if pk.ok and pk.payload[:1] == b"\x16" and pk.payload[5:6] == b"\x02":
            server_port = pk.sport
            break
    assert server_port is not None
    buf = bytearray()
    for p in cap["pkts"]:
        pk = bp.Pkt(p["data"], l3)
        if pk.ok and pk.sport == server_port:
            buf += pk.payload
    sh = next(r for r in bp.tls_records(bytes(buf))
              if r["type"] == 22 and r["body"][:1] == b"\x02")
    assert sh["body"][4:6] == b"\x03\x03", "not TLS 1.2"
    sidlen = sh["body"][4 + 2 + 32]
    cipher = struct.unpack(">H", sh["body"][4 + 2 + 32 + 1 + sidlen:
                                         4 + 2 + 32 + 1 + sidlen + 2])[0]
    assert cipher == 0x002F, hex(cipher)
    r = run(["tshark", "-r", os.path.join(PUBLIC, "traffic.pcap"), "-Y", "tls",
             "-T", "fields", "-e", "tls.record.version"])
    assert r.returncode == 0 and "0x0303" in r.stdout.replace("\n", " "), \
        (r.returncode, r.stdout, r.stderr)


@check("9. pcap client-random marker matches memory.raw marker")
def c9():
    cr = bytes.fromhex(META["client_random"])
    mem = open(os.path.join(PUBLIC, "memory.raw"), "rb").read()
    assert cr[:8] == bytes.fromhex(META["marker"])
    assert mem[0x2000:0x2008] == cr[:8]


@check("10. TLS decryption of the HTTP body yields the real flag")
def c10():
    plaintext, seq, cr, sr = read_server_appdata()
    text = plaintext.decode("latin-1")
    assert FLAG in text, "flag not present in decrypted HTTP body"

    # cross-check with tshark + a standard keylog file
    kl = tempfile.NamedTemporaryFile("w", suffix=".keylog", delete=False)
    kl.write(f"CLIENT_RANDOM {cr.hex()} {META['master_secret']}\n")
    kl.close()
    try:
        r = run(["tshark", "-r", os.path.join(PUBLIC, "traffic.pcap"),
                 "-o", f"tls.keylog_file:{kl.name}",
                 "-Y", "http.response", "-T", "fields", "-e", "http.file_data"])
        # tshark may return multiple comma-separated field occurrences
        # (the body plus trailing TLS padding); take the first one.
        first = r.stdout.strip().split(",")[0]
        out = first.replace(":", "").replace("\n", "").replace(" ", "")
        assert out, ("tshark produced no decrypted HTTP body "
                     f"(rc={r.returncode}): {r.stderr[:400]}")
        decoded = bytes.fromhex(out).decode("latin-1")
        assert FLAG in decoded, "tshark decryption did not contain the flag"
    finally:
        os.unlink(kl.name)


def main():
    print(f"Ask Her — verification ({len(PASS) + len(FAIL)} checks)\n")
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        sys.exit(1)


if __name__ == "__main__":
    main()
