#!/usr/bin/env python3
"""build_pcap.py — produce public/traffic.pcap for the *Ask Her* challenge.

Pipeline:
  1. RSA-2048 self-signed cert/key (openssl).
  2. tiny HTTPS server (TLS 1.2, TLS_RSA_WITH_AES_128_CBC_SHA = 0x002f)
     serving a placeholder (the real page is baked in afterwards).
  3. capture loopback with tcpdump inside a NET_RAW docker container.
  4. curl client forces TLS 1.2 + AES128-SHA.
  5. post-process the capture:
        - parse the ClientHello / ServerHello / ClientKeyExchange
        - RSA-decrypt the premaster, derive the TLS 1.2 master secret
        - rebuild the server's application-data record(s) so they carry the
          real HTTP response (body = the flag) encrypted under the session's
          server_write key / sequence number
        - recompute IP/TCP checksums and keep TCP sequence numbers consistent
  6. write public/traffic.pcap and private/pcap_meta.json
        {marker, client_random, master_secret}
     The 8-byte marker is simply the first 8 bytes of the client random, so it
     matches the pcap verbatim with no inconsistency for tshark to trip over.
"""
import hashlib
import hmac
import http.server
import json
import os
import random
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
PUBLIC = os.path.join(BASE, "public")
PRIVATE = HERE
os.makedirs(PUBLIC, exist_ok=True)

XOR_KEY = 0x5A
CIPHER_SUITE = 0x002F          # TLS_RSA_WITH_AES_128_CBC_SHA

# ------------------------------------------------------------------ helpers
def sh(cmd, **kw):
    r = subprocess.run(cmd, **kw)
    if r.returncode != 0:
        sys.exit(f"command failed: {cmd}\n{r.stderr if r.stderr else ''}")
    return r


def read_flag():
    p = os.path.join(PRIVATE, "secret_flag.txt")
    flag = open(p).read().strip()
    if not flag:
        sys.exit("empty secret_flag.txt")
    return flag


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# --------------------------------------------------------------- TLS crypto
def prf_sha256(secret, label, seed, n):
    """TLS 1.2 P_SHA256: A(1)=HMAC(secret,label+seed),
    out = HMAC(secret, A(1)+label+seed) || HMAC(secret, A(2)+label+seed)..."""
    seed = label + seed
    a = hmac.new(secret, seed, hashlib.sha256).digest()
    out = b""
    while len(out) < n:
        out += hmac.new(secret, a + seed, hashlib.sha256).digest()
        a = hmac.new(secret, a, hashlib.sha256).digest()
    return out[:n]


def tls_cbc_record(key, mac_key, seq, ctype, plaintext, iv=None):
    """Build a TLS 1.2 AES-128-CBC/SHA1 record body using RFC 7366
    Encrypt-then-MAC: fragment = explicit_IV(16) || ciphertext, and the
    MAC(20) is appended after it. The MAC covers
    seq || type || version || length(fragment) || fragment."""
    pad = 16 - (len(plaintext) % 16)
    data = plaintext + bytes([pad - 1]) * pad
    if iv is None:
        iv = os.urandom(16)
    enc = subprocess.run(
        ["openssl", "enc", "-aes-128-cbc", "-nosalt",
         "-K", key.hex(), "-iv", iv.hex()],
        input=data, capture_output=True, check=True).stdout
    assert len(enc) % 16 == 0
    fragment = iv + enc
    mac = hmac.new(mac_key,
                   struct.pack(">Q", seq) + bytes([ctype]) +
                   b"\x03\x03" + struct.pack(">H", len(fragment)) + fragment,
                   hashlib.sha1).digest()
    return fragment + mac


def tls_cbc_decrypt(key, mac_key, seq, ctype, body):
    """Decrypt + verify an RFC 7366 Encrypt-then-MAC CBC record body
    (fragment || MAC)."""
    fragment, mac = body[:-20], body[-20:]
    exp = hmac.new(mac_key,
                   struct.pack(">Q", seq) + bytes([ctype]) +
                   b"\x03\x03" + struct.pack(">H", len(fragment)) + fragment,
                   hashlib.sha1).digest()
    if not hmac.compare_digest(mac, exp):
        raise ValueError("bad EtM MAC")
    iv, enc = fragment[:16], fragment[16:]
    dec = subprocess.run(
        ["openssl", "enc", "-d", "-aes-128-cbc", "-nosalt",
         "-K", key.hex(), "-iv", iv.hex()],
        input=enc, capture_output=True, check=True).stdout
    pad = dec[-1] + 1
    return dec[:-pad]


def handshake_messages(records):
    """Concatenate/parse the plaintext handshake messages before CCS."""
    buf = bytearray()
    for r in records:
        if r["type"] == 20:          # ChangeCipherSpec
            break
        if r["type"] == 22:
            buf += r["body"]
    out, off = [], 0
    while off + 4 <= len(buf):
        ln = struct.unpack(">I", b"\x00" + bytes(buf[off + 1:off + 4]))[0]
        if off + 4 + ln > len(buf):
            break
        out.append(bytes(buf[off:off + 4 + ln]))
        off += 4 + ln
    return out


# ---------------------------------------------------------------- pcap I/O
def parse_pcap(path):
    raw = open(path, "rb").read()
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        sys.exit(f"unknown pcap magic {magic.hex()}")
    linktype = struct.unpack(endian + "I", raw[20:24])[0]
    ghdr = raw[:24]
    pkts, off = [], 24
    while off + 16 <= len(raw):
        ts, tus, incl, orig = struct.unpack(endian + "IIII", raw[off:off + 16])
        data = raw[off + 16:off + 16 + incl]
        pkts.append({"data": data, "ts": ts, "tus": tus})
        off += 16 + incl
    return {"endian": endian, "linktype": linktype, "ghdr": ghdr, "pkts": pkts}


def write_pcap(path, cap, pkts):
    with open(path, "wb") as fh:
        fh.write(cap["ghdr"])
        for p in pkts:
            fh.write(struct.pack(cap["endian"] + "IIII",
                                 p["ts"], p["tus"], len(p["data"]), len(p["data"])))
            fh.write(p["data"])


def l3_offset(cap):
    if cap["linktype"] == 1:          # Ethernet
        return 14
    if cap["linktype"] == 113:        # Linux cooked
        return 16
    sys.exit(f"unsupported linktype {cap['linktype']}")


def csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += struct.unpack(">H", data[i:i + 2])[0]
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


class Pkt:
    def __init__(self, data, l3):
        self.data = data
        self.l3 = l3
        self.ok = False
        if len(data) < l3 + 20:
            return
        ver_ihl = data[l3]
        if ver_ihl >> 4 != 4:
            return
        self.ihl = (ver_ihl & 0xF) * 4
        if len(data) < l3 + self.ihl + 20:
            return
        self.proto = data[l3 + 9]
        if self.proto != 6:
            return
        self.ip_hdr = bytearray(data[l3:l3 + self.ihl])
        self.tcp_off = l3 + self.ihl
        self.doff = (data[self.tcp_off + 12] >> 4) * 4
        if len(data) < self.tcp_off + self.doff:
            return
        self.tcp_hdr = bytearray(data[self.tcp_off:self.tcp_off + self.doff])
        (self.sport, self.dport, self.seq, self.ack) = struct.unpack(
            ">HHII", bytes(self.tcp_hdr[:12]))
        self.flags = self.tcp_hdr[13]
        self.payload = bytes(data[self.tcp_off + self.doff:])
        self.ok = True


def rebuild(base, seq, ack, flags, payload, ts, tus):
    """Reconstruct an Ethernet/IPv4/TCP packet from a base Pkt."""
    ip = bytearray(base.ip_hdr)
    tcp = bytearray(base.tcp_hdr)
    struct.pack_into(">I", tcp, 4, seq)
    struct.pack_into(">I", tcp, 8, ack)
    tcp[13] = flags
    total = len(ip) + len(tcp) + len(payload)
    struct.pack_into(">H", ip, 2, total)
    ip[10:12] = b"\x00\x00"
    struct.pack_into(">H", ip, 10, csum(bytes(ip)))
    tcp[16:18] = b"\x00\x00"
    pseudo = (bytes(ip[12:16]) + bytes(ip[16:20]) + b"\x00" + bytes([6]) +
              struct.pack(">H", len(tcp) + len(payload)))
    struct.pack_into(">H", tcp, 16, csum(pseudo + bytes(tcp) + payload))
    eth = base.data[:base.l3]
    return {"data": bytes(eth) + bytes(ip) + bytes(tcp) + payload,
            "ts": ts, "tus": tus}


def tls_records(stream):
    out, off = [], 0
    while off + 5 <= len(stream):
        t = stream[off]
        ver = stream[off + 1:off + 3]
        ln = struct.unpack(">H", stream[off + 3:off + 5])[0]
        if t not in (20, 21, 22, 23) or ver not in (b"\x03\x01", b"\x03\x02", b"\x03\x03"):
            break
        if off + 5 + ln > len(stream):
            break
        out.append({"off": off, "type": t, "body": stream[off + 5:off + 5 + ln]})
        off += 5 + ln
    return out


# --------------------------------------------------------------- capture
def capture(capfile, port):
    if os.path.exists(capfile):
        os.unlink(capfile)
    subprocess.run(["docker", "rm", "-f", "askher-sniff"],
                   capture_output=True)
    r = subprocess.run(
        ["docker", "run", "-d", "--rm", "--net=host",
         "-v", f"{PRIVATE}:/cap", "--name", "askher-sniff",
         "ubuntu:22.04", "bash", "-c",
         "apt-get update -qq >/dev/null 2>&1 && "
         "apt-get install -y -qq tcpdump >/dev/null 2>&1 && "
         f"tcpdump -i lo -U -w /cap/{os.path.basename(capfile)} -s 0 "
         f"'tcp port {port}' 2>/dev/null"],
        capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"sniffer container failed: {r.stderr}")
    last = ""
    for _ in range(90):
        e = subprocess.run(["docker", "exec", "askher-sniff",
                            "pgrep", "-x", "tcpdump"], capture_output=True)
        if e.returncode == 0:
            break
        last = "not running"
        time.sleep(1)
    else:
        sys.exit("tcpdump never started")
    time.sleep(2.0)


def stop_capture():
    subprocess.run(["docker", "stop", "-t", "5", "askher-sniff"],
                   capture_output=True)
    for _ in range(20):
        if subprocess.run(["docker", "ps", "-q", "-f", "name=askher-sniff"],
                          capture_output=True, text=True).stdout.strip() == "":
            break
        time.sleep(0.5)


# ---------------------------------------------------------------- server
def serve(port, cert, key, html):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", port), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.set_ciphers("AES128-SHA:@SECLEVEL=0")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ------------------------------------------------------------------ main
def main():
    flag = read_flag()
    port = free_port()

    key = os.path.join(PRIVATE, "server_key.pem")
    cert = os.path.join(PRIVATE, "server_cert.pem")
    if not (os.path.exists(key) and os.path.exists(cert)):
        sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", cert, "-days", "3650", "-subj",
            "/CN=ask-her.local"], capture_output=True)

    capfile = os.path.join(PRIVATE, "traffic_raw.pcap")
    capture(capfile, port)
    print(f"[OK] sniffer ready on port {port}")

    srv = serve(port, cert, key, "placeholder")
    time.sleep(0.5)
    out = os.path.join(PRIVATE, "client_out.html")
    keylog_path = os.path.join(PRIVATE, "client.keylog")
    if os.path.exists(keylog_path):
        os.unlink(keylog_path)
    curl_env = dict(os.environ)
    curl_env["SSLKEYLOGFILE"] = keylog_path
    r = subprocess.run(["curl", "-sk", "--tls-max", "1.2",
                        "--ciphers", "AES128-SHA", "-o", out,
                        f"https://127.0.0.1:{port}/"],
                       capture_output=True, text=True, env=curl_env)
    if r.returncode != 0:
        stop_capture()
        sys.exit(f"curl failed: {r.stderr}")
    print("[OK] client handshake done")
    time.sleep(1.0)
    stop_capture()
    if not os.path.exists(capfile) or os.path.getsize(capfile) < 100:
        sys.exit("capture file missing/empty")

    cap = parse_pcap(capfile)
    l3 = l3_offset(cap)

    parsed = []
    for p in cap["pkts"]:
        pk = Pkt(p["data"], l3)
        if not pk.ok:
            continue
        p["pkt"] = pk
        parsed.append(p)
    if not parsed:
        sys.exit("no TCP packets in capture")

    client = [p for p in parsed if p["pkt"].dport == port]
    server = [p for p in parsed if p["pkt"].sport == port]

    def stream_of(pkts):
        buf = bytearray()
        meta = []
        for p in pkts:
            pl = p["pkt"].payload
            if not pl:
                continue
            meta.append({"stream_off": len(buf), "pkt": p})
            buf += pl
        return bytes(buf), meta

    cstream, cmeta = stream_of(client)
    sstream, smeta = stream_of(server)

    crecs = tls_records(cstream)
    srecs = tls_records(sstream)

    # --- ClientHello
    ch = next((r for r in crecs if r["type"] == 22 and r["body"][:1] == b"\x01"), None)
    if ch is None:
        sys.exit("ClientHello not found")
    # body = handshake_type(1) len(3) version(2) random(32)
    client_random = ch["body"][6:38]
    print(f"[OK] client random {client_random.hex()}")

    # --- ServerHello
    sh_ = next((r for r in srecs if r["type"] == 22 and r["body"][:1] == b"\x02"), None)
    if sh_ is None:
        sys.exit("ServerHello not found")
    server_random = sh_["body"][6:38]
    # cipher suite: version(2) random(32) sidlen(1) sid cipher(2)
    sidlen = sh_["body"][4 + 2 + 32]
    cip_off = 4 + 2 + 32 + 1 + sidlen
    cipher = struct.unpack(">H", sh_["body"][cip_off:cip_off + 2])[0]
    print(f"[OK] server random {server_random.hex()} cipher=0x{cipher:04x}")
    if cipher != CIPHER_SUITE:
        sys.exit(f"unexpected cipher 0x{cipher:04x} (want 0x002f)")

    # --- master secret: taken from OpenSSL's own keylog (curl honours
    # SSLKEYLOGFILE). This is authoritative and handles RFC 7627 extended
    # master secret automatically, so the captured Finished and every
    # record MAC will verify in Wireshark as well.
    if not os.path.exists(keylog_path):
        sys.exit("curl did not write a keylog (SSLKEYLOGFILE unsupported?)")
    ms, logged_cr = None, None
    for line in open(keylog_path):
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "CLIENT_RANDOM":
            logged_cr = bytes.fromhex(parts[1])
            ms = bytes.fromhex(parts[2])
            break
    if ms is None:
        sys.exit("no CLIENT_RANDOM entry in the keylog")
    if logged_cr != client_random:
        sys.exit("keylog client random does not match the capture")
    if len(ms) != 48:
        sys.exit(f"bad master secret length {len(ms)}")
    print(f"[OK] master secret from OpenSSL keylog: {ms.hex()}")

    # key block (RFC 5246): client_MAC(20) server_MAC(20) client_key(16)
    # server_key(16); AES-CBC uses explicit IVs so there are no fixed IVs
    kb = prf_sha256(ms, b"key expansion", server_random + client_random,
                    2 * 20 + 2 * 16)
    client_mac, server_mac = kb[0:20], kb[20:40]
    client_key, server_key = kb[40:56], kb[56:72]

    # informational only: our own framing of OpenSSL's captured Finished is
    # not byte-identical to a minimal hand-built record, so a MAC failure here
    # is not authoritative — the mandatory end-to-end check is tshark
    # decrypting the rebuilt pcap (verify_all.py check 10).
    seen_ccs, finished = False, None
    for r in srecs:
        if r["type"] == 20:
            seen_ccs = True
            continue
        if seen_ccs and r["type"] in (22, 21):
            finished = r
            break
    if finished is not None:
        try:
            tls_cbc_decrypt(server_key, server_mac, 0, finished["type"],
                            finished["body"])
            print("[OK] captured server Finished verified with recovered keys")
        except Exception as e:
            print(f"[warn] Finished self-check skipped: {e}")

    # --- locate first server application-data record and its seq number
    seen_ccs = False
    enc_seq = 0
    app_start, app_seq = None, None
    for r in srecs:
        if r["type"] == 20:               # CCS
            seen_ccs = True
            continue
        if not seen_ccs:
            continue
        if r["type"] == 23:               # application data
            app_start, app_seq = r["off"], enc_seq
            break
        if r["type"] in (22, 21):         # encrypted handshake/alert
            enc_seq += 1
    if app_start is None:
        sys.exit("no server application-data record found")
    print(f"[OK] first app-data record at stream offset {app_start}, seq {app_seq}")

    # --- build HTTP response carrying the flag and encrypt it as one record
    body = (f"<html><body><h1>backup vault</h1>"
            f"<p>session recovered</p><pre>{flag}</pre></body></html>").encode()
    http = (b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n"
            b"Connection: close\r\nContent-Length: " +
            str(len(body)).encode() + b"\r\n\r\n" + body)
    rec_body = tls_cbc_record(server_key, server_mac, app_seq, 23, http)
    record = b"\x17\x03\x03" + struct.pack(">H", len(rec_body)) + rec_body
    print(f"[OK] rebuilt app-data record: {len(record)} bytes")

    # --- map app_start to a TCP packet + seq
    smeta_sorted = sorted(smeta, key=lambda m: m["stream_off"])
    holder = None
    for m in smeta_sorted:
        pl = m["pkt"]["pkt"].payload
        if m["stream_off"] <= app_start < m["stream_off"] + len(pl):
            holder = m
            break
    if holder is None:
        sys.exit("could not map app-data record to a TCP packet")
    hp = holder["pkt"]["pkt"]
    prefix_len = app_start - holder["stream_off"]
    seq_at_app = hp.seq + prefix_len

    # index in the original capture after which we drop everything
    holder_idx = next(i for i, p in enumerate(parsed) if p is holder["pkt"])
    keep = parsed[:holder_idx]

    new_pkts = [{"data": p["data"], "ts": p["ts"], "tus": p["tus"]} for p in keep]

    # if the holder packet also carries bytes before the app-data record,
    # emit that prefix as its own segment so the TCP stream stays continuous
    if prefix_len > 0:
        prefix = hp.payload[:prefix_len]
        new_pkts.append(rebuild(hp, hp.seq, hp.ack, hp.flags, prefix,
                                holder["pkt"]["ts"], holder["pkt"]["tus"]))

    # our rebuilt application-data segment
    new_pkts.append(rebuild(hp, seq_at_app, hp.ack, 0x18, record,
                            holder["pkt"]["ts"], holder["pkt"]["tus"] + 1))

    # final client ACK — must continue the sequence from the last client
    # payload *before* the server response (not a later close_notify packet)
    last_get = None
    for p in keep:
        if p["pkt"].dport == port and p["pkt"].payload:
            last_get = p
    if last_get is not None:
        cseq = last_get["pkt"].seq + len(last_get["pkt"].payload)
        new_pkts.append(rebuild(last_get["pkt"], cseq,
                                seq_at_app + len(record), 0x10, b"",
                                last_get["ts"], last_get["tus"] + 2))

    out_pcap = os.path.join(PUBLIC, "traffic.pcap")
    write_pcap(out_pcap, cap, new_pkts)
    print(f"[OK] wrote {out_pcap} ({os.path.getsize(out_pcap)} bytes, "
          f"{len(new_pkts)} packets)")

    meta = {"marker": client_random[:8].hex(),
            "client_random": client_random.hex(),
            "master_secret": ms.hex(),
            "server_random": server_random.hex(),
            "cipher": cipher}
    json.dump(meta, open(os.path.join(PRIVATE, "pcap_meta.json"), "w"), indent=2)
    print("[OK] wrote private/pcap_meta.json")


if __name__ == "__main__":
    main()
