#!/usr/bin/env python3
"""build_notes_png.py — public/notes.png.

- 1024x1024 RGBA canvas with a short hint ("The notes lie in the alpha channel").
- a deliberately low-contrast QR pattern as visual bait.
- the real fragment bytes (0xc0, 0xde -> hex "c0de") are stored in the alpha
  channel of exactly two pixels, XORed with 0x5a:
      (512,700) = 0x9a  == 0xc0 ^ 0x5a
      (513,700) = 0x84  == 0xde ^ 0x5a
- asserts the raw PNG bytes do not contain the plaintext "c0de".
"""
import os

from PIL import Image, ImageDraw

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
PUBLIC = os.path.join(BASE, "public")
os.makedirs(PUBLIC, exist_ok=True)

XOR_KEY = 0x5A

# ---------------------------------------------------------- tiny QR encoder
GF_EXP = [0] * 512
GF_LOG = [0] * 256
_x = 1
for i in range(255):
    GF_EXP[i] = _x
    GF_LOG[_x] = i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for i in range(255, 512):
    GF_EXP[i] = GF_EXP[i - 255]


def gf_mul(a, b):
    return 0 if a == 0 or b == 0 else GF_EXP[GF_LOG[a] + GF_LOG[b]]


def rs_generator(degree):
    g = [1]
    for i in range(degree):
        g = ([gf_mul(g[0], GF_EXP[i])] +
             [g[j] ^ gf_mul(g[j + 1], GF_EXP[i]) for j in range(len(g) - 1)] +
             [g[-1]])
    return g


def rs_encode(data, degree):
    g = rs_generator(degree)
    res = [0] * degree
    for b in data:
        f = b ^ res[0]
        res = res[1:] + [0]
        if f:
            for j in range(degree):
                res[j] ^= gf_mul(g[j + 1], f)
    return res


def make_qr(text):
    data = text.encode()
    assert len(data) <= 17
    bits = "0100" + format(len(data), "08b") + "".join(format(b, "08b") for b in data)
    cap = 19  # v1-L data codewords
    bits += "0000"
    while len(bits) % 8:
        bits += "0"
    while len(bits) < cap * 8:
        bits += "1110110000010001"   # 0xEC 0x11 pad codewords
    bits = bits[:cap * 8]
    cw = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
    allcw = cw + rs_encode(cw, 7)
    assert len(allcw) == 26

    n = 21
    grid = [[False] * n for _ in range(n)]
    reserved = [[False] * n for _ in range(n)]

    def place(r, c, v):
        grid[r][c] = bool(v)
        reserved[r][c] = True

    def finder(r, c):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                rr, cc = r + dr, c + dc
                if 0 <= rr < n and 0 <= cc < n:
                    on = (0 <= dr <= 6 and 0 <= dc <= 6 and
                          (dr in (0, 6) or dc in (0, 6) or
                           (2 <= dr <= 4 and 2 <= dc <= 4)))
                    place(rr, cc, on)

    finder(0, 0)
    finder(0, n - 7)
    finder(n - 7, 0)
    for i in range(8, n - 8):
        place(6, i, i % 2 == 0)
        place(i, 6, i % 2 == 0)
    place(n - 8, 8, 1)

    fmt = "111011111000100"  # ECC L, mask 0
    fi1 = [(8, i) for i in range(0, 6)] + [(8, 7), (8, 8), (7, 8),
                                           (5, 8), (4, 8), (3, 8),
                                           (2, 8), (1, 8), (0, 8)]
    fi2 = [(i, 8) for i in range(n - 1, n - 8, -1)] + [(8, n - 7), (8, n - 8)]
    for (r, c), b in zip(fi1, fmt):
        place(r, c, b == "1")
    for (r, c), b in zip(fi2, fmt[::-1]):
        place(r, c, b == "1")

    bitstr = "".join(format(c, "08b") for c in allcw)
    idx, up, col = 0, True, n - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(n - 1, -1, -1) if up else range(n)
        for r in rows:
            for c in (col, col - 1):
                if reserved[r][c]:
                    continue
                bit = int(bitstr[idx]) if idx < len(bitstr) else 0
                grid[r][c] = bool(bit ^ ((r + c) % 2 == 0))
                idx += 1
        up = not up
        col -= 2
    return grid


def main():
    qr = make_qr("c0de")

    img = Image.new("RGBA", (1024, 1024), (255, 255, 255, 255))
    d = ImageDraw.Draw(img)
    d.text((80, 60), "The notes lie in the alpha channel", fill=(40, 40, 40, 255))
    d.text((80, 96), "- audit bot, 03:12", fill=(90, 90, 90, 255))

    cell, ox, oy = 18, 400, 450
    for r in range(21):
        for c in range(21):
            if qr[r][c]:
                d.rectangle([ox + c * cell, oy + r * cell,
                             ox + (c + 1) * cell - 1, oy + (r + 1) * cell - 1],
                            fill=(252, 252, 252, 255))

    px = img.load()
    px[512, 700] = (255, 255, 255, 0xC0 ^ XOR_KEY)
    px[513, 700] = (255, 255, 255, 0xDE ^ XOR_KEY)

    out = os.path.join(PUBLIC, "notes.png")
    img.save(out, "PNG")

    raw = open(out, "rb").read()
    assert b"c0de" not in raw, "fragment leaked as plaintext in PNG bytes"

    check = Image.open(out).convert("RGBA").load()
    a1, a2 = check[512, 700][3], check[513, 700][3]
    assert (a1, a2) == (0x9A, 0x84), (a1, a2)
    print(f"[OK] wrote {out} ({os.path.getsize(out)} bytes); "
          f"alpha=({a1:#x},{a2:#x})")


if __name__ == "__main__":
    main()
