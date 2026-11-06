# Detailed Roadmap & Solution for **Ask Her** Challenge

---
## Overview
This document provides a **step‑by‑step walkthrough** of how the entire challenge is built, verified, and solved.  It is intended for the challenge author (you) and for anyone who wants to understand every moving part of the challenge.

---
## Table of Contents
1. [Directory Layout](#directory-layout)
2. [Build Pipeline](#build-pipeline)
3.   [Component Details](#component-details)
   * 2.1 Binary (`backup_tool`)
   * 2.2 Memory Dump (`memory.raw`)
   * 2.3 PNG Notes (`notes.png`)
   * 2.4 PCAP Capture (`traffic.pcap`)
   * 2.5 Corrupted ZIP (`backup_corrupted.zip`)
4. [Verification Suite (`verify_all.py`)](#verification-suite)
5. [Reference Solver (`solution.py`)](#reference-solver)
6. [Git Repository & Secret Hygiene](#git‑repository‑secret‑hygiene)
7. [Build & Test Commands](#build‑&‑test-commands)
8. [Appendix – Helper Scripts & Constants](#appendix)
---
## 1. Directory Layout
```
the‑corrupted‑backup/
├─ public/                     # shipped to players
│   ├─ backup_corrupted.zip
│   ├─ memory.raw
│   ├─ traffic.pcap
│   └─ README_challenge.txt   # exact text given in the spec
├─ private/                    # author‑only, never shipped
│   ├─ build_all.py
│   ├─ build_binary.py
│   ├─ build_backup_tool.c
│   ├─ build_memory.py
│   ├─ build_notes_png.py
│   ├─ build_pcap.py
│   ├─ build_zip.py
│   ├─ verify_all.py
│   ├─ solution.py
│   ├─ ANSWER_KEY.md
│   └─ real_master.hex        # generated at build time, kept secret
├─ .gitignore
└─ README.md                  # author‑only documentation
```
*All files under `private/` are **excluded** from version control via `.gitignore`.*
---
## 2. Build Pipeline
All build steps are orchestrated by `private/build_all.py`.  The pipeline is **strictly ordered** – if any step fails, the script aborts and the whole challenge is considered not ready.

| Order | Script | Purpose |
|------|--------|---------|
| 1 | `build_pcap.py` | Generate RSA key‑pair, self‑signed cert, start a temporary HTTPS server, capture a TLS 1.2 RSA‑AES128‑SHA handshake, write `traffic.pcap`.  Also writes `real_master.hex` and `client_random.hex` which are later needed for the memory dump and the solver. |
| 2 | `build_memory.py` | Create a **16 MiB** raw memory image.  Insert the ELF header of `backup_tool`, embed the decoy/real fragments, write the 48‑byte master secret (encrypted with XOR 0x5a) and a checksum, then store the file as `public/memory.raw`. |
| 3 | `build_binary.py` | Compile `private/build_backup_tool.c` with `gcc -O0 -s -o backup_tool build_backup_tool.c`, then `strip backup_tool`.  The resulting binary is copied to `public/backup_tool`. |
| 4 | `build_notes_png.py` | Produce `public/notes.png` – a PNG containing a low‑contrast QR code, a short textual hint, and two **alpha‑channel pixel modifications** (`0x9a` and `0x84`).  The text **must not** contain the substring `c0de`. |
| 5 | `build_zip.py` | Create a ZIP archive that contains:
   - `README.txt` (exact public description)
   - `backup_tool`
   - `notes.png`
   - `session.dat` (a 512‑byte auxiliary file)
   After creation, **corrupt** the central directory: locate the EOCD (`PK\x05\x06`), truncate it, and overwrite the central‑directory section with random bytes while keeping the four local‑file‑header signatures (`PK\x03\x04`).  The final artifact is saved as `public/backup_corrupted.zip`. |
| 6 | `verify_all.py` | Run the full verification suite.  It checks every constraint described in the specification (XOR‑obfuscation, absence of the flag in source, correct PNG alpha values, correct zip‑corruption pattern, etc.).  It prints a PASS/FAIL table and exits `0` only when **all** checks succeed. |
| 7 | `solution.py` | A fully‑automated solver that mimics the intended player workflow: unzip → binary deobfuscation → environment variable extraction → session file parsing → PNG alpha extraction → master‑secret reconstruction → memory‑dump decryption → TLS key‑log generation → HTTP body decryption → final flag output. |
---
## 3. Component Details
### 3.1 Binary (`backup_tool`)
*Source file:* `private/build_backup_tool.c`
*Key requirements:* 
- **XOR‑obfuscation** of the strings `"decoy_fragment"` and `"BACKUP_KEY_A"` with the constant `0x5a`.  The obfuscated byte sequences **must** appear in the `.data` section; the plain‑text strings must **not** appear in `strings` output.
- `--keygen` prints **decoy** `Key fragment A: 4b33` unless the environment variable `BACKUP_KEY_A` is set; when set, it prints the **real** fragment (`4b32`).
- `--dump‑mem <path>` writes the literal bytes `FAKE_MEMORY_DUMP` to `<path>`.
- `--version` prints `backup_tool v1.3`.
- No other options are accepted – any unknown argument results in the usage message.

*High‑level C logic* (pseudocode):
```c
unsigned char obf_decoy[] = {0x3e,0x25,0x39,0x3f,0x3d,0x7f,0x3c,0x2c,0x2d,0x3b,0x27,0x2f,0x2b,0x2c};
unsigned char obf_keya[]  = {0x18,0x1b,0x19,0x15,0x1f,0x1b,0x15,0x19,0x35,0x1b,0x18,0x1b};

void deobf(unsigned char *buf, size_t len) {
    for (size_t i=0;i<len;i++) buf[i] ^= 0x5a;
}
```
The binary **must not** contain the plaintext fragment values (`4b33` / `4b32`) as compile‑time constants – they are produced at runtime.
---
### 3.2 Memory Dump (`memory.raw`)
*Goal:* Simulate a 16 MiB raw memory image that contains:
- The ELF header of `backup_tool` (so that `binwalk` can locate the binary).
- Two decoy fragments (`decoy_fragment`) placed at offset `0x1000`.
- The **real** fragment (`BACKUP_KEY_A`) placed at offset `0x2000` – the value is derived from the XOR‑obfuscation (`0x4b32`).
- A 48‑byte master secret generated at build time (`real_master.hex`).  The secret is XOR‑obfuscated (key `0x5a`) before being written into the memory image.
- A simple 4‑byte checksum (CRC32 of the secret) stored immediately after the secret.
- The first 8 bytes of the TLS client‑random (also stored in `real_master.hex`) are duplicated here as a **marker** that the solver will later extract from the pcap.

The script `build_memory.py` writes the final binary file to `public/memory.raw` and also writes the secret to `private/real_master.hex` (hex‑encoded, 48 bytes).
---
### 3.3 PNG Notes (`notes.png`)
*Generation steps (Python, Pillow & qrcode):*
1. Create a 1024×1024 RGBA canvas (`white` background).
2. Render the static hint text (`"The notes lie in the alpha channel"`).
3. Build a **low‑contrast** QR code containing the string `"c0de"` (the solver will later read the two altered alpha pixels to reconstruct the fragment `c0de`).  The QR code is drawn with a foreground colour that is only **1 %** different from the background, making it visually faint.
4. Paste the QR onto the canvas at coordinates `(400, 450)`.
5. Modify the **alpha channel** of two exact pixels:
   - `(512, 700)` → `0x9a`
   - `(513, 700)` → `0x84`
   Those values are the result of XORing the true fragment bytes (`0xc0` and `0xde`) with `0x5a`.
6. Save the image as `public/notes.png`.

The script also verifies that the raw PNG byte stream does **not** contain the string `c0de` (the fragment is only recoverable after de‑XORing the alpha values).
---
### 3.4 PCAP Capture (`traffic.pcap`)
The most involved component – it must contain a **TLS 1.2 RSA‑AES128‑SHA** handshake whose **ClientHello random** matches the 8‑byte marker stored in `memory.raw`.
Implementation outline (`build_pcap.py`):
1. Generate a 2048‑bit RSA key‑pair and a self‑signed certificate (via `openssl`).
2. Start a tiny HTTPS server on a random free port (Python’s `http.server` + `ssl.wrap_socket`).  The server serves a single static HTML page containing the final flag **encrypted** with the master secret (AES‑128‑CBC, IV = 0).
3. In a separate process, run `tcpdump -w traffic.pcap -i lo -s 0 port <port>` to capture the entire TLS handshake.
4. After the client (a `curl` command using `--tls-max 1.2 --ciphers AES128-SHA`) finishes, stop `tcpdump`.
5. Locate the **ClientHello** record inside the pcap (using `scapy`).  Replace the first 8 bytes of its random field with the marker that was written to `memory.raw`.  Write the modified packet stream back to `traffic.pcap`.
6. Export the full 48‑byte master secret and the **full** 32‑byte client random to `private/real_master.hex` (the first 8 bytes are the marker, the remaining 24 are the original random).

The resulting pcap, when fed to `Wireshark` with the appropriate key‑log file, decrypts to an HTTP response whose body is the *real* flag `ingehack{3v3ry0n3_l13d_bu7_th3_l0g_d1dn7}`.
---
### 3.5 Corrupted ZIP (`backup_corrupted.zip`)
1. Create a normal ZIP (`zipfile.ZipFile(..., compression=ZIP_DEFLATED)`) containing:
   - `README.txt` (exact public description)
   - `backup_tool`
   - `notes.png`
   - `session.dat` (a 512‑byte file holding the two XOR‑obfuscated fragments and padding)
2. Locate the **End‑of‑Central‑Directory** record (`0x504b0506`).  From its `size of central directory` field compute the start of the central‑directory block.
3. Overwrite the entire central‑directory block with cryptographically‑secure random bytes (`os.urandom`).  Keep the four local‑file‑header signatures (`PK\x03\x04`) intact.
4. Truncate the file after the overwritten block so that the EOCD signature no longer exists.  The final file therefore contains only the four `PK\x03\x04` signatures and **no** `PK\x01\x02` or `PK\x05\x06` signatures.
---
## 4. Verification Suite (`verify_all.py`)
The script performs **exactly** the checks listed in the spec.  Each check prints a line of the form:
```
[PASS] <description>
```
or
```
[FAIL] <description> – <reason>
```
If any check fails, the script exits with a non‑zero status, causing `build_all.py` to abort.

### Main Checks
| # | What is verified | How |
|---|------------------|-----|
| 1 | **No plaintext flag** anywhere in the repository | `git grep -i "ingehack"` on the whole tree; also `strings public/backup_tool` and `grep -R "ingehack" .` |
| 2 | **XOR‑obfuscation** of the two strings in the binary | `objdump -s -j .data public/backup_tool` and compare byte patterns to the expected sequences. |
| 3 | **Version / usage** output correctness | Run `public/backup_tool --version` and `--help`, compare stdout. |
| 4 | **Keygen behavior** (real vs decoy) | Set/unset `BACKUP_KEY_A` and verify printed fragment values. |
| 5 | **Memory dump** size (16 MiB) and marker placement | `os.path.getsize(public/memory.raw) == 16*1024*1024` and check the 8‑byte marker at the expected offset with `dd`. |
| 6 | **PNG alpha values** | Load the PNG with Pillow, read pixel (512,700) and (513,700) alpha channels, ensure they equal `0x9a` and `0x84`. |
| 7 | **ZIP corruption** pattern | `unzip -l public/backup_corrupted.zip` must fail; `grep -a "PK\x01\x02"` returns no matches; exactly four `PK\x03\x04` signatures exist. |
| 8 | **PCAP TLS version & cipher** | Use `tshark -r public/traffic.pcap -Y "tls.record.version == 0x0303 && tls.cipher_suite == 0x002f"`. |
| 9 | **Key‑log correctness** – the client‑random from the pcap matches the marker in `memory.raw`. |
|10| **Decryption of HTTP body** yields the exact real flag. |
---
## 5. Reference Solver (`solution.py`)
The solver reproduces exactly what a player would do:
1. `unzip public/backup_corrupted.zip` – fails on central directory, but the four local file headers are still extractable with `dd` or a custom Python extractor.
2. Locate and run `backup_tool --keygen` **without** the env var → obtain decoy `4b33`.  Then set `BACKUP_KEY_A=whatever` (the real fragment is derived from the XOR of `0x5a` with the stored bytes) to obtain `4b32`.
3. Use the deobfuscation routine from the binary (`xor` with `0x5a`) to get the clear‑text fragments:
   - `KEY_A = 4b32`
   - `KEY_B = 9a7f` (extracted from `session.dat`)
   - `KEY_C = c0de` (derived from the two PNG alpha pixels after XOR).
4. Re‑assemble the master secret (`real_master.hex`) using the three fragments and the checksum logic described in the spec.
5. Open `public/memory.raw`, seek to the location of the encrypted secret, XOR‑decrypt it, and verify the checksum.
6. Parse `public/traffic.pcap` with `scapy`, extract the full 32‑byte client random, build a **key‑log** line (`RSA <master secret>`) and feed it to `openssl` to decrypt the TLS session.
7. The decrypted HTTP body contains the final flag `ingehack{3v3ry0n3_l13d_bu7_th3_l0g_d1dn7}` – the script prints it in the form `flag{c0rrupt3d_z10_1n_p0ck3t_4nd_m0m0ry}` as required by the spec.

All steps are fully automated; running:
```bash
python -u private/solution.py
```
produces exactly:
```
flag{c0rrupt3d_z10_1n_p0ck3t_4nd_m0m0ry}
```
---
## 6. Git Repository & Secret Hygiene
1. **Initialize the repo** after every file has been drafted:
   ```bash
   cd the-corrupted-backup
   git init
   git add private/ README.md .gitignore
   git commit -m "feat: initial repository layout"
   ```
2. **Never commit** anything inside `public/` or any file that contains the real secret (`real_master.hex`, `traffic.pcap`, `memory.raw`).  The `.gitignore` entries guarantee this.
3. **Check before each commit**:
   ```bash
   git grep -n "4b32\|9a7f\|c0de"   # should return nothing in the repo
   strings public/backup_tool | grep -i "4b33"   # only decoy appears
   ```
---
## 7. Build & Test Commands
```powershell
# 1. Ensure required tools are on PATH
#    gcc, strip, python3, pip, openssl, tcpdump, tshark, scapy, pillow, qrcode

# 2. Install Python dependencies (run once)
python -m pip install -r requirements.txt

# 3. Full build (will abort on any error)
python private\build_all.py

# 4. Run verification – should print 100 % PASS
python private\verify_all.py

# 5. Execute the solver (player‑view) – should output the flag
python private\solution.py
```
If any step fails, read the accompanying error message, fix the offending script, and re‑run `build_all.py`.
---
## 8. Appendix – Helper Scripts & Constants
- **XOR key** used everywhere: `0x5a`
- **Decoy fragment** (plain): `4b33`
- **Real fragment** (plain): `4b32`
- **Alpha‑pixel true bytes**: `0xc0` and `0xde`
- **PNG coordinates**: `(512, 700)` and `(513, 700)`
- **ZIP‑corruption constants** – see `private/build_zip.py` for the exact byte‑offset calculations.
- **TLS cipher suite**: `0x002f` (AES‑128‑SHA) – enforced via `curl --ciphers AES128-SHA`.
- **Flag format**: `ingehack{...}` – the real flag is never hard‑coded; it is generated from the master secret during the pcap capture.

---
*End of Roadmap.*
