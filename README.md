# README.md

**Ask Her** – Misc/Forensics CTF challenge (Hard)

This repository contains the **author‑only** files required to build and verify the challenge.  All player‑facing artifacts are located under the `public/` directory.

## Directory layout
```
the‑corrupted‑backup/
├─ public/               # shipped to participants
│   ├─ backup_corrupted.zip
│   ├─ memory.raw
│   ├─ traffic.pcap
│   └─ README_challenge.txt
├─ private/              # author‑only, never shipped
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
│   └─ real_master.hex   # generated at build time
├─ .gitignore
└─ README.md
```

*All files under `private/` are excluded from version control via `.gitignore`.*
