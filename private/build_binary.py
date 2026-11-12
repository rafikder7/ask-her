#!/usr/bin/env python3
"""build_binary.py — compile public/backup_tool from private/build_backup_tool.c."""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
PUBLIC = os.path.join(BASE, "public")
os.makedirs(PUBLIC, exist_ok=True)

SRC = os.path.join(HERE, "build_backup_tool.c")
OUT = os.path.join(PUBLIC, "backup_tool")

r = subprocess.run(["gcc", "-O0", "-s", "-o", OUT, SRC])
if r.returncode != 0:
    sys.exit("gcc failed")
os.chmod(OUT, 0o755)
# -s already strips, but be explicit/idempotent
subprocess.run(["strip", OUT], check=False)
print(f"[OK] built {OUT} ({os.path.getsize(OUT)} bytes)")
