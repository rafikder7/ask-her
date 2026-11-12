#!/usr/bin/env python3
"""build_all.py — master build for the *Ask Her* challenge.

Order: binary (memory embeds its ELF header) -> pcap (memory mirrors the
client-random marker) -> memory -> png -> zip -> verification.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
os.chdir(BASE)


def run(cmd, description):
    print(f"\n[RUN] {description}: {cmd}")
    r = subprocess.run(cmd, shell=True, cwd=BASE)
    if r.returncode != 0:
        sys.exit(f"Failed at: {description}")


def main():
    run("python3 private/build_binary.py", "compile backup_tool")
    run("python3 private/build_pcap.py", "build pcap (TLS capture + rebuild)")
    run("python3 private/build_memory.py", "build memory dump")
    run("python3 private/build_notes_png.py", "build notes PNG")
    run("python3 private/build_zip.py", "build corrupted ZIP")
    run("python3 private/verify_all.py", "run verification")
    print("\nAll steps completed successfully.")


if __name__ == "__main__":
    main()
