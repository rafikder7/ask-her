# build_all.py
"""Master build script for the *Ask Her* challenge.

The real implementation should call the individual build steps in the exact order
required by the specification (PCAP → memory → binary → PNG → ZIP → verification).
For now this script provides a minimal skeleton that demonstrates the intended
workflow and can be extended later.
"""
import subprocess, sys, os

# Helper to run a command and abort on failure
def run(cmd, description):
    print(f"[RUN] {description}: {cmd}")
    result = subprocess.run(cmd, shell=True)
    if result.returncode != 0:
        sys.exit(f"Failed at: {description}")

def main():
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    os.chdir(base_dir)
    # 1. PCAP
    run('python private\build_pcap.py', 'build PCAP')
    # 2. Memory dump
    run('python private\build_memory.py', 'build memory dump')
    # 3. Compile binary
    run('python private\build_binary.py', 'compile backup_tool')
    # 4. PNG notes
    run('python private\build_notes_png.py', 'build notes PNG')
    # 5. Corrupted ZIP
    run('python private\build_zip.py', 'build corrupted ZIP')
    # 6. Verification
    run('python private\verify_all.py', 'run verification')
    print("\nAll steps completed successfully.")

if __name__ == '__main__':
    main()
