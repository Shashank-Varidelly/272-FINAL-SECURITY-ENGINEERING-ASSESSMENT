#!/usr/bin/env python3
"""
run_tests.py - End-to-end test runner for both approaches.
By default creates test_file.bin (see TEST_SIZE_MB), runs each approach,
verifies hashes.

Reuse your own file (e.g. test_4gb.bin) and skip regeneration:
  TEST_INPUT=test_4gb.bin python run_tests.py
  PowerShell: $env:TEST_INPUT="test_4gb.bin"; python run_tests.py

For full 4 GB testing without TEST_INPUT, set TEST_SIZE_MB=4096.
"""

import hashlib
import os
import subprocess
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")
import threading
import time
from pathlib import Path

BASE  = Path(__file__).parent
CERTS = BASE / "certs"
KEYS  = BASE / "keys"

TEST_SIZE_MB      = int(os.environ.get("TEST_SIZE_MB", 16))
DEFAULT_TEST_FILE = BASE / "test_file.bin"
PORT_A       = 9443
PORT_B       = 9444

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
RESET  = "\033[0m"
BOLD   = "\033[1m"


def ok(msg):  print(f"{GREEN}[OK] {msg}{RESET}")
def fail(msg): print(f"{RED}[FAIL] {msg}{RESET}"); sys.exit(1)
def info(msg): print(f"{YELLOW}» {msg}{RESET}")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def prepare_test_input() -> tuple[Path, str, int]:
    """
    Returns (input_path, sha256_hex, size_bytes).
    If TEST_INPUT is set to an existing file, that file is used as-is.
    Otherwise writes random data to test_file.bin (size TEST_SIZE_MB).
    """
    explicit = os.environ.get("TEST_INPUT", "").strip()
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            fail(f"TEST_INPUT is not an existing file: {path}")
        path = path.resolve()
        info(f"Using existing test file (skipping generation): {path}")
        digest = sha256(path)
        size_b = path.stat().st_size
        ok(f"Test file ready: {path}  SHA-256={digest[:16]}…  ({size_b / (1024**3):.2f} GiB)")
        return path, digest, size_b

    path = DEFAULT_TEST_FILE
    info(f"Generating {TEST_SIZE_MB} MiB test file at {path} …")
    with open(path, "wb") as f:
        remaining = TEST_SIZE_MB * 1024 * 1024
        while remaining > 0:
            chunk = min(remaining, 4 * 1024 * 1024)
            f.write(os.urandom(chunk))
            remaining -= chunk
    digest = sha256(path)
    ok(f"Test file ready: {path}  SHA-256={digest[:16]}…")
    return path, digest, path.stat().st_size


def setup_pki():
    info("Setting up PKI (certs + keys) …")
    r1 = subprocess.run(
        [sys.executable, str(BASE / "scripts" / "gen_certs.py")],
        capture_output=True, text=True
    )
    if r1.returncode != 0:
        fail(f"gen_certs failed:\n{r1.stderr}")

    r2 = subprocess.run(
        [sys.executable, str(BASE / "scripts" / "gen_keys.py")],
        capture_output=True, text=True
    )
    if r2.returncode != 0:
        fail(f"gen_keys failed:\n{r2.stderr}")
    ok("PKI ready")


def run_approach(
    label,
    receiver_cmd,
    sender_cmd,
    out_file: Path,
    orig_digest: str,
    size_bytes: int,
):
    print(f"\n{BOLD}=== {label} ==={RESET}")
    out_file.unlink(missing_ok=True)

    recv_proc = subprocess.Popen(
        receiver_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    time.sleep(2.0)   # let receiver bind (extra margin on Windows)

    start = time.monotonic()
    send_proc = subprocess.Popen(
        sender_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )

    # Collect both streams concurrently so pipe buffers never fill and deadlock
    send_out_box = [b""]
    recv_out_box = [b""]

    def drain(proc, box):
        box[0], _ = proc.communicate(timeout=600)

    t_send = threading.Thread(target=drain, args=(send_proc, send_out_box))
    t_recv = threading.Thread(target=drain, args=(recv_proc, recv_out_box))
    t_send.start()
    t_recv.start()
    t_send.join(timeout=600)
    t_recv.join(timeout=60)
    elapsed = time.monotonic() - start

    send_out = send_out_box[0].decode("utf-8", errors="replace")
    recv_out = recv_out_box[0].decode("utf-8", errors="replace")

    print("  --- sender output ---")
    print(send_out.strip())
    print("  --- receiver output ---")
    print(recv_out.strip())

    if send_proc.returncode != 0:
        fail(f"{label}: sender exited with code {send_proc.returncode}")
    if recv_proc.returncode != 0:
        fail(f"{label}: receiver exited with code {recv_proc.returncode}")
    if not out_file.exists():
        fail(f"{label}: output file not found: {out_file}")

    received_digest = sha256(out_file)
    if received_digest != orig_digest:
        fail(f"{label}: hash mismatch!\n  sent:     {orig_digest}\n  received: {received_digest}")

    mib = size_bytes / (1024 * 1024)
    mbps = mib / max(elapsed, 0.001)
    ok(f"{label}: transfer complete, hash matches  [{mbps:.1f} MiB/s]")


def main():
    print(f"{BOLD}SecureTransfer End-to-End Test Suite{RESET}\n")

    setup_pki()
    input_path, orig_digest, size_b = prepare_test_input()

    # ---- Approach A ----
    run_approach(
        "Approach A - mTLS Streaming (AES-256-GCM)",
        receiver_cmd=[
            sys.executable,
            str(BASE / "approach-a-tls-mtls" / "receiver.py"),
            "--out",  str(BASE / "received_a.bin"),
            "--port", str(PORT_A),
            "--cert", str(CERTS / "receiver.crt"),
            "--key",  str(CERTS / "receiver.key"),
            "--ca",   str(CERTS / "ca.crt"),
        ],
        sender_cmd=[
            sys.executable,
            str(BASE / "approach-a-tls-mtls" / "sender.py"),
            "--file", str(input_path),
            "--host", "127.0.0.1",
            "--port", str(PORT_A),
            "--cert", str(CERTS / "sender.crt"),
            "--key",  str(CERTS / "sender.key"),
            "--ca",   str(CERTS / "ca.crt"),
        ],
        out_file    = BASE / "received_a.bin",
        orig_digest = orig_digest,
        size_bytes  = size_b,
    )

    # ---- Approach B ----
    run_approach(
        "Approach B - Encrypted Envelope / X25519 + ChaCha20-Poly1305",
        receiver_cmd=[
            sys.executable,
            str(BASE / "approach-b-encrypted-envelope" / "receiver.py"),
            "--out",        str(BASE / "received_b.bin"),
            "--port",       str(PORT_B),
            "--verify-pub", str(KEYS / "sender_ed25519.pub"),
            "--recv-key",   str(KEYS / "receiver_x25519.key"),
        ],
        sender_cmd=[
            sys.executable,
            str(BASE / "approach-b-encrypted-envelope" / "sender.py"),
            "--file",     str(input_path),
            "--host",     "127.0.0.1",
            "--port",     str(PORT_B),
            "--sign-key", str(KEYS / "sender_ed25519.key"),
            "--recv-pub", str(KEYS / "receiver_x25519.pub"),
        ],
        out_file    = BASE / "received_b.bin",
        orig_digest = orig_digest,
        size_bytes  = size_b,
    )

    print(f"\n{BOLD}{GREEN}All tests passed!{RESET}")
    print(f"Original SHA-256:    {orig_digest}")
    print(f"Received A SHA-256:  {sha256(BASE / 'received_a.bin')}")
    print(f"Received B SHA-256:  {sha256(BASE / 'received_b.bin')}")


if __name__ == "__main__":
    main()
