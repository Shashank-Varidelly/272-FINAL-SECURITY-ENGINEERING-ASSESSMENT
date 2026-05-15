#!/usr/bin/env python3
"""
Approach B - Sender (Encrypted-Envelope over Plain TCP)
=========================================================
Architectural difference from Approach A:
  - NO TLS.  The TCP channel is plain, intentionally untrusted.
  - Authentication: Ed25519 signing keys (pre-distributed, not certs).
  - Key exchange: X25519 ephemeral ECDH produces a per-session shared secret;
    ChaCha20-Poly1305 (AEAD) encrypts every chunk.
  - A manifest - signed by the sender's long-term Ed25519 key - is sent first.
    It contains the session X25519 public key, the base nonce, the file size,
    the expected SHA-256 digest, and a timestamp (replay protection).
  - This is "application-layer security": the file is protected even if TCP
    were replaced by HTTP/FTP/object-store upload.

Usage:
    python sender.py --file test_4gb.bin --host 127.0.0.1 --port 9444 \\
        --sign-key keys/sender_ed25519.key \\
        --recv-pub keys/receiver_x25519.pub
"""

import argparse
import hashlib
import json
import os
import socket
import struct
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")
import time
from base64 import b64decode, b64encode
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization

from shared import (
    CHUNK_SIZE,
    EOF_CHUNK_INDEX,
    FRAME_HEADER_SIZE,
    HASH_SIZE,
    KEY_SIZE,
    NONCE_SIZE,
    SafeOutputFile,
    counter_nonce,
    encode_frame_header,
    fresh_nonce,
    recv_exact,
    send_all,
    sha256_stream,
)


# ---------------------------------------------------------------------------
# Key helpers
# ---------------------------------------------------------------------------

def load_ed25519_private(path: str) -> Ed25519PrivateKey:
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_x25519_public(path: str) -> X25519PublicKey:
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def derive_session_key(
    our_private: X25519PrivateKey,
    their_public: X25519PublicKey,
    salt: bytes,
) -> bytes:
    """
    X25519 DH -> HKDF-SHA-256 -> 32-byte ChaCha20-Poly1305 key.
    HKDF salt = base_nonce (fresh per session) to bind the key to this session.
    """
    shared = our_private.exchange(their_public)
    hkdf   = HKDF(algorithm=SHA256(), length=KEY_SIZE, salt=salt, info=b"SecureTransfer-B-v1")
    return hkdf.derive(shared)


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------

def build_and_sign_manifest(
    eph_pub_bytes: bytes,
    base_nonce: bytes,
    file_size: int,
    plaintext_digest: bytes,
    sign_key: Ed25519PrivateKey,
) -> bytes:
    """
    Build a JSON manifest and sign it with the sender's Ed25519 long-term key.
    The receiver checks this signature before accepting any ciphertext.
    """
    manifest = {
        "version":         1,
        "timestamp":       int(time.time()),          # replay protection
        "eph_pub_b64":     b64encode(eph_pub_bytes).decode(),
        "base_nonce_b64":  b64encode(base_nonce).decode(),
        "file_size":       file_size,
        "sha256_b64":      b64encode(plaintext_digest).decode(),
    }
    body     = json.dumps(manifest, sort_keys=True).encode()
    sig      = sign_key.sign(body)
    envelope = {
        "body":    b64encode(body).decode(),
        "sig_b64": b64encode(sig).decode(),
    }
    return json.dumps(envelope).encode()


# ---------------------------------------------------------------------------
# Transfer
# ---------------------------------------------------------------------------

def send_chunks(
    sock,
    file_path: Path,
    session_key: bytes,
    base_nonce: bytes,
    plaintext_digest: bytes,
) -> None:
    chacha    = ChaCha20Poly1305(session_key)
    chunk_index = 0
    total_bytes = 0
    file_size   = file_path.stat().st_size
    start_time  = time.monotonic()

    print(f"  File: {file_path}  ({file_size:,} bytes)")
    print(f"  AEAD: ChaCha20-Poly1305  |  Chunk: {CHUNK_SIZE // 1024} KiB")

    with open(file_path, "rb") as f:
        while True:
            plaintext = f.read(CHUNK_SIZE)
            if not plaintext:
                break

            nonce      = counter_nonce(base_nonce, chunk_index)
            aad        = struct.pack("!II", chunk_index, len(plaintext))
            ciphertext = chacha.encrypt(nonce, plaintext, aad)

            header = encode_frame_header(chunk_index, len(plaintext), nonce)
            send_all(sock, header + ciphertext)

            total_bytes  += len(plaintext)
            chunk_index  += 1

            elapsed = time.monotonic() - start_time
            mbps    = (total_bytes / 1_048_576) / max(elapsed, 0.001)
            pct     = total_bytes / file_size * 100 if file_size else 0
            print(
                f"\r  {pct:5.1f}%  |  {total_bytes / 1_048_576:.1f} MiB  |  {mbps:.1f} MiB/s",
                end="", flush=True,
            )

    # EOF sentinel: encrypted digest
    eof_nonce = counter_nonce(base_nonce, EOF_CHUNK_INDEX)
    aad       = struct.pack("!II", EOF_CHUNK_INDEX, HASH_SIZE)
    eof_ct    = chacha.encrypt(eof_nonce, plaintext_digest, aad)
    eof_hdr   = encode_frame_header(EOF_CHUNK_INDEX, HASH_SIZE, eof_nonce)
    send_all(sock, eof_hdr + eof_ct)

    elapsed = time.monotonic() - start_time
    mbps    = (total_bytes / 1_048_576) / max(elapsed, 0.001)
    print(f"\n  Sent {chunk_index} chunks  |  {total_bytes:,} bytes  |  {mbps:.1f} MiB/s")
    print(f"  Plaintext SHA-256 (sender): {plaintext_digest.hex()}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Approach B - Encrypted-Envelope Sender")
    p.add_argument("--file",      required=True,               help="File to send")
    p.add_argument("--host",      default="127.0.0.1",         help="Receiver host")
    p.add_argument("--port",      type=int, default=9444,       help="Receiver port")
    p.add_argument("--sign-key",  default="keys/sender_ed25519.key",
                   help="Sender Ed25519 signing key (PEM)")
    p.add_argument("--recv-pub",  default="keys/receiver_x25519.pub",
                   help="Receiver X25519 public key (PEM)")
    return p.parse_args()


def main() -> None:
    args      = parse_args()
    file_path = Path(args.file)
    if not file_path.exists():
        sys.exit(f"File not found: {file_path}")

    sign_key  = load_ed25519_private(args.sign_key)
    recv_pub  = load_x25519_public(args.recv_pub)

    # Hash the file before connecting so the manifest is complete
    print("[Approach B Sender] Computing file digest …")
    start = time.monotonic()
    hasher = sha256_stream()
    with open(file_path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK_SIZE), b""):
            hasher.update(block)
    plaintext_digest = hasher.digest()
    print(f"  SHA-256: {plaintext_digest.hex()}  ({time.monotonic()-start:.1f}s)")

    # Ephemeral X25519 key pair (forward secrecy: each session uses a fresh pair)
    eph_priv      = X25519PrivateKey.generate()
    eph_pub       = eph_priv.public_key()
    eph_pub_bytes = eph_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    base_nonce    = fresh_nonce()

    # Derive the session key from ephemeral DH
    session_key   = derive_session_key(eph_priv, recv_pub, salt=base_nonce)

    # Build signed manifest
    file_size  = file_path.stat().st_size
    manifest   = build_and_sign_manifest(
        eph_pub_bytes, base_nonce, file_size, plaintext_digest, sign_key
    )

    print(f"[Approach B Sender] Connecting to {args.host}:{args.port} …")
    with socket.create_connection((args.host, args.port), timeout=60) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        # Send manifest length-prefixed (4-byte BE uint32) then manifest JSON
        send_all(sock, struct.pack("!I", len(manifest)) + manifest)
        print(f"  Manifest sent ({len(manifest)} bytes, Ed25519-signed)")

        # Wait for receiver ACK (1 byte: 0x01 = manifest verified)
        ack = recv_exact(sock, 1)
        if ack != b"\x01":
            sys.exit("  Receiver rejected manifest (wrong key or replay?)")
        print("  Manifest verified by receiver")

        print("  Transferring …")
        send_chunks(sock, file_path, session_key, base_nonce, plaintext_digest)

        # Receiver may take a while to hash 4 GB — wait without timeout
        sock.settimeout(None)
        final = recv_exact(sock, 1)
        if final == b"\x01":
            print("  Receiver end-to-end integrity check: PASSED [OK]")
        else:
            sys.exit("  Receiver end-to-end integrity check: FAILED [FAIL]")


if __name__ == "__main__":
    main()
