#!/usr/bin/env python3
"""
Approach B - Receiver (Encrypted-Envelope over Plain TCP)
===========================================================
Listens on plain TCP. Authentication happens at the application layer:
  1. Receives a length-prefixed JSON manifest, verifies the sender's
     Ed25519 signature and a recency timestamp (replay protection).
  2. Uses its own X25519 private key + the sender's ephemeral X25519 pub key
     to derive the session key via HKDF-SHA-256.
  3. Decrypts chunks with ChaCha20-Poly1305.
  4. Verifies end-to-end SHA-256 against the signed digest in the manifest.
  5. Commits (renames) the output file only if all checks pass.

Usage:
    python receiver.py --out received_b.bin --port 9444 \\
        --verify-pub keys/sender_ed25519.pub \\
        --recv-key keys/receiver_x25519.key
"""

import argparse
import hashlib
import json
import socket
import struct
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")
import time
from base64 import b64decode
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

from shared import (
    CHUNK_SIZE,
    EOF_CHUNK_INDEX,
    FRAME_HEADER_SIZE,
    HASH_SIZE,
    KEY_SIZE,
    NONCE_SIZE,
    SafeOutputFile,
    counter_nonce,
    decode_frame_header,
    recv_exact,
    send_all,
    sha256_stream,
)

MAX_MANIFEST_SIZE = 4096     # bytes - sanity cap
MAX_CLOCK_SKEW    = 300      # seconds - reject manifests older than 5 min


# ---------------------------------------------------------------------------
# Key helpers
# ---------------------------------------------------------------------------

def load_ed25519_public(path: str) -> Ed25519PublicKey:
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_x25519_private(path: str) -> X25519PrivateKey:
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def derive_session_key(
    our_private: X25519PrivateKey,
    their_public_raw: bytes,
    salt: bytes,
) -> bytes:
    their_pub = X25519PublicKey.from_public_bytes(their_public_raw)
    shared    = our_private.exchange(their_pub)
    hkdf      = HKDF(algorithm=SHA256(), length=KEY_SIZE, salt=salt, info=b"SecureTransfer-B-v1")
    return hkdf.derive(shared)


# ---------------------------------------------------------------------------
# Manifest parsing and verification
# ---------------------------------------------------------------------------

def receive_and_verify_manifest(
    sock,
    verify_pub: Ed25519PublicKey,
) -> dict:
    """
    Read the length-prefixed manifest, verify the Ed25519 signature, check
    timestamp recency, and return the parsed manifest dict.
    Raises on any failure (fail-closed).
    """
    length_bytes = recv_exact(sock, 4)
    length       = struct.unpack("!I", length_bytes)[0]
    if length > MAX_MANIFEST_SIZE:
        raise ValueError(f"Manifest too large: {length} bytes")

    envelope_bytes = recv_exact(sock, length)
    envelope       = json.loads(envelope_bytes)
    body_bytes     = b64decode(envelope["body"])
    sig            = b64decode(envelope["sig_b64"])

    # Verify Ed25519 signature - raises InvalidSignature on failure
    verify_pub.verify(sig, body_bytes)

    manifest  = json.loads(body_bytes)
    timestamp = manifest["timestamp"]
    now       = int(time.time())
    if abs(now - timestamp) > MAX_CLOCK_SKEW:
        raise ValueError(
            f"Manifest timestamp too old or in the future: "
            f"delta={now - timestamp}s  limit={MAX_CLOCK_SKEW}s"
        )

    return manifest


# ---------------------------------------------------------------------------
# Transfer
# ---------------------------------------------------------------------------

def receive_chunks(
    sock,
    out_path: Path,
    session_key: bytes,
    base_nonce: bytes,
    expected_digest: bytes,
    expected_size: int,
) -> None:
    chacha        = ChaCha20Poly1305(session_key)
    hasher        = sha256_stream()
    chunk_index   = 0
    total_bytes   = 0
    start_time    = time.monotonic()
    sender_digest = None

    print(f"  Output (temp): {out_path}")
    print(f"  AEAD: ChaCha20-Poly1305  |  Expected size: {expected_size:,} bytes")

    with SafeOutputFile(out_path) as outf:
        while True:
            hdr_bytes = recv_exact(sock, FRAME_HEADER_SIZE)
            idx, plaintext_len, nonce = decode_frame_header(hdr_bytes)

            ct_len     = plaintext_len + 16   # Poly1305 tag
            ciphertext = recv_exact(sock, ct_len)

            if idx == EOF_CHUNK_INDEX:
                expected_nonce = counter_nonce(base_nonce, EOF_CHUNK_INDEX)
                if nonce != expected_nonce:
                    raise ValueError("EOF nonce mismatch")
                aad           = struct.pack("!II", EOF_CHUNK_INDEX, HASH_SIZE)
                sender_digest = chacha.decrypt(nonce, ciphertext, aad)
                break
            else:
                if idx != chunk_index:
                    raise ValueError(
                        f"Chunk order violation: expected {chunk_index}, got {idx}"
                    )
                expected_nonce = counter_nonce(base_nonce, chunk_index)
                if nonce != expected_nonce:
                    raise ValueError(f"Nonce mismatch at chunk {chunk_index}")

                aad       = struct.pack("!II", chunk_index, plaintext_len)
                plaintext = chacha.decrypt(nonce, ciphertext, aad)

                hasher.update(plaintext)
                outf.write(plaintext)

                total_bytes += len(plaintext)
                chunk_index += 1

                elapsed = time.monotonic() - start_time
                mbps    = (total_bytes / 1_048_576) / max(elapsed, 0.001)
                print(
                    f"\r  {total_bytes / 1_048_576:.1f} MiB  |  {mbps:.1f} MiB/s",
                    end="", flush=True,
                )

        # --- Triple integrity check ---
        received_digest = hasher.digest()
        print(f"\n  Chunks received: {chunk_index}  |  Bytes: {total_bytes:,}")
        print(f"  SHA-256 from manifest (signed): {expected_digest.hex()}")
        print(f"  SHA-256 from ciphertext EOF:    {sender_digest.hex()}")
        print(f"  SHA-256 of received plaintext:  {received_digest.hex()}")

        if received_digest != sender_digest:
            raise ValueError("Plaintext digest does not match in-stream EOF digest")
        if received_digest != expected_digest:
            raise ValueError("Plaintext digest does not match signed manifest digest")
        if total_bytes != expected_size:
            raise ValueError(
                f"Size mismatch: received {total_bytes} vs expected {expected_size}"
            )

        print("  All integrity checks: PASSED [OK]")
        outf.commit()

    elapsed = time.monotonic() - start_time
    mbps    = (total_bytes / 1_048_576) / max(elapsed, 0.001)
    print(f"  Transfer complete  |  {mbps:.1f} MiB/s  |  {elapsed:.1f}s")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Approach B - Encrypted-Envelope Receiver")
    p.add_argument("--out",        default="received_b.bin",          help="Output file path")
    p.add_argument("--port",       type=int, default=9444,             help="Listen port")
    p.add_argument("--verify-pub", default="keys/sender_ed25519.pub",
                   help="Sender Ed25519 public key (PEM)")
    p.add_argument("--recv-key",   default="keys/receiver_x25519.key",
                   help="Receiver X25519 private key (PEM)")
    return p.parse_args()


def main() -> None:
    args       = parse_args()
    verify_pub = load_ed25519_public(args.verify_pub)
    recv_key   = load_x25519_private(args.recv_key)
    out        = Path(args.out)

    print(f"[Approach B Receiver] Listening on 0.0.0.0:{args.port} …")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", args.port))
        srv.listen(1)

        conn, addr = srv.accept()
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        with conn:
            print(f"  Incoming connection from {addr}")
            try:
                print("  Verifying manifest …")
                manifest = receive_and_verify_manifest(conn, verify_pub)
                print("  Ed25519 signature: VALID [OK]  |  Timestamp: OK")

                eph_pub_bytes  = b64decode(manifest["eph_pub_b64"])
                base_nonce     = b64decode(manifest["base_nonce_b64"])
                expected_size  = manifest["file_size"]
                expected_digest = b64decode(manifest["sha256_b64"])

                # Derive session key from our private key + sender's ephemeral pub
                session_key = derive_session_key(recv_key, eph_pub_bytes, salt=base_nonce)

                send_all(conn, b"\x01")   # manifest ACK

                print("  Receiving chunks …")
                receive_chunks(
                    conn, out, session_key, base_nonce, expected_digest, expected_size
                )
                send_all(conn, b"\x01")   # final ACK

            except InvalidSignature:
                print("  Ed25519 signature INVALID - rejecting connection", file=sys.stderr)
                send_all(conn, b"\x00")
                sys.exit(1)
            except Exception as e:
                print(f"\n  TRANSFER FAILED: {e}", file=sys.stderr)
                send_all(conn, b"\x00")
                sys.exit(1)


if __name__ == "__main__":
    main()
