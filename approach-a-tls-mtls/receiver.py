#!/usr/bin/env python3
"""
Approach A - Receiver (mTLS Streaming)
========================================
Listens for an incoming mutually-authenticated TLS 1.3 connection.
Receives AEAD-encrypted chunks, decrypts, verifies, and writes to a safe
temp file; only renames to the final path after the end-to-end SHA-256
matches the sender's signed digest.

Usage:
    python receiver.py --out received.bin --port 9443 \\
        --cert certs/receiver.crt --key certs/receiver.key --ca certs/ca.crt
"""

import argparse
import hashlib
import socket
import ssl
import struct
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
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


# ---------------------------------------------------------------------------
# Protocol helpers
# ---------------------------------------------------------------------------

def build_ssl_context(cert: str, key: str, ca: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    ctx.load_verify_locations(cafile=ca)
    ctx.verify_mode = ssl.CERT_REQUIRED   # mutual auth - reject connections without a valid client cert
    return ctx


def receive_session_key(tls_sock) -> tuple[bytes, bytes]:
    """
    Receive the 256-bit AES-GCM session key + 96-bit base nonce from sender.
    Echo back SHA-256(key ‖ nonce) as acknowledgement.
    """
    payload     = recv_exact(tls_sock, KEY_SIZE + NONCE_SIZE)   # 44 bytes
    session_key = payload[:KEY_SIZE]
    base_nonce  = payload[KEY_SIZE:]

    ack = hashlib.sha256(session_key + base_nonce).digest()
    send_all(tls_sock, ack)

    return session_key, base_nonce


# ---------------------------------------------------------------------------
# Transfer
# ---------------------------------------------------------------------------

def receive_file(
    tls_sock,
    out_path: Path,
    session_key: bytes,
    base_nonce: bytes,
) -> None:
    aesgcm        = AESGCM(session_key)
    hasher        = sha256_stream()
    chunk_index   = 0
    total_bytes   = 0
    start_time    = time.monotonic()
    sender_digest = None

    print(f"  Output (temp): {out_path}  |  AEAD: AES-256-GCM")

    with SafeOutputFile(out_path) as outf:
        while True:
            # --- Read frame header ---
            hdr_bytes = recv_exact(tls_sock, FRAME_HEADER_SIZE)
            idx, plaintext_len, nonce = decode_frame_header(hdr_bytes)

            # --- Read ciphertext (plaintext_len + 16-byte AEAD tag) ---
            ct_len     = plaintext_len + 16   # 16-byte GCM tag
            ciphertext = recv_exact(tls_sock, ct_len)

            # --- Validate chunk ordering (prevents reorder / replay) ---
            if idx == EOF_CHUNK_INDEX:
                # Last frame: contains encrypted plaintext SHA-256 digest
                expected_nonce = counter_nonce(base_nonce, EOF_CHUNK_INDEX)
                if nonce != expected_nonce:
                    raise ValueError("EOF nonce mismatch - possible replay or reorder")
                aad           = struct.pack("!II", EOF_CHUNK_INDEX, HASH_SIZE)
                sender_digest = aesgcm.decrypt(nonce, ciphertext, aad)
                break
            else:
                if idx != chunk_index:
                    raise ValueError(
                        f"Chunk order violation: expected {chunk_index}, got {idx}"
                    )
                expected_nonce = counter_nonce(base_nonce, chunk_index)
                if nonce != expected_nonce:
                    raise ValueError(f"Nonce mismatch on chunk {chunk_index}")

                aad       = struct.pack("!II", chunk_index, plaintext_len)
                plaintext = aesgcm.decrypt(nonce, ciphertext, aad)

                if len(plaintext) != plaintext_len:
                    raise ValueError("Decrypted length mismatch")

                hasher.update(plaintext)
                outf.write(plaintext)

                total_bytes += len(plaintext)
                chunk_index += 1

                elapsed = time.monotonic() - start_time
                mbps    = (total_bytes / 1_048_576) / max(elapsed, 0.001)
                print(
                    f"\r  Received: {total_bytes / 1_048_576:.1f} MiB"
                    f"  |  {mbps:.1f} MiB/s",
                    end="",
                    flush=True,
                )

        # --- End-to-end integrity check ---
        received_digest = hasher.digest()
        print(f"\n  Received {chunk_index} chunks  |  {total_bytes:,} bytes")
        print(f"  Plaintext SHA-256 (sender):   {sender_digest.hex()}")
        print(f"  Plaintext SHA-256 (receiver): {received_digest.hex()}")

        if received_digest != sender_digest:
            # Abort deletes the temp file automatically via __exit__
            raise ValueError("END-TO-END INTEGRITY CHECK FAILED - file is corrupt or tampered")

        print("  Integrity check: PASSED [OK]")
        outf.commit()   # atomic rename - only now does the file appear under its final name

    send_all(tls_sock, b"\x01")   # ACK to sender

    elapsed = time.monotonic() - start_time
    mbps    = (total_bytes / 1_048_576) / max(elapsed, 0.001)
    print(f"  Transfer complete  |  {mbps:.1f} MiB/s  |  {elapsed:.1f}s")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Approach A - mTLS Receiver")
    p.add_argument("--out",  default="received_a.bin",     help="Output file path")
    p.add_argument("--port", type=int, default=9443,        help="Listen port")
    p.add_argument("--cert", default="certs/receiver.crt", help="Receiver certificate")
    p.add_argument("--key",  default="certs/receiver.key", help="Receiver private key")
    p.add_argument("--ca",   default="certs/ca.crt",        help="CA certificate")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    ctx  = build_ssl_context(args.cert, args.key, args.ca)
    out  = Path(args.out)

    print(f"[Approach A Receiver] Listening on 0.0.0.0:{args.port} …")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", args.port))
        srv.listen(1)

        raw_conn, addr = srv.accept()
        print(f"  Incoming connection from {addr}")
        raw_conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        raw_conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)

        with ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
            peer = tls_conn.getpeercert()
            print(f"  mTLS handshake OK  |  Cipher: {tls_conn.cipher()}")
            print(f"  Sender cert subject: {peer.get('subject', '?')}")

            print("  Receiving session key …")
            session_key, base_nonce = receive_session_key(tls_conn)
            print("  Session key received and ACK'd")

            print("  Receiving file …")
            try:
                receive_file(tls_conn, out, session_key, base_nonce)
            except Exception as e:
                print(f"\n  TRANSFER FAILED: {e}", file=sys.stderr)
                send_all(tls_conn, b"\x00")   # NACK
                sys.exit(1)


if __name__ == "__main__":
    main()
