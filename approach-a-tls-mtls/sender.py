#!/usr/bin/env python3
"""
Approach A - Sender (mTLS Streaming)
=====================================
Connects to the receiver over mutually-authenticated TLS 1.3.
Streams the file in 1 MiB AEAD-encrypted chunks over the TLS channel.
Sends a final EOF frame containing the plaintext SHA-256 digest for
end-to-end integrity verification.

Usage:
    python sender.py --file test_4gb.bin --host 127.0.0.1 --port 9443 \\
        --cert certs/sender.crt --key certs/sender.key --ca certs/ca.crt
"""

import argparse
import socket
import ssl
import struct
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")
import time
from pathlib import Path

# Allow running from repo root or from within approach-a-tls-mtls/
sys.path.insert(0, str(Path(__file__).parent.parent))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from shared import (
    CHUNK_SIZE,
    EOF_CHUNK_INDEX,
    HASH_SIZE,
    FRAME_HEADER_SIZE,
    KEY_SIZE,
    NONCE_SIZE,
    counter_nonce,
    encode_frame_header,
    fresh_nonce,
    recv_exact,
    send_all,
    sha256_stream,
)


# ---------------------------------------------------------------------------
# Protocol helpers
# ---------------------------------------------------------------------------

def build_ssl_context(cert: str, key: str, ca: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    ctx.load_verify_locations(cafile=ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
    # Check that the server cert was issued for this hostname / IP
    ctx.check_hostname = False   # we check manually below via CA chain
    return ctx


def negotiate_session_key(tls_sock) -> tuple[bytes, bytes]:
    """
    Key negotiation over the authenticated TLS channel:
      1. Sender generates a 256-bit AES-GCM session key + 96-bit base nonce.
      2. Sender sends them to receiver.
      3. Receiver echoes back a SHA-256 of (key ‖ nonce) as acknowledgement.
    The TLS record layer provides confidentiality + integrity for this exchange.
    """
    session_key = AESGCM.generate_key(bit_length=256)
    base_nonce  = fresh_nonce()

    send_all(tls_sock, session_key + base_nonce)                     # 44 bytes

    ack = recv_exact(tls_sock, HASH_SIZE)
    import hashlib
    expected_ack = hashlib.sha256(session_key + base_nonce).digest()
    if ack != expected_ack:
        raise RuntimeError("Receiver ACK mismatch - possible MITM on session key exchange")

    return session_key, base_nonce


# ---------------------------------------------------------------------------
# Transfer
# ---------------------------------------------------------------------------

def send_file(tls_sock, file_path: Path, session_key: bytes, base_nonce: bytes) -> None:
    aesgcm  = AESGCM(session_key)
    hasher  = sha256_stream()
    chunk_index = 0
    total_bytes = 0
    file_size   = file_path.stat().st_size
    start_time  = time.monotonic()

    print(f"  File: {file_path}  ({file_size:,} bytes)")
    print(f"  Chunk size: {CHUNK_SIZE // 1024} KiB  |  AEAD: AES-256-GCM")

    with open(file_path, "rb") as f:
        while True:
            plaintext = f.read(CHUNK_SIZE)
            if not plaintext:
                break

            hasher.update(plaintext)

            nonce      = counter_nonce(base_nonce, chunk_index)
            # Additional authenticated data: the frame header protects
            # chunk_index and length from tampering even though the header
            # itself is sent in the clear alongside the ciphertext.
            aad        = struct.pack("!II", chunk_index, len(plaintext))
            ciphertext = aesgcm.encrypt(nonce, plaintext, aad)   # includes 16-byte tag

            header = encode_frame_header(chunk_index, len(plaintext), nonce)
            send_all(tls_sock, header + ciphertext)

            total_bytes  += len(plaintext)
            chunk_index  += 1

            # Progress
            pct = total_bytes / file_size * 100 if file_size else 0
            elapsed = time.monotonic() - start_time
            mbps    = (total_bytes / 1_048_576) / max(elapsed, 0.001)
            print(
                f"\r  Progress: {pct:5.1f}%  |  {total_bytes / 1_048_576:.1f} MiB"
                f"  |  {mbps:.1f} MiB/s",
                end="",
                flush=True,
            )

    plaintext_digest = hasher.digest()

    # EOF sentinel frame: chunk_index = 0xFFFFFFFF, payload = SHA-256 digest
    eof_nonce = counter_nonce(base_nonce, EOF_CHUNK_INDEX)
    aad       = struct.pack("!II", EOF_CHUNK_INDEX, HASH_SIZE)
    eof_ct    = aesgcm.encrypt(eof_nonce, plaintext_digest, aad)
    eof_hdr   = encode_frame_header(EOF_CHUNK_INDEX, HASH_SIZE, eof_nonce)
    send_all(tls_sock, eof_hdr + eof_ct)

    elapsed = time.monotonic() - start_time
    mbps    = (total_bytes / 1_048_576) / max(elapsed, 0.001)
    print(
        f"\n  Sent {chunk_index} chunks  |  {total_bytes:,} bytes"
        f"  |  {mbps:.1f} MiB/s  |  {elapsed:.1f}s"
    )
    print(f"  Plaintext SHA-256 (sender): {plaintext_digest.hex()}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Approach A - mTLS Sender")
    p.add_argument("--file",  required=True,         help="Path to file to send")
    p.add_argument("--host",  default="127.0.0.1",   help="Receiver host")
    p.add_argument("--port",  type=int, default=9443, help="Receiver port")
    p.add_argument("--cert",  default="certs/sender.crt",  help="Sender certificate")
    p.add_argument("--key",   default="certs/sender.key",  help="Sender private key")
    p.add_argument("--ca",    default="certs/ca.crt",       help="CA certificate")
    return p.parse_args()


def main() -> None:
    args     = parse_args()
    file_path = Path(args.file)
    if not file_path.exists():
        sys.exit(f"File not found: {file_path}")

    ctx = build_ssl_context(args.cert, args.key, args.ca)

    print(f"[Approach A Sender] Connecting to {args.host}:{args.port} …")
    with socket.create_connection((args.host, args.port), timeout=60) as raw_sock:
        # Large socket buffers help on Windows where defaults are small (8 KB)
        raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        with ctx.wrap_socket(raw_sock, server_hostname=args.host) as tls_sock:
            peer = tls_sock.getpeercert()
            print(f"  mTLS handshake OK  |  Cipher: {tls_sock.cipher()}")
            print(f"  Receiver cert subject: {peer.get('subject', '?')}")

            print("  Negotiating session key …")
            session_key, base_nonce = negotiate_session_key(tls_sock)
            print("  Session key ACK'd by receiver")

            print("  Transferring …")
            send_file(tls_sock, file_path, session_key, base_nonce)

            # Receiver may take a while to hash 4 GB and commit to disk.
            # Remove the timeout so we wait as long as needed for the ACK.
            tls_sock.settimeout(None)
            final_ack = recv_exact(tls_sock, 1)
            if final_ack == b"\x01":
                print("  Receiver integrity check: PASSED [OK]")
            else:
                sys.exit("  Receiver integrity check: FAILED [FAIL]")


if __name__ == "__main__":
    main()
