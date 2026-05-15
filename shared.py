"""
shared.py - Common constants and helpers used by both approaches.
No secrets live here; this file is safe to commit.
"""

import hashlib
import os
import struct
import tempfile
from pathlib import Path

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CHUNK_SIZE       = 1 * 1024 * 1024   # 1 MiB per chunk
NONCE_SIZE       = 12                 # 96-bit nonce for AES-GCM / ChaCha20-Poly1305
TAG_SIZE         = 16                 # 128-bit AEAD authentication tag
KEY_SIZE         = 32                 # 256-bit symmetric key
HASH_SIZE        = 32                 # SHA-256 digest length (bytes)
HEADER_MAGIC     = b"STXR"           # 4-byte magic to detect protocol mismatch
PROTOCOL_VERSION = 1                  # bump when framing changes

# Frame layout (fixed-size header preceding each encrypted chunk):
#   [4B magic][2B version][4B chunk_index][4B plaintext_len][12B nonce] = 26 bytes
FRAME_HEADER_FMT    = "!4sHII12s"    # big-endian, network order
FRAME_HEADER_SIZE   = struct.calcsize(FRAME_HEADER_FMT)   # 26 bytes

# End-of-stream sentinel: chunk_index == 0xFFFF_FFFF
EOF_CHUNK_INDEX  = 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Framing helpers
# ---------------------------------------------------------------------------

def encode_frame_header(chunk_index: int, plaintext_len: int, nonce: bytes) -> bytes:
    """Pack a fixed-size frame header."""
    assert len(nonce) == NONCE_SIZE
    return struct.pack(
        FRAME_HEADER_FMT,
        HEADER_MAGIC,
        PROTOCOL_VERSION,
        chunk_index,
        plaintext_len,
        nonce,
    )


def decode_frame_header(data: bytes) -> tuple[int, int, bytes]:
    """Unpack a frame header; returns (chunk_index, plaintext_len, nonce)."""
    if len(data) != FRAME_HEADER_SIZE:
        raise ValueError(f"Short frame header: {len(data)} vs {FRAME_HEADER_SIZE}")
    magic, version, chunk_index, plaintext_len, nonce = struct.unpack(
        FRAME_HEADER_FMT, data
    )
    if magic != HEADER_MAGIC:
        raise ValueError(f"Bad magic: {magic!r}")
    if version != PROTOCOL_VERSION:
        raise ValueError(f"Unknown protocol version: {version}")
    return chunk_index, plaintext_len, nonce


def recv_exact(sock, n: int) -> bytes:
    """Read exactly n bytes from sock; raises EOFError on short read."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Connection closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def send_all(sock, data: bytes) -> None:
    """Send all bytes; wraps sock.sendall for clarity."""
    sock.sendall(data)


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def sha256_file(path: Path, *, label: str = "") -> str:
    """Return hex SHA-256 of a file, streaming so it never loads all 4 GB."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK_SIZE), b""):
            h.update(block)
    digest = h.hexdigest()
    if label:
        print(f"  SHA-256 ({label}): {digest}")
    return digest


def sha256_stream() -> "hashlib._Hash":
    """Return a fresh SHA-256 hasher for incremental feeding."""
    return hashlib.sha256()


# ---------------------------------------------------------------------------
# Safe output file helpers
# ---------------------------------------------------------------------------

class SafeOutputFile:
    """
    Write received bytes to a temp file; rename to final path only after
    the caller calls .commit().  Any other exit (exception, explicit abort)
    deletes the temp file - never leaving a partial file under the real name.
    """

    def __init__(self, final_path: Path):
        self.final_path = Path(final_path)
        self.final_path.parent.mkdir(parents=True, exist_ok=True)
        # Create temp file in same directory so rename is atomic
        fd, tmp = tempfile.mkstemp(dir=self.final_path.parent, suffix=".tmp")
        self._fd = fd
        self._tmp = Path(tmp)
        self._fobj = os.fdopen(fd, "wb")
        self._committed = False

    def write(self, data: bytes) -> None:
        self._fobj.write(data)

    def flush(self) -> None:
        self._fobj.flush()
        os.fsync(self._fobj.fileno())

    def commit(self) -> None:
        """Flush, fsync, then atomically rename temp -> final."""
        self.flush()
        self._fobj.close()
        self._tmp.rename(self.final_path)
        self._committed = True
        print(f"  Committed output -> {self.final_path}")

    def abort(self) -> None:
        """Close and delete the temp file."""
        try:
            self._fobj.close()
        except Exception:
            pass
        try:
            self._tmp.unlink(missing_ok=True)
        except Exception:
            pass
        print("  Aborted: temp file deleted.")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if not self._committed:
            self.abort()
        return False  # re-raise exceptions


# ---------------------------------------------------------------------------
# Nonce generation
# ---------------------------------------------------------------------------

def fresh_nonce() -> bytes:
    """Return 12 cryptographically-random bytes for use as an AEAD nonce."""
    return os.urandom(NONCE_SIZE)


def counter_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    """
    Derive a per-chunk nonce by XOR-ing the 4 low bytes of base_nonce with
    chunk_index (big-endian).  This guarantees a unique nonce per chunk
    within a session as long as chunk_index never wraps (at 1 MiB chunks,
    4 GB = 4096 chunks << 2^32).
    """
    assert len(base_nonce) == NONCE_SIZE
    idx_bytes = chunk_index.to_bytes(4, "big")
    # XOR into the last 4 bytes
    derived = bytearray(base_nonce)
    for i in range(4):
        derived[NONCE_SIZE - 4 + i] ^= idx_bytes[i]
    return bytes(derived)
