#!/usr/bin/env python3
"""
Generate Ed25519 signing keys (sender) and X25519 key-agreement keys (receiver)
for Approach B.  Run once before using Approach B.
"""

import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

KEYS_DIR = Path(__file__).parent.parent / "keys"
KEYS_DIR.mkdir(exist_ok=True)


def save_pem(key, path: Path, public: bool = False) -> None:
    if public:
        data = key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    else:
        data = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    with open(path, "wb") as f:
        f.write(data)
    if not public:
        os.chmod(path, 0o600)
    print(f"  Wrote {path}")


def main() -> None:
    print("=== Generating keys for Approach B ===\n")

    print("Generating sender Ed25519 signing key …")
    ed_priv = Ed25519PrivateKey.generate()
    save_pem(ed_priv,           KEYS_DIR / "sender_ed25519.key")
    save_pem(ed_priv.public_key(), KEYS_DIR / "sender_ed25519.pub", public=True)

    print("Generating receiver X25519 key-agreement key …")
    x25519_priv = X25519PrivateKey.generate()
    save_pem(x25519_priv,           KEYS_DIR / "receiver_x25519.key")
    save_pem(x25519_priv.public_key(), KEYS_DIR / "receiver_x25519.pub", public=True)

    print("\nDone! Keys written to keys/")
    print("Distribute to each peer:")
    print("  Sender needs:   keys/sender_ed25519.key  keys/receiver_x25519.pub")
    print("  Receiver needs: keys/sender_ed25519.pub  keys/receiver_x25519.key")


if __name__ == "__main__":
    main()
