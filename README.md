# Secure File Transfer

## Setup

```bash
cd secure-transfer
python -m pip install cryptography
```

## Generate Test File

```bash
python -c "import os; f=open('test_4gb.bin','wb'); [f.write(os.urandom(1024*1024)) for _ in range(4096)]; f.close()"
```

## Generate Keys & Certificates

```bash
python scripts/gen_certs.py
python scripts/gen_keys.py
```

---

## Approach A — mTLS

**Terminal 1 (receiver):**
```bash
python approach-a-tls-mtls/receiver.py \
  --out received_a.bin --port 9443 \
  --cert certs/receiver.crt --key certs/receiver.key --ca certs/ca.crt
```

**Terminal 2 (sender):**
```bash
python approach-a-tls-mtls/sender.py \
  --file test_4gb.bin --host 127.0.0.1 --port 9443 \
  --cert certs/sender.crt --key certs/sender.key --ca certs/ca.crt
```

---

## Approach B — Encrypted Envelope

**Terminal 1 (receiver):**
```bash
python approach-b-encrypted-envelope/receiver.py \
  --out received_b.bin --port 9444 \
  --verify-pub keys/sender_ed25519.pub \
  --recv-key keys/receiver_x25519.key
```

**Terminal 2 (sender):**
```bash
python approach-b-encrypted-envelope/sender.py \
  --file test_4gb.bin --host 127.0.0.1 --port 9444 \
  --sign-key keys/sender_ed25519.key \
  --recv-pub keys/receiver_x25519.pub
```

---

## Verify Integrity

```bash
# Linux / macOS
sha256sum test_4gb.bin received_a.bin received_b.bin

# Windows
certutil -hashfile test_4gb.bin SHA256
certutil -hashfile received_a.bin SHA256
certutil -hashfile received_b.bin SHA256
```

All three hashes must match.