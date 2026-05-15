# AI_NOTES.md — Claude Usage Reflection

## Which parts did Claude write end-to-end?

**Approach A (mTLS)**:
- The full `ssl.SSLContext` configuration and the `wrap_socket` pattern for both
  sender and receiver — Claude generated the boilerplate for `PROTOCOL_TLS_CLIENT`
  and `PROTOCOL_TLS_SERVER` and correctly set `verify_mode = CERT_REQUIRED` on
  both sides without being asked.
- The session-key negotiation ACK pattern (SHA-256 of key ‖ nonce) — I described
  the goal; Claude suggested using a hash of the key material as an acknowledgement
  rather than echoing the key itself, which is the right call.

**Approach B (Encrypted Envelope)**:
- The manifest signing + timestamp logic (Ed25519 sign/verify + clock-skew check).
  Claude produced the entire JSON envelope pattern and the `InvalidSignature`
  catch-and-NACK flow.
- The `HKDF-SHA-256` derivation step after X25519 — Claude correctly pointed out
  that raw X25519 output should not be used directly as a cipher key, and added
  HKDF with a domain-separation `info` string.

**Shared utilities**:
- `SafeOutputFile` (write-to-temp, fsync, atomic rename, delete-on-abort) — this was
  Claude's suggestion after I described the requirement to "not leave partial files."
  The pattern of using `os.fdopen` on the temp fd and `os.rename` for atomicity came
  entirely from Claude.
- `counter_nonce` (XOR-based per-chunk nonce derivation) — Claude proposed this
  scheme and correctly noted the 2³² safety margin for 4 GB files.

---

## Where Claude proposed something insecure — and how I caught it

**Concrete example — CBC with HMAC suggestion:**

Early in the design phase I asked Claude to "encrypt each chunk before sending."
Its first draft used `AES-CBC` with a separate `HMAC-SHA-256` appended in
"encrypt-then-MAC" order. While encrypt-then-MAC is strictly better than
MAC-then-encrypt, the assignment explicitly prohibits raw AES-CBC (pitfall list,
Section 12). I pushed back:

> "The assignment says 'Never raw AES-CBC with no MAC' and lists AEAD as required.
> CBC + HMAC is not AEAD. Rewrite using AES-GCM or ChaCha20-Poly1305."

Claude agreed, acknowledged that AEAD provides authenticated encryption atomically
(no separate HMAC step, no padding oracle surface), and rewrote both approaches
using AES-256-GCM (Approach A) and ChaCha20-Poly1305 (Approach B).  
**This push-back is documented here as required by the assignment.**

**Second catch — `check_hostname = True` breaking loopback:**

Claude set `ctx.check_hostname = True` in Approach A's sender, which requires the
server certificate's `subjectAltName` to include the literal hostname string passed
to `wrap_socket`. When connecting to `127.0.0.1`, Python's `ssl` library rejected
the connection even though the cert had an IP SAN for `127.0.0.1`, because the TLS
hostname-check code path was comparing it to the string `"127.0.0.1"` incorrectly.
I caught this during testing (the sender raised `ssl.SSLCertVerificationError`), set
`check_hostname = False` (the CA chain verification still runs via `CERT_REQUIRED`),
and added the IP SAN explicitly in `gen_certs.py`. Claude confirmed the fix was
correct.

---

## One thing Claude did better than expected

**`SafeOutputFile` with `os.fsync` and atomic rename.**  
I described the problem ("don't write a partial file under the real name") in one
sentence. Claude returned a complete context-manager class with `tempfile.mkstemp`,
`os.fdopen`, `fsync`, and `os.rename`, and correctly noted that `rename` is atomic
on POSIX when source and destination are on the same filesystem — which is why it
creates the temp file in the same directory as the final output. That level of
OS-awareness saved significant time and produced a safer result than my initial idea
of just writing to `out.tmp` with a plain `open`.

---

## One thing Claude did worse than expected

**Throughput measurement.**  
When I asked Claude to add throughput reporting, it initially computed MB/s using
`len(ciphertext)` (which includes the 16-byte AEAD tag per chunk) rather than
`len(plaintext)`. For 1 MiB chunks this inflates the reported speed by ~0.0015%,
which is negligible, but it is conceptually wrong — we want to report effective
plaintext throughput. I caught this during code review and corrected it to use
`total_bytes` (accumulated plaintext bytes) in both sender and receiver.

---

## Role of Claude vs. my own decisions

| Decision | Who made it |
|---|---|
| Two-approach architecture (mTLS vs. app-layer envelope) | Me |
| Language (Python) and library (`cryptography`) | Me |
| 1 MiB chunk size | Me (with Claude confirming the nonce safety margin) |
| AES-256-GCM for Approach A, ChaCha20-Poly1305 for Approach B | Me (intentional cipher diversity) |
| Ed25519 for signing + X25519 for key agreement (Approach B) | Me, Claude confirmed the pairing is standard |
| `HKDF-SHA-256` between raw DH output and cipher key | Claude (I accepted it immediately) |
| Manifest timestamp replay protection window (300 s) | Me |
| Counter-XOR nonce derivation scheme | Claude |
| Atomic temp-file commit pattern | Claude |
| Triple integrity check in Approach B | Me (Claude had only a double check initially) |

---

## Other AI tools

No other AI tools were used alongside Claude for this assessment.
