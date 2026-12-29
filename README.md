# Babel Oracle Protocol — Proof of Concept

**Covert Channels via Hybrid Deterministic Oracles**
*Amr Bekkari — ENSA Tanger, Cybersecurity Engineering*

## Overview

This PoC demonstrates a covert communication channel where two parties
(Alice and Bob) can exchange encrypted messages with **zero network
infrastructure** and **zero direct communication** after an initial key exchange.

Both sides derive an identical deterministic keystream from a shared ECDH
secret (SHA-256 counter mode or ChaCha20) with zero network traffic, and
each per-slot seed keys a vetted AEAD (AES-GCM-SIV by default) that provides
message confidentiality and integrity. The "Babel Index" is a polymorphic
covert-addressing layer that maps ciphertext blocks to deterministic
parameters (inspired by Borges' Library of Babel); it is an anti-signature
encoding, **not** a compressor — it expands the data on the wire.

## Architecture

```
Alice                                    Bob
  |                                       |
  |--- ECDH pub key --> [keyserver] <--- ECDH pub key ---|
  |                                       |
  |  (compare safety number out-of-band to rule out MITM)|
  |  K = ECDH(my_priv, peer_pub)         K = ECDH(my_priv, peer_pub)
  |  session_key = HKDF(K, session)      session_key = HKDF(K, session)
  |  slot_seed = HMAC(session_key, T)    slot_seed = HMAC(session_key, T)
  |  aead_key = HKDF(slot_seed)          aead_key = HKDF(slot_seed)
  |                                       |
  |  packet = AEAD_seal(message)          |
  |  params = babel_encode(packet)        |
  |                                       |
  |  --- params via steganography --->    |
  |                                       |
  |           packet  = babel_decode(params)
  |           message = AEAD_open(packet)
```

## Files

| File | Description |
|------|-------------|
| `core.py` | ECDH, HKDF, deterministic keystream, AEAD (AES-GCM-SIV / ChaCha20-Poly1305), safety number, Party |
| `babel.py` | Babel Index construction, reverse lookup, polymorphic encoding |
| `tests.py` | NIST SP 800-22 statistical tests (frequency, runs, entropy, chi²) |
| `demo.py` | Full E2E demonstration with all 7 phases |

## Quick Start

```bash
pip install cryptography
python3 demo.py
```

## Security Properties

| Property | Mechanism |
|----------|-----------|
| Confidentiality | AEAD — AES-GCM-SIV (default) or ChaCha20-Poly1305 |
| Integrity + authenticity | AEAD tag over the AAD = header + sender's public key (binds origin, so a packet can't be reflected to its own sender) |
| Key exchange | ECDH Curve25519 + out-of-band safety-number check (anti-MITM) |
| Key separation | HKDF hierarchy (master → session → slot). **Not** forward secrecy: a compromised master key still exposes past traffic |
| Polymorphism | Babel Index multi-collision (~11 variants per block) |
| Network traffic | **ZERO** in offline mode |

> This is **computational** security (a 32-byte seed), not an information-theoretic
> one-time pad. See `SECURITY_REVIEW.md` for the full threat model and the
> rationale behind each choice.

## Research Context

This is a research prototype for a cybersecurity engineering project.
The primary contribution is the **detection framework** (not included
in this PoC) that identifies oracle channel traffic through behavioral
analysis of API query patterns.

## References

- Stallings, W. (2023). *Cryptography and Network Security*, 8th Ed.
- Shannon, C.E. (1949). Communication Theory of Secrecy Systems.
- Borges, J.L. (1941). The Library of Babel.
- RFC 5869: HKDF. RFC 7748: Curve25519.
- RFC 8439: ChaCha20-Poly1305. RFC 8452: AES-GCM-SIV. NIST SP 800-38D: GCM.
