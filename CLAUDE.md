# Babel Oracle Protocol — Complete System Documentation

> This document is designed for an AI assistant (Claude) to fully understand the codebase,
> architecture, design decisions, cryptographic rationale, and extension points.
> Read this BEFORE modifying any file.

---

> **PROTOCOL v2 (AEAD) — READ THIS FIRST.** Message encryption was migrated
> from a hand-rolled XOR-keystream + HMAC frame to a standard **AEAD**
> (AES-GCM-SIV by default, ChaCha20-Poly1305 optional), and the key exchange
> gained an out-of-band **safety number** for MITM detection. The wire format
> is now `version(1=0x02) || slot_ts(8) || algo(1) || nonce(12) || AEAD(ct+tag)`
> with the 22-byte header bound as associated data; the old `BABEL01`
> MAGIC/HMAC frame and **all** legacy decrypt fallbacks were removed (one
> format only). The deterministic per-slot keystream (SHA-256 CTR / ChaCha20)
> is retained **only** for statistical validation and the covert-addressing
> layer — it no longer encrypts messages. "Forward secrecy" in this document
> means **key separation**, not true PFS. See `SECURITY_REVIEW.md` for the
> threat model and rationale. Sections 5–11 and Phases 2–4 below reflect v2.

---

## 1. Project Identity

| Field | Value |
|-------|-------|
| **Name** | Babel Oracle Protocol |
| **Author** | Amr Bekkari |
| **Affiliation** | ENSA Tanger, Cybersecurity Engineering (GCYS2) |
| **Purpose** | Research PoC for a covert communication channel using deterministic oracles |
| **Status** | Functional prototype — offline SHA-256 CTR mode operational |
| **License** | Academic research — not for production deployment |

---

## 2. One-Paragraph Summary

Two parties (Alice and Bob) exchange ECDH public keys once via any channel, then compare a short safety number out-of-band to rule out a man-in-the-middle. From the shared secret, both independently derive identical keystreams using SHA-256 in counter mode (or ChaCha20) — zero network traffic required. Each per-slot seed keys a standard AEAD (AES-GCM-SIV by default, ChaCha20-Poly1305 optional) that encrypts and authenticates the message, with the packet header bound as associated data; the ciphertext is indistinguishable from random noise. An optional Babel Index maps ciphertext byte blocks to deterministic function parameters, enabling polymorphic covert addressing (same message → different parameters each time); it expands rather than compresses the data. The only thing transmitted between parties is the ciphertext blob — pure noise that can travel via any steganographic micro-channel.

---

## 3. File Map

```
babel-oracle/
├── babel_oracle.py    # Standalone interactive CLI app (single-file, all-in-one)
├── core.py            # Crypto primitives: ECDH, HKDF, SHA-256 CTR, XOR, Party
├── babel.py           # Babel Index: reverse lookup table, polymorphic codec
├── transport.py       # Automatic transport layer: shared folder, TCP socket, Node
├── tests.py           # NIST SP 800-22 statistical quality tests
├── demo.py            # Full E2E demo script (non-interactive, prints results)
├── build_windows.bat  # PyInstaller build script for Windows .exe
├── run.bat            # Quick-run script (requires Python)
├── requirements.txt   # Python dependencies
└── README.md          # User-facing documentation
```

### File Dependency Graph

```
babel_oracle.py  ← standalone, imports nothing from the project (self-contained)

demo.py
  ├── core.py     (Party, KeyPair, SHA256_CTR_OTP, xor_bytes, derive_*)
  ├── babel.py    (BabelConfig, BabelIndex, BabelCodec)
  └── tests.py    (run_all_tests, entropy_per_byte)

transport.py
  └── core.py     (KeyPair, Party)

tests.py
  └── core.py     (SHA256_CTR_OTP)

babel.py
  └── (no internal imports — uses only stdlib: hashlib, struct, time, random)

core.py
  └── cryptography.hazmat  (X25519, serialization, ChaCha20/Cipher [keystream], AESGCMSIV + ChaCha20Poly1305 [AEAD], InvalidTag)
```

**Critical**: `babel_oracle.py` is a COMPLETE COPY of all logic — it duplicates `core.py` functions inline so it can be packaged as a single-file executable. If you modify crypto logic, you MUST update BOTH `core.py` AND the corresponding section in `babel_oracle.py`.

---

## 4. Protocol Phases — Detailed

### Phase 0: Key Exchange (one-time setup)

```
Alice                          Bob
  |                              |
  | generate X25519 keypair      | generate X25519 keypair
  | (x_A, Y_A = x_A * G)        | (x_B, Y_B = x_B * G)
  |                              |
  |--- Y_A --> [any channel] --> |  (public key is not secret)
  |<-- Y_B -- [any channel] --- |
  |                              |
  | K = x_A * Y_B               | K = x_B * Y_A
  | (identical via ECDH)         | (identical via ECDH)
```

**Implementation**: `core.py` → `KeyPair.generate()`, `KeyPair.derive_shared_secret()`

**Key storage** (in `babel_oracle.py`):
- Identity: `~/.babel-oracle/{name}.identity.json` — contains base64(private + public)
- Peer: `~/.babel-oracle/{name}.peer.json` — contains base64(public only)

**Security note**: X25519 (Curve25519) is used instead of P-256 because:
- Constant-time implementation (no timing side channels)
- 128-bit security level
- Simpler API (no point validation needed)
- Used by Signal, WireGuard, TLS 1.3

### Phase 1: Key Derivation Hierarchy

```
shared_secret (32 bytes, from ECDH)
    │
    ├── HKDF-Extract(salt="babel-oracle-v1-salt", ikm=shared_secret)
    │       → PRK (32 bytes)
    │
    ├── HKDF-Expand(PRK, info="babel-oracle-master-key", len=32)
    │       → master_key (32 bytes, permanent)
    │
    ├── HKDF-Extract(master_key, info="babel-session-" || session_id_be64)
    │   HKDF-Expand → session_key (32 bytes, changes per session)
    │
    └── HMAC-SHA256(session_key, timestamp_be64)
            → slot_seed (32 bytes, changes per time slot)
```

**Implementation**: `core.py` → `derive_master_key()`, `derive_session_key()`, `derive_slot_seed()`

**Session ID convention**: Currently uses `int(YYYYMMDD)` as session_id (e.g., 20260315). This means a new session key is derived daily. Can be changed to hourly, weekly, or any granularity.

**Time slot**: Currently 60-second slots (`timestamp // 60 * 60`). The slot timestamp is prepended to the ciphertext (8 bytes, big-endian) so the receiver knows which slot to use for decryption.

**Slot independence (NOT forward secrecy)**: Compromising one `slot_seed_T` reveals nothing about another `slot_seed_{T-1}` because HMAC-SHA256 is a PRF. But the whole hierarchy derives from a *static* ECDH secret: an adversary who later recovers `master_key` can recompute every session and slot key and decrypt archived traffic. This is key separation, not PFS — see §6 and SECURITY_REVIEW.md.

### Phase 2: Deterministic Keystream (SHA-256 Counter Mode / ChaCha20)

NOTE (v2): this keystream is the offline "oracle" both parties agree on. It is used for statistical validation (NIST suite) and the covert-addressing layer — it is **NOT** the message cipher anymore; message confidentiality/integrity is the AEAD's job (Phase 3). The AEAD is selected per-party via `Party(aead="aes-gcm-siv")` or `Party(aead="chacha20-poly1305")`. Two keystream backends exist, via `get_otp_generator(seed, backend="sha256-ctr"|"chacha20")`:

**Backend 1: SHA-256 CTR (default)**
```
slot_seed (32 bytes)
    │
    ├── SHA-256(slot_seed || 0x0000000000000000) → block_0 (32 bytes)
    ├── SHA-256(slot_seed || 0x0000000000000001) → block_1 (32 bytes)
    ├── SHA-256(slot_seed || 0x0000000000000002) → block_2 (32 bytes)
    │   ...
    └── SHA-256(slot_seed || counter_N)          → block_N (32 bytes)

    OTP = block_0 || block_1 || ... || block_N (truncated to message length)
```

**Backend 2: ChaCha20 (~100× faster)**
```
slot_seed (32 bytes)
    │
    ├── key   = HKDF-Expand(slot_seed, info="chacha20-key",   len=32)
    ├── nonce = HKDF-Expand(slot_seed, info="chacha20-nonce", len=16)
    │
    └── OTP = ChaCha20(key, nonce).encrypt(zeros(length))
```

**Implementation**: `core.py` → `SHA256_CTR_OTP`, `ChaCha20_OTP`, `get_otp_generator(seed, backend)` factory

**ChaCha20 key/nonce derivation**: Uses HKDF-Expand with distinct info strings (`b"chacha20-key"` and `b"chacha20-nonce"`) to derive separate key and nonce from the seed. This is cryptographically sound — distinct info strings guarantee independent outputs.

**ChaCha20 statefulness**: The `ChaCha20_OTP` class creates the encryptor once in `__init__` and reuses it across `generate()` calls. This maintains correct counter state — creating a new encryptor each call would reset the counter and return identical bytes.

**Counter format** (SHA-256 CTR): 8-byte big-endian unsigned integer, appended to the seed. This gives 2^64 blocks × 32 bytes = 590 exabytes before counter wraps — effectively infinite.

**Determinism guarantee**: Both parties use the same `slot_seed` (derived from the same `session_key` and `timestamp`), so they produce bit-identical OTP streams regardless of backend. This is the core property that eliminates the need for communication.

**Cross-algorithm compatibility**: The *algorithm* byte in the wire format (see Phase 3) tells the receiver which AEAD was used, so an AES-GCM-SIV party can decrypt a ChaCha20-Poly1305 packet and vice versa. (This byte selects the AEAD, not the keystream backend.)

### Phase 3: Encryption (AEAD)

```
plaintext (N bytes)
    │
    ├── inner = LENGTH(4, big-endian = N) || plaintext
    ├── inner = pad to smallest bucket ≥ len(inner)   (os.urandom fill)
    │       Buckets: [256, 512, 1024, 2048, 4096], or next 4096 multiple
    │
    ├── slot_seed = HMAC-SHA256(session_key, be64(slot_ts))
    ├── aead_key  = HKDF-Expand(slot_seed, "babel-aead-key-" || algo, 32)
    ├── nonce     = os.urandom(12)                 ← per-message random nonce
    ├── header    = VERSION(1=0x02) || slot_ts(8) || algo(1) || nonce(12)
    │
    └── ct = AEAD(aead_key).encrypt(nonce, inner, aad=header || sender_pub)
                                      (sender_pub = sender's pubkey, NOT sent)

    packet = header(22) || ct+tag   (tag = 16 bytes)
```

**Implementation**: `core.py` → `aead_seal()` / `Party.encrypt(pad=True)`; `babel_oracle.py` → `encrypt_data(pad=True, aead="aes-gcm-siv")` (inline copy). The two MUST stay byte-compatible.

**AEAD**: AES-GCM-SIV (default, nonce-misuse-resistant, RFC 8452) or ChaCha20-Poly1305 (RFC 8439). The AEAD provides confidentiality AND integrity/authentication in one vetted primitive — there is no separate HMAC and no XOR of the message against a keystream.

**Per-message nonce**: a fresh 12-byte random nonce per message, carried in the cleartext header (it must be unique, not secret). The AEAD key is derived per `slot_ts`, so nonces only need uniqueness within a slot; with AES-GCM-SIV a repeat is not catastrophic. This removes the key/nonce-reuse hazard that would break a stream cipher if several messages share a slot.

**Algorithm byte**: 0x00 = ChaCha20-Poly1305, 0x01 = AES-GCM-SIV. The receiver reads it to pick the AEAD (cross-algorithm compatibility). It is authenticated because the whole header is the AEAD associated data.

**Header + sender binding (AAD)**: the AEAD associated data is the 22-byte cleartext header (version, slot_ts, algo, nonce) **plus the sender's 32-byte X25519 public key** — authenticated but NOT transmitted (the receiver reconstructs it from the peer key it already holds). Tampering with any header field fails the tag (no malleable cleartext fields), and because the session key is symmetric, binding the sender's identity stops a captured packet from being reflected back to its own sender and accepted as the peer's.

**Message padding / length**: the original length is a 4-byte big-endian prefix INSIDE the AEAD plaintext (authenticated), then padded to a fixed bucket with `os.urandom`. After verifying the tag, the receiver reads LENGTH and strips the padding. The adversary sees only the bucket size. `pad=False` disables padding.

### Phase 4: Decryption (AEAD)

```
packet = VERSION(1) || slot_ts(8) || algo(1) || nonce(12) || ct+tag
    │
    ├── reject if len < 22+16, or VERSION != 0x02, or algo unknown
    ├── parse slot_ts, algo, nonce;  header = packet[0:22]
    │
    ├── slot_seed = HMAC-SHA256(session_key, be64(slot_ts))
    ├── aead_key  = HKDF-Expand(slot_seed, "babel-aead-key-" || algo, 32)
    │
    ├── inner = AEAD(aead_key).decrypt(nonce, ct, aad=header || peer_pub) → InvalidTag ⇒ None
    │       (peer_pub = EXPECTED sender; wrong key/slot/tamper/reflection ⇒ fail)
    │
    ├── LENGTH = be32(inner[:4]);  plaintext = inner[4:4+LENGTH]
    │
    └── REPLAY: if "slot_ts:nonce_hex" already seen ⇒ None
                else record it, return plaintext
```

**Implementation**: `core.py` → `aead_open()` / `Party.decrypt(seen_slots=set())`; `babel_oracle.py` → `decrypt_data(peer_name, replay_log)` (inline copy).

**One format only**: all legacy/fallback decrypt paths were removed. A packet that is not valid v2 AEAD (wrong version byte, unknown algo, bad tag) returns None — there is no XOR/HMAC fallback and no "intermediate" format. Verification happens before any plaintext is produced (no Cryptographic Doom Principle).

**Replay protection**: `core.py` `Party.decrypt()` takes an optional `seen_slots: set`; the replay key is `"slot_ts:nonce_hex"`, so multiple messages per slot are allowed (each nonce unique). `babel_oracle.py` `decrypt_data()` persists seen keys per peer to `~/.babel-oracle/replay_log.json` with TTL-based auto-pruning via `load_replay_log()` / `save_replay_log()`. The `cmd_decrypt_message` CLI also retries with the previous session key to tolerate a TTL boundary.

---

## 5. Babel Index — Deep Dive

### Concept

The Babel Index is a pre-computed reverse lookup table. For every possible byte block of size B, it stores one or more "parameter" values that, when passed through a deterministic function, produce that block.

```
Forward:  parameter P → SHA-256(domain || P)[:B] → block value V
Reverse:  block value V → lookup in index → parameter P (or list of P's)
```

### Why It Exists

Without the Babel Index, the protocol already works — Alice encrypts, sends ciphertext, Bob decrypts. The Babel Index adds TWO properties:

1. **Polymorphism**: The same ciphertext block maps to MULTIPLE parameters (~11 on average for B=2). Alice randomly selects one each time. Result: the same message produces completely different parameter sequences on every send. This defeats signature-based detection.

2. **Compression potential** (for API mode): When using astronomical APIs instead of SHA-256 CTR, a single API query returns multiple metrics encoding B bytes. The Babel Index maps which queries to make for each block. For B=4, this means 4:1 compression (4 bytes per query instead of 1).

### Construction

```python
domain = SHA-256("babel-index-domain-" || shared_key)

for param in range(0, search_space):
    value = SHA-256(domain || param_as_be64)[:B]   # first B bytes
    index[value].append(param)                      # store reverse mapping
```

**Domain separator**: The index is bound to the shared key via `domain = SHA-256("babel-index-domain-" || master_key)`. This means:
- Alice and Bob build identical indexes (same master_key → same domain)
- An adversary without master_key builds a DIFFERENT index (useless)

**Coverage**: For B=2 (65,536 targets) with 8× oversampling (524,288 searches), coverage reaches ~99.97%. Gap-filling searches additional parameters for any remaining uncovered blocks.

**Collision count** (polymorphism): With 8× oversampling and B=2, average collisions are ~11 per block. For B=3 (16M targets), collisions would be ~8× with proportional oversampling.

### Encode/Decode Flow

```
ENCODE (Alice):
    ciphertext bytes → split into B-byte blocks → for each block:
        → lookup in index → get list of candidate params → pick random one
    → output: list of parameter integers

DECODE (Bob):
    list of parameter integers → for each param:
        → SHA-256(domain || param)[:B] → recover original block
    → concatenate blocks → original ciphertext bytes
```

**Implementation**: `babel.py` → `BabelCodec.encode()`, `BabelCodec.decode()`

**Serialization**: `encode_to_bytes()` produces: `LENGTH(4 bytes) || param_0(8 bytes) || param_1(8 bytes) || ...`

---

## 6. Security Properties — What Holds and What Doesn't

| Property | Status | Mechanism | Notes |
|----------|--------|-----------|-------|
| **Confidentiality** | STRONG | AEAD (AES-GCM-SIV / ChaCha20-Poly1305), keyed per slot | Computational security (32-byte seed), NOT a one-time pad. Rests on the AEAD plus the ECDH/HKDF key hierarchy. |
| **Integrity** | STRONG | AEAD tag (Poly1305 / GCM) over header-bound AAD | Tampering with the ciphertext OR any cleartext header field (version, slot_ts, algo, nonce) fails the tag. Verified before any plaintext is returned. |
| **Authentication** | IMPLICIT + DIRECTION BINDING + MITM CHECK | Only a holder of the shared key produces a valid AEAD tag; the sender's public key is bound into the AAD; a safety number authenticates the key exchange | No per-message sender signature (either party can encrypt — fine for two-party), but the sender's identity is in the AAD, so a captured packet cannot be reflected back to its own sender and accepted as the peer's. The out-of-band safety number detects a MITM on the one-time public-key swap. |
| **Forward secrecy** | ABSENT (key separation only) | HKDF hierarchy: master → session → slot | This is key SEPARATION, not PFS. Keys are static (from a long-term ECDH secret); compromising master_key lets an adversary derive every past session/slot key and decrypt archived traffic. True PFS needs ephemeral keys deleted after use (a ratchet). See SECURITY_REVIEW.md. |
| **Replay protection** | STRONG | Seen `(slot_ts, nonce)` tracking per peer | `core.py`: `Party.decrypt(seen_slots=set())`. `babel_oracle.py`: `decrypt_data(peer_name, replay_log)` persists seen `"slot_ts:nonce_hex"` keys per peer to `~/.babel-oracle/replay_log.json` with TTL auto-pruning. Multiple messages per slot are allowed (unique nonce each). |
| **Non-attribution** | STRONG (offline) | Zero network traffic for keystream/AEAD | In offline mode, there is no observable network behavior linked to the protocol. The only signal is the ciphertext transmission itself. |
| **Polymorphism** | STRONG (with Babel) | Multiple params per block, random selection | Same message → different Babel params every time. Even without Babel, each message uses a fresh nonce (and per-slot key), so the AEAD ciphertext differs every time. |

### What an Adversary CANNOT Do

- **Read the message**: Requires master_key (ECDH inversion = break Curve25519)
- **Detect the protocol** (offline mode): Zero distinguishing network traffic
- **Forge a message**: Requires the shared key to produce a valid AEAD tag
- **Replay a message**: Seen-slot tracking rejects duplicate packets per peer (persisted to disk with 24h auto-pruning)

### What an Adversary CAN Do

- **Observe ciphertext size**: Mitigated — messages are now padded to fixed bucket sizes (256, 512, 1024, 2048, 4096 bytes) before encryption via `pad_plaintext()`. Messages larger than 4096 bytes pad to the next 4096 multiple. The adversary sees only the bucket size, not the exact message length.
- **Correlate timing**: If Alice always sends at the same time, the pattern is detectable. Mitigation: randomize send times.
- **Compromise the endpoint**: Mitigated — identity files can now be encrypted with a passphrase (PBKDF2 + AES-256-GCM, 600K iterations). Old unencrypted files remain readable for backward compatibility. Users are prompted to set a passphrase on identity creation.

---

## 7. Known Limitations and TODOs

### Implemented Enhancements

| Priority | Item | Status | Description |
|----------|------|--------|-------------|
| HIGH | **Replay protection** | DONE | Tracks seen `"slot_ts:nonce_hex"` tuples (new format) or `int(slot_ts)` (legacy). `core.py`: `Party.decrypt(seen_slots=set())`. `babel_oracle.py`: persists to `~/.babel-oracle/replay_log.json` with 24-hour auto-pruning via `load_replay_log()` / `save_replay_log()`. |
| HIGH | **Key file encryption** | DONE | PBKDF2HMAC (SHA-256, 600K iterations) + AES-256-GCM. `encrypt_private_key()` / `decrypt_private_key()` in `babel_oracle.py`. Encrypted identity files use `{"version": 2, "encrypted": true, "private_enc": {salt, nonce, ciphertext}}`. Old plaintext files auto-detected and loaded without passphrase. |
| HIGH | **Message padding** | DONE | `_pad_to_bucket()` pads the AEAD inner (length-prefixed plaintext) to bucket sizes `[256, 512, 1024, 2048, 4096]` with `os.urandom` fill; >4096 pads to the next 4096 multiple. The authenticated LENGTH prefix lets the receiver strip padding after the tag verifies. `pad=True` by default. |
| HIGH | **AEAD migration** | DONE | Message encryption moved from XOR+HMAC to a standard AEAD (AES-GCM-SIV default / ChaCha20-Poly1305), keyed per slot via HKDF (info `b"babel-aead-key-<algo>"`, separated per cipher), header+sender bound as AAD. `aead_seal()`/`aead_open()` in BOTH `core.py` and `babel_oracle.py`. All legacy decrypt fallbacks removed. |
| HIGH | **KEX authentication** | DONE | `safety_number(pub_a, pub_b)` — order-independent 256-bit SHA-256 fingerprint of both public keys, compared out-of-band to detect a MITM on the one-time key swap. CLI: "Verify peer (safety number)". |
| HIGH | **Reflection resistance** | DONE | The sender's X25519 public key is bound into the AEAD associated data (`AAD = header \|\| sender_pub`) but NOT transmitted — the receiver reconstructs the expected sender from the peer key. Under the symmetric session key this stops a captured packet being reflected back to its own sender. `aead_seal`/`aead_open`, `Party.encrypt`/`decrypt`, `encrypt_data`/`decrypt_data` + CLI, in BOTH files. Tested in `demo.py` Phase 3d2. |
| MEDIUM | **Per-message nonce** | DONE | Each `encrypt()` generates a fresh 12-byte random nonce carried in the AEAD header (bound as AAD), so multiple messages in one slot never reuse key+nonce. Wire format: `version(1) \|\| slot_ts(8) \|\| algo(1) \|\| nonce(12) \|\| AEAD(ct+tag)`. |
| MEDIUM | **Session expiry** | DONE | Configurable TTL via `~/.babel-oracle/config.json` (default: 86400s = 24h). `get_session_id(ttl)` derives session ID from `time() // ttl`. `check_session_expiry()` warns when session is about to rotate. Settings menu (option 8) allows changing TTL and OTP backend. `load_sessions()` / `save_sessions()` persist session state. |
| LOW | **ChaCha20 keystream** | DONE | `ChaCha20_OTP` in `core.py` (HKDF-derived key/nonce, distinct info strings) powers the fast deterministic keystream for stats/addressing. Message encryption instead uses an AEAD; `ChaCha20-Poly1305` is the alternate AEAD, selectable via `Party(aead="chacha20-poly1305")` or the settings menu. Cross-algorithm decrypt auto-detects from the wire algo byte. |
| LOW | **Babel B=3 support** | DONE | `BabelConfig` now accepts `block_size=3` (16M targets, ~30s build, ~400MB memory). `BabelIndex.build()` accepts optional `progress_callback` for GUI/CLI progress reporting. |

### Remaining TODOs

| Priority | Item | Description |
|----------|------|-------------|
| LOW | **Babel B=4** | B=4 requires rainbow chain compression (~500MB on disk, separate implementation). |
| LOW | **Lorenz-SHA backend** | Chaotic system OTP generator — requires fixed-point 128-bit arithmetic for cross-platform determinism. See Extension Points. |

### Architecture Decisions That Should NOT Change

1. **ECDH for key exchange**: Curve25519 is the correct choice. Do not downgrade to RSA or DH over integers.
2. **HKDF for derivation**: Do not replace with raw SHA-256 chaining. HKDF has formal security proofs.
3. **AEAD for message encryption** (v2 — supersedes the former "XOR only, do not add AES" rule): messages are protected with a standard AEAD (AES-GCM-SIV default, ChaCha20-Poly1305 optional), keyed per slot via HKDF, with the header bound as associated data. Do NOT revert to raw XOR + a separate HMAC frame. Raw XOR against the keystream remains only for the covert-addressing layer, never for message confidentiality.
4. **HMAC-SHA256 for integrity**: Do not replace with CRC or plain SHA-256. HMAC provides authentication, not just integrity.
5. **Slot timestamp in cleartext**: This is intentional. Encrypting it would require a separate key or nonce, adding complexity without security benefit.

---

## 8. Extension Points

### Adding a New OTP Backend

Two backends are already implemented: `SHA256_CTR_OTP` (default) and `ChaCha20_OTP`. To add another (e.g., Lorenz-SHA):

1. Create a class with the same interface as `SHA256_CTR_OTP`:
   ```python
   class NewOTP:
       def __init__(self, seed: bytes): ...
       def generate(self, length: int) -> bytes: ...
       def reset(self): ...
   ```

2. The class MUST be deterministic: same seed → same output, always.

3. Register it in `get_otp_generator()` factory in `core.py`:
   ```python
   def get_otp_generator(seed: bytes, backend: str = "sha256-ctr"):
       if backend == "chacha20":
           return ChaCha20_OTP(seed)
       if backend == "new-backend":
           return NewOTP(seed)
       return SHA256_CTR_OTP(seed)
   ```

4. Add a new backend byte value (e.g., `0x02`) in `Party.encrypt()` and `Party.decrypt()`.

5. Update `babel_oracle.py` accordingly (it has its own inline copy).

### Adding API Mode (Astronomical Oracle)

To re-enable the API-based oracle from earlier protocol versions:

1. Create an `api_oracle.py` module that queries JPL Horizons, Open-Meteo, etc.
2. The oracle function signature should be:
   ```python
   def query_oracle(params: Tuple[str, float, float, str]) -> bytes:
       """(date, lat, lon, metric) → deterministic bytes"""
   ```
3. Combine with local OTP: `OTP_final = OTP_local XOR H(API_response)`
4. Both parties must query the same APIs with the same params — derive params from slot_seed.

### Adding Steganographic Transmission

The protocol currently produces a base64 blob that must be manually transmitted. To add a steganographic channel:

1. Create a `stego.py` module implementing:
   ```python
   class StegoChannel:
       def send(self, data: bytes) -> None: ...
       def receive(self) -> bytes: ...
   ```

2. Candidate channels:
   - **DNS**: Encode data in subdomain queries (`HMAC(K,slot).example.com`)
   - **Image LSB**: Hide bits in the least significant bits of a JPEG/PNG
   - **Timing**: Encode bits in inter-request delays on normal web browsing
   - **Blockchain**: Micro-transactions to derived addresses

3. The `data` parameter is already pure noise (ciphertext). The stego channel does NOT need to provide confidentiality — only covert transmission.

### Adding Lorenz-SHA Backend

The research paper describes a Lorenz chaotic system as an additional entropy source:

```python
class LorenzSHA:
    def __init__(self, seed: bytes):
        # Parse seed into initial conditions (x0, y0, z0) and params (sigma, rho, beta)
        # Use fixed-point 128-bit arithmetic for cross-platform determinism
        ...
    
    def generate(self, length: int) -> bytes:
        # For each iteration:
        #   1. RK4 step in fixed-point arithmetic
        #   2. Extract raw bytes from (x, y, z)
        #   3. SHA-256(raw || counter) → 32 bytes output
        ...
```

**Critical requirements for Lorenz implementation**:
- MUST use fixed-point integer arithmetic (NOT float64) — floating point diverges across platforms
- MUST hash the output through SHA-256 — raw Lorenz output is NOT uniformly distributed
- MUST include counter in hash input — prevents output repetition on near-recurrence
- Parameters MUST be in chaotic regime: ρ > 24.74 for classical Lorenz

---

## 9. Cryptographic Constants and Magic Values

| Constant | Value | Location | Purpose |
|----------|-------|----------|---------|
| `PROTOCOL_VERSION` | `0x02` ("BABEL02") | core.py, babel_oracle.py | Wire-format version (first byte of every packet) |
| HKDF salt | `b"babel-oracle-v1-salt"` | core.py | Domain separation for master key derivation |
| Master key info | `b"babel-oracle-master-key"` | core.py | HKDF-Expand info string |
| Session key prefix | `b"babel-session-"` | core.py | Prepended to session_id for derivation |
| Session key info | `b"session-key"` | core.py | HKDF-Expand info string |
| ChaCha20 key info | `b"chacha20-key"` | core.py | HKDF-Expand info for ChaCha20 key derivation |
| ChaCha20 nonce info | `b"chacha20-nonce"` | core.py | HKDF-Expand info for ChaCha20 nonce derivation |
| AEAD key info | `b"babel-aead-key-" + algo` | core.py, babel_oracle.py | HKDF-Expand info for the per-slot AEAD key (separated per cipher) |
| Sender-identity AAD | sender's 32-byte X25519 public key | core.py, babel_oracle.py | Bound into the AEAD AAD (not transmitted) to defeat reflection |
| Safety-number domain | `b"babel-safety-number-v1"` | core.py, babel_oracle.py | Domain separator for the MITM safety number |
| Algo byte (ChaCha20-Poly1305) | `0x00` | core.py, babel_oracle.py | Wire-format AEAD algorithm identifier |
| Algo byte (AES-GCM-SIV) | `0x01` | core.py, babel_oracle.py | Wire-format AEAD algorithm identifier (default) |
| Babel domain prefix | `b"babel-index-domain-"` | babel.py | Domain separator for Babel Index |
| Slot duration | 60 seconds (configurable) | babel_oracle.py | Time quantization for slot_seed |
| Session TTL | 86400s default (configurable) | babel_oracle.py | Session rotation interval |
| Counter format | 8-byte big-endian uint64 | core.py | SHA-256 CTR counter |
| `PAD_BUCKETS` | `[256, 512, 1024, 2048, 4096]` | core.py, babel_oracle.py | Message padding bucket sizes |
| PBKDF2 iterations | 600,000 | babel_oracle.py | Key file encryption key derivation |
| `REPLAY_MAX_AGE` | 86400 (24 hours) | babel_oracle.py | Replay log auto-pruning threshold |
| Replay log path | `~/.babel-oracle/replay_log.json` | babel_oracle.py | Persistent replay protection state |
| Config path | `~/.babel-oracle/config.json` | babel_oracle.py | User settings (TTL, AEAD cipher) |

**Changing any of these breaks compatibility** between existing encrypted messages and new versions. The v2 AEAD migration already set the wire version to `0x02`; bump `PROTOCOL_VERSION` again for any further format change.

---

## 10. Data Formats

### Identity File (`{name}.identity.json`)

**Unencrypted (legacy / no passphrase):**
```json
{
  "name": "alice",
  "private": "<base64-encoded 32-byte X25519 private key>",
  "public": "<base64-encoded 32-byte X25519 public key>"
}
```

**Encrypted (version 2, with passphrase):**
```json
{
  "name": "alice",
  "version": 2,
  "encrypted": true,
  "private_enc": {
    "salt": "<base64-encoded 16-byte PBKDF2 salt>",
    "nonce": "<base64-encoded 12-byte AES-GCM nonce>",
    "ciphertext": "<base64-encoded AES-256-GCM encrypted private key>"
  },
  "public": "<base64-encoded 32-byte X25519 public key>"
}
```

### Peer File (`{name}.peer.json`)
```json
{
  "name": "bob",
  "public": "<base64-encoded 32-byte X25519 public key>"
}
```

### Encrypted Packet — v2 AEAD Format (binary, the only format)
```
[0]        VERSION           1 byte  (0x02)
[1:9]      slot_ts           8 bytes uint64 big-endian (cleartext, authenticated)
[9]        algo              1 byte  (0x00=ChaCha20-Poly1305, 0x01=AES-GCM-SIV)
[10:22]    nonce             12 bytes random per-message (cleartext, authenticated)
[22:]      AEAD ciphertext   encrypt(inner) || 16-byte tag
```

The AEAD associated data is `header || sender_pub` — the 22-byte cleartext header
(`packet[0:22]`, so every cleartext field is authenticated) concatenated with the
sender's 32-byte X25519 public key, which is authenticated but NOT transmitted
(the receiver reconstructs it from the peer key, defeating reflection). The AEAD
plaintext ("inner") is:
```
[0:4]      LENGTH            4 bytes uint32 big-endian = original message size
[4:4+N]    plaintext         N bytes
[4+N:P]    padding           os.urandom, up to bucket size P
```
P = smallest bucket ≥ (4 + N) from [256, 512, 1024, 2048, 4096], else the next
4096 multiple. After verifying the tag, the receiver reads LENGTH and returns
`inner[4:4+LENGTH]`. Fixed overhead: 22 (header) + 16 (tag) = 38 bytes, plus
padding. There is NO legacy format and NO fallback path.

### Babel-Encoded Packet (binary)
```
[0:4]     original_length   uint32 big-endian
[4:12]    param_0            uint64 big-endian
[12:20]   param_1            uint64 big-endian
...
```

Each parameter is 8 bytes. For block size B=2, this gives 8/2 = 4× overhead (each 2-byte block is represented by an 8-byte parameter). The Babel Index is useful NOT for size compression but for:
1. Polymorphism (anti-signature)
2. API mode (maps to real API queries that encode multiple bytes per query)

---

## 11. Testing Checklist

When modifying the code, verify ALL of the following:

```
□ ECDH: alice.master_key == bob.master_key
□ Session: alice.session_key == bob.session_key for same session_id
□ OTP: alice.get_otp(T, N) == bob.get_otp(T, N) for same T and N
□ Encrypt/Decrypt roundtrip: bob.decrypt(alice.encrypt(msg, T), T) == msg
□ Tamper detection: bob.decrypt(tamper(alice.encrypt(msg, T)), T) == None
□ Wrong key: bob2.decrypt(alice.encrypt(msg, T), T) == None (different master_key)
□ Wrong slot: bob.decrypt(alice.encrypt(msg, T), T+60) == None
□ Padding: ciphertext size matches expected bucket (e.g., 56B msg → 256B padded frame)
□ Padding roundtrip: decrypt(encrypt(msg, pad=True)) == msg (original bytes, no padding)
□ Replay: first decrypt succeeds, second decrypt of same packet returns None
□ Multi-message same slot: two encrypts in same slot produce different ciphertext (nonce)
□ Multi-message same slot: both messages decrypt correctly
□ ChaCha20 roundtrip: bob.decrypt(alice_chacha.encrypt(msg, T), T) == msg
□ ChaCha20-Poly1305 algo byte: packet[9] == 0x00
□ Cross-algorithm: AES-GCM-SIV party decrypts ChaCha20-Poly1305 packet (auto-detect)
□ Safety number: alice.safety_number(bob_pub) == bob.safety_number(alice_pub) (order-independent)
□ ChaCha20 tamper: tampered ChaCha20 ciphertext rejected
□ Key encryption: save_identity(passphrase) → file has "encrypted": true, no plaintext key
□ Key decryption: load_identity with correct passphrase returns valid key
□ Key decryption: load_identity with wrong passphrase raises ValueError
□ Backward compat: load_identity on old unencrypted file works without passphrase
□ Babel roundtrip: codec.decode(codec.encode(data), len(data)) == data
□ Babel polymorphism: codec.encode(data) != codec.encode(data) (usually)
□ Babel domain: BabelIndex(cfg, key_A).domain == BabelIndex(cfg, key_A).domain
□ NIST frequency: p-value >= 0.01 on 50KB+ sample
□ NIST entropy: >= 7.9 bits/byte on 50KB+ sample
```

Run the automated test:
```bash
python3 demo.py   # Full E2E with assertions and NIST tests
```

---

## 12. Performance Characteristics

| Operation | Time | Throughput | Notes |
|-----------|------|------------|-------|
| ECDH key exchange | ~0.5 ms | one-time | Curve25519 |
| HKDF derivation | ~0.01 ms | per-session | SHA-256 based |
| SHA-256 CTR OTP (1 KB) | ~40 µs | ~25 MB/s | Python hashlib C extension |
| SHA-256 CTR OTP (100 KB) | ~32 ms | ~3 MB/s | Python hashlib C extension |
| ChaCha20 OTP (100 KB) | ~0.2 ms | ~450 MB/s | OpenSSL-accelerated via `cryptography` |
| XOR encryption | ~10 µs | per-message | Trivial |
| HMAC-SHA256 | ~5 µs | per-message | Integrity tag |
| Babel Index build (B=2) | ~6 s | one-time | 524K evaluations + gap-fill |
| Babel Index build (B=3) | ~30 s | one-time | ~134M evaluations |
| Babel encode | ~120 µs | per-message | Index lookup |
| Babel decode | ~40 µs | per-message | Hash evaluation |

**ChaCha20 advantage**: The ChaCha20 backend is ~100× faster than SHA-256 CTR because it uses OpenSSL's SIMD-accelerated implementation via the `cryptography` library. For bulk encryption or large files, ChaCha20 is strongly recommended.

---

## 13. Threat Model Reference

The protocol is designed against this adversary:

- **Network**: Full-take capture of all traffic (NSA-level)
- **TLS**: Man-in-the-middle via corporate proxy (can see inside HTTPS)
- **DNS**: Full access to all DNS resolution logs
- **Endpoint**: EDR installed on both machines (can see process activity)
- **Computational**: Cannot break Curve25519 ECDLP or SHA-256 preimage

The protocol does NOT protect against:

- **Endpoint compromise**: If adversary has root/admin on Alice's machine, they can read key files and memory
- **Rubber-hose cryptanalysis**: Physical coercion to reveal keys
- **Quantum computing**: Curve25519 is vulnerable to Shor's algorithm (future threat — migrate to ML-KEM/Kyber when needed)
- **Side channels**: Timing attacks on the Python implementation are not mitigated (use constant-time libraries for production)

---

## 14. Academic Context

This code accompanies a research paper:

> **"Covert Channels via Hybrid Deterministic Oracles: Lorenz-SHA Generator,
> Babel Index Architecture, and Behavioral Detection Framework"**
> Amr Bekkari, ENSA Tanger, 2026.

The paper describes three protocol versions:
- **V1 (API-only)**: OTP from astronomical APIs — detectable via query pattern analysis
- **V2 (Math-only)**: OTP from SHA-256 CTR / ChaCha20 — zero network, zero detection
- **V3 (Hybrid)**: Combines V1 + V2 + Lorenz chaotic system — defense-in-depth

This codebase implements V2 (offline/math-only mode) as the functional PoC.
The detection framework (Phase 4 in the paper) is NOT implemented here — it would
be a separate Zeek/Suricata/XGBoost pipeline analyzing network captures.

---

## 15. Quick Reference — "How Do I..."

| Task | Where to Look |
|------|---------------|
| Change time slot duration | `babel_oracle.py` → `get_slot_timestamp()`, change `// 60 * 60` |
| Change session TTL | `babel_oracle.py` → settings menu (option 8), or edit `~/.babel-oracle/config.json` |
| Switch AEAD cipher | `babel_oracle.py` → settings menu (option 8), or `Party(aead="chacha20-poly1305")` in `core.py` |
| Change padding buckets | `core.py` + `babel_oracle.py` → modify `PAD_BUCKETS` list |
| Disable padding | Pass `pad=False` to `Party.encrypt()` / `aead_seal()` / `encrypt_data()` |
| Change replay log TTL | `babel_oracle.py` → modify `REPLAY_MAX_AGE` (default 86400 = 24h) |
| Change PBKDF2 iterations | `babel_oracle.py` → modify `iterations=600_000` in `encrypt_private_key()` / `decrypt_private_key()` |
| Add Lorenz backend | Create `lorenz.py`, implement fixed-point RK4 + SHA-256 whitening, register in `get_otp_generator()` |
| Add API oracle mode | Create `api_oracle.py`, combine with local OTP via XOR |
| Change Babel block size | `demo.py` → `BabelConfig(block_size=3)`, increase search_space proportionally |
| Add GUI | Use `tkinter` or `PyQt5`, import functions from `babel_oracle.py` |
| Use shared folder transport | `transport.py` → `SharedFolderTransport(folder_path)` + `Node` |
| Use TCP socket transport | `transport.py` → `SocketTransport(mode, host, port)` + `Node` |
| Run transport demos | `python transport.py` → select shared folder, socket, or both |
| Add new transport | Subclass `Transport` ABC in `transport.py` (implement send/poll/start/stop) |

---

## 16. Why This Project Exists — Comparison with Existing Tools

### Core Distinction

**Confidentiality** (Signal, TLS, PGP) = nobody can READ my message. The adversary KNOWS communication happens but can't access content.

**Undetectability** (Babel Oracle) = nobody can KNOW a message exists. The adversary sees no communication at all.

These are orthogonal problems. Signal solves the first. Babel Oracle solves the second.

### Comparison Table

| Criterion | Signal | Tor | I2P | VPN | Babel Oracle |
|-----------|--------|-----|-----|-----|--------------|
| Content encrypted | Yes | Yes | Yes | Yes | Yes |
| Metadata hidden (who talks to who) | No | Partial | Partial | No | Yes |
| Existence hidden (is there communication?) | No | No | No | No | Yes |
| Zero infrastructure (no servers) | No (Signal servers) | No (relays) | No (routers) | No (VPN server) | Nothing |
| Blockable by state? | Yes (IP block) | Partially (bridges) | Hard | Yes (DPI) | No |
| Works offline | No | No | No | No | Yes |
| Speed | 100+ Mbps | ~2 Mbps | ~500 Kbps | 100+ Mbps | ~1 Kbps stego |
| Security audit | Extensive | Extensive | Moderate | Yes | None (research prototype) |
| Usability | Excellent | Medium | Hard | Good | Prototype |

### Where Babel Oracle Wins (4 Scenarios)

1. **Journalist in authoritarian regime**: Signal/Tor/VPN all blocked. Babel has nothing to block — no servers, no protocol fingerprint.

2. **Post-compromise C2**: Pentester on surveilled network. All C2 frameworks (Cobalt Strike, Havoc) generate detectable traffic. Babel offline + shared folder has zero network signature.

3. **Air-gap communication**: Internet cut off (disaster, conflict). Babel offline + USB works with zero connectivity.

4. **Deniability**: Signal leaves forensic traces (SQLite DB, certs). Babel with encrypted keys and deleted messages leaves only a generic Python script and an empty folder.

### Where Babel Oracle Loses (Honest Constraints)

1. **Bandwidth**: ~1 Kbps effective in stego mode. Not for files, only for short messages (signaling channel).

2. **No audit**: Individual primitives are proven (SHA-256, ECDH, HMAC) but the composition is novel and unaudited.

3. **Clock sync**: Both parties need ±30s sync. NTP solves it online, but air-gap drift is a real problem after days.

4. **Bootstrap**: Initial key exchange needs some channel. Public keys aren't secret, but an adversary observing the exchange knows the parties know each other.

5. **Steganographic channel**: The PoC uses a shared folder — that's file sharing, not steganography. A real covert channel needs LSB embedding, DNS timing, or similar — each with its own detection surface.

### What to Say to Evaluators

"Babel Oracle does not replace Signal. It solves a problem Signal doesn't solve: undetectability of the communication's existence itself. The project demonstrates feasibility of this channel class, then provides tools to detect it. The contribution is dual: offensive (protocol) and defensive (detector)."

### Improvement Roadmap

**Short term:**
- Integrate `transport.py` into `babel_oracle.py` main menu
- Add LSB PNG steganography channel (embed ciphertext in image pixels)
- Add Lorenz-SHA backend (fixed-point chaotic system + SHA-256 whitening)

**Medium term:**
- Build the detection framework (XGBoost on 7 features: sigma(lat), sigma(lon), sigma(date), H(API), rate regularity, param entropy, cross-endpoint correlation)
- Add DNS-based covert channel (`HMAC(K,slot).example.com` subdomains)
- Add timing-based channel (encode bits in inter-request delays)

**Long term:**
- Port to Rust/Go for native compilation (no Python dependency)
- Add Kyber/ML-KEM for post-quantum resistance (Curve25519 is vulnerable to Shor's algorithm)
- GUI (tkinter or web-based)
- Third-party security audit of the protocol composition
