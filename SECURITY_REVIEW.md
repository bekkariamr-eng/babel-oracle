# Babel Oracle — Cryptographic Review, Astronomy Analysis & Reading List

*Prepared 2026-12-29. Produced from a 6-angle literature sweep whose 43 citations were
independently fact-checked (0 fabricated; 2 takeaways corrected — noted inline). This
document is analysis, not a security audit. The protocol remains a research PoC and needs
third-party cryptographic review before any real-world use.*

---

## 0. TL;DR

1. **"Astronomical ECC via planar rotation" cannot be a key exchange or public-key system.**
   It fails every requirement of a trapdoor one-way function. This is not a matter of
   implementation effort — it is a category error, confirmed by settled cryptography.
2. **But the instinct is sound and has a real name.** Two parties independently computing the
   same value from public data *without communicating* is exactly a **public randomness
   beacon** (NIST Beacon, drand). Those values are, by definition, **public** — NIST's own
   beacon carries the warning: *"DO NOT USE BEACON GENERATED VALUES AS SECRET CRYPTOGRAPHIC
   KEYS."* So astronomy belongs in the **covert-addressing / polymorphism** layer, never the
   secret layer.
3. **The Library of Babel is a reversible bijection** (effectively an affine cipher
   `content = index·C mod N`). That teaches two things: (a) a coordinate codec is *addressing,
   not encryption* — its constants are public, so anyone inverts it; (b) a reversible codec
   **cannot compress** — the coordinate is as large as the content. The `CLAUDE.md` "4:1
   compression" claim is information-theoretically impossible.
4. **Keep the sound core (X25519 + HKDF + ChaCha20), replace the hand-rolled parts.** Move to
   a vetted AEAD; authenticate the key exchange; and relabel "Perfect Forward Secrecy," which
   the protocol does not have.

---

## 1. The astronomy question, answered rigorously

### 1.1 The strengthened proposal

> Not one planet — effectively infinite bodies, each with a time and position constraint, each
> seeing the light-delayed past of the others. A specific configuration is only reachable with
> "the right combination of two planets' positions + exact time," analogous to RSA needing the
> right two primes. That combination is the public/private key.

### 1.2 Verdict: No. It provides zero confidentiality.

A public-key primitive needs a **trapdoor one-way function**: easy forward, *infeasible to
invert without a secret*, easy with it — and a hardness that *scales* with a security
parameter ([Trapdoor function](https://en.wikipedia.org/wiki/Trapdoor_function)). Test the
proposal against each property:

| Property a public-key scheme needs | RSA (`p,q → n`) | Planetary (`bodies + t → position`) |
|---|---|---|
| Forward easy | ✅ multiply | ✅ compute ephemeris |
| **Inverse hard** | ✅ factoring believed hard | ❌ orbit determination is *easy* (Kepler is invertible; positions vary smoothly → invert, don't brute-force) |
| Inputs **secret** | ✅ private random primes | ❌ positions are public, known to all |
| Inputs **chosen by you** | ✅ you pick `p,q` | ❌ nature fixes them |
| **Scalable** hardness | ✅ 2048→4096 bits | ❌ fixed bodies, fixed precision, no knob |

Only the first row holds. Four independent reasons it fails:

- **The rotation "discrete log" is trivial.** ECC is hard because recovering `k` from `Q = kP`
  on an elliptic curve is infeasible ([ECC](https://en.wikipedia.org/wiki/Elliptic-curve_cryptography)).
  But rotation groups `SO(2)`/fixed-axis `SO(3)` are *abelian* — rotating by θ k times gives
  `kθ`, and you recover `k` by division, exactly as discrete log is trivial in the additive
  group `(Z_n, +)` ([Discrete logarithm](https://en.wikipedia.org/wiki/Discrete_logarithm)).
  Rotations are the **easy** case — the opposite of a hard problem. (This is why Diffie–Hellman
  uses multiplicative/elliptic groups, never additive ones.) Your three references confirm the
  mechanics: equatorial↔ecliptic is one rotation by the obliquity ε, inverse = transpose
  (rotate by −ε); all celestial transforms are orthogonal matrices, same cost both ways; and
  the ASU lecture parameterizes orbital position by the true anomaly — *"a proxy for time"* —
  via Kepler's equation, which is efficiently invertible in both directions.
- **There is no secret (Kerckhoffs).** JPL ephemerides (DE440/DE441, Horizons, VSOP87) are
  public and reproducible to high precision for millennia
  ([JPL export](https://ssd.jpl.nasa.gov/planets/eph_export.html)). Anyone — including the
  adversary — recomputes the identical positions. Security must live in the key, not the method
  ([Kerckhoffs](https://en.wikipedia.org/wiki/Kerckhoffs%27s_principle)). A choice of
  date/body/vantage is low-entropy, guessable metadata, not a 128-bit key.
- **No asymmetry between you and the attacker.** Everything is public physics + public data.
  Any value your partner can compute, the eavesdropper computes identically. The light-travel
  delay ("sees the past") is deterministic (`distance/c`, distance from the same ephemeris) —
  it adds parameters, not secrecy. "Infinite bodies" is *size*, and size ≠ hardness: a 256-bit
  key is secure because it is secret and unstructured, not because it is big. Worse, we do not
  even *have* shared, bit-identical, high-precision ephemerides for the galaxy's stars — only
  for solar-system bodies — so two parties could not independently derive the *same* value from
  "any two planets in the galaxy," which key agreement requires.
- **The agreement-vs-secrecy circularity.** To derive the *same* key, both parties must agree
  on the inputs (which bodies, which instant, which vantage). If those are secret, agreeing on
  them *is* the key-exchange problem — circular. If public, the key is public.

And the "n-body chaos makes it unpredictable" rescue fails too: chaos is deterministic
sensitivity, so everyone running the same public simulation gets the same answer (no
asymmetry), while tiny precision differences diverge exponentially (you'd fail to agree on a
shared key). "Chaos-based cryptography" is a 20-year documented dead end
([Álvarez & Li](https://arxiv.org/abs/nlin/0311039);
[survey](https://arxiv.org/abs/0710.5455)). This is precisely what *"don't roll your own
crypto"* warns against ([Schneier's Law](https://www.schneier.com/blog/archives/2015/05/amateurs_produc.html)).

### 1.3 What the idea actually is — and its real home

What you're describing — *both sides get the same value from public data without talking* — is a
**public randomness beacon**:

- **NIST Interoperable Randomness Beacon v2.0**: a signed, hash-chained 512-bit pulse every 60 s
  ([NIST](https://csrc.nist.gov/Projects/interoperable-randomness-beacons/beacon-20)) — and it
  explicitly warns the values are **not** secret keys.
- **drand / League of Entropy**: threshold-BLS randomness, publicly verifiable
  ([drand](https://drand.love/), [docs](https://docs.drand.love/docs/cryptography/)).
- **Verifiable Delay Functions**: unpredictable-until-published public randomness
  ([Boneh et al., CRYPTO 2018](https://crypto.stanford.edu/~dabo/pubs/abstracts/VDF.html)).

So astronomy is salvageable — as a **public coordination layer**: selecting slots, covert
rendezvous/addressing, and polymorphism, so that what's transmitted *looks like* innocent
stargazing data. It must never feed `master_key`/`session_key`/`slot_seed`. (Caveat: a real
beacon is unpredictable; ephemerides are the opposite — fully predictable years ahead — so
astronomy works for *addressing*, not for *unpredictability*. And fetching a beacon over the
network is itself observable, which cuts against the offline/zero-traffic selling point.)

---

## 2. The Library of Babel — what it teaches the Babel Index

libraryofbabel.info **generates** every page deterministically from its address and stores
nothing; an early store-to-disk version was scrapped
([Basile, Theory](https://libraryofbabel.info/theory4.html)). The address↔content map is a
**reversible bijection**: a linear congruential generator plus bit-shift "tempering,"
inverted via the modular inverse (Extended Euclidean)
([Basile's algo repo](https://github.com/librarianofbabel/libraryofbabel.info-algo)). The
cleanest statement is an **affine cipher** over `Z/NZ`: `content = index·C mod N`,
`index = content·I mod N` with `I = C⁻¹ mod N`, `gcd(C,N)=1`
([tdjsnelling/babel](https://github.com/tdjsnelling/babel)). Parameters: 29-symbol alphabet,
3200 chars/page ([About](https://libraryofbabel.info/About.html)). "Search" is the bijection
run backwards.

**Two consequences for your Babel Index:**

1. **A coordinate codec is addressing, not encryption.** Basile's `C, N` are public, so anyone
   inverts the map — it carries *zero* confidentiality. In your protocol, all strength must
   stay in ECDH + HKDF + the keystream XOR; the Babel step is obfuscation only. `CLAUDE.md`
   should stop implying the Babel Index contributes security.
2. **A reversible codec cannot compress.** Because the map is a bijection, the coordinate holds
   exactly as much information as the content (Basile's room identifiers run to ~1,000,000
   characters for a 1.3M-char book). So `CLAUDE.md`'s "B=4 ⇒ 4:1 compression" and "compression
   potential" are impossible for any lossless reversible codec. A Babel coordinate buys
   innocuous *appearance*, never fewer bits.

**A design choice this surfaces.** Your current `babel.py` is *many-to-one*
(`SHA-256(domain‖param)[:B]`, ~11 collisions/block) — that is what gives polymorphism, but it
also *expands* data 4× and needs a ~6 s (B=2) / ~400 MB (B=3) table build. The alternative is a
true keyed **bijection** (Basile-style affine map): 1:1, reversible, table-free (both sides
recompute `C` from the shared key, mirroring your existing `domain = SHA-256("babel-index-domain-"‖master_key)`),
but with **no polymorphism**. You can have polymorphic-and-expanding *or* bijective-and-compact,
not both. Pick deliberately.

> *Caveat on sources: one blog citation (every-algorithm.github.io) was found not to contain
> its quoted line; the two repos and Basile's own pages above are the reliable references.*

---

## 3. Findings on the current protocol

All grounded in the committed `feat/protocol-enhancements` code.

### 3.1 Authentication of the key exchange — **missing (active MITM)**
`Node` broadcasts the raw X25519 public key with no binding, and peer import just base64-pastes
a key with no verification. An active attacker substitutes keys and reads everything. **Fix
(minimal):** a **Short Authentication String / safety number** — derive a short value from the
ECDH `master_key` (or both public keys sorted) and have the two users compare it over the
existing QR/USB channel ([ZRTP SAS, RFC 6189](https://www.rfc-editor.org/rfc/rfc6189);
[Signal safety numbers](https://support.signal.org/hc/en-us/articles/360007060632)). **Fix
(robust):** adopt the **Noise KK** handshake (both static keys known in advance — exactly your
out-of-band model) ([Noise](https://noiseprotocol.org/noise.html)). Both keep X25519, so they
honor the `CLAUDE.md` "don't downgrade the curve" rule. A PAKE (CPace/SPAKE2) is an option only
if you'd rather users share a spoken password ([RFC 9382](https://www.rfc-editor.org/rfc/rfc9382.html)).
X3DH/OPAQUE are overkill (they solve the server/async case you don't have).

### 3.2 Authenticated encryption — **hand-rolled & mislabeled**
The frame is HMAC-over-plaintext, then XOR the whole frame (MAC included) with the keystream,
then XOR-decrypt *before* verifying — that is **MAC-then-encrypt with decrypt-before-verify**,
not the "encrypt-then-MAC" the docs claim
([Bellare–Namprempre](https://eprint.iacr.org/2000/025);
[Cryptographic Doom Principle](https://moxie.org/2011/12/13/the-cryptographic-doom-principle.html)).
It is *not provably broken* — Krawczyk showed MAC-then-encrypt over an XOR stream cipher is
secure **if** the keystream is never reused ([Krawczyk](https://eprint.iacr.org/2001/045)) —
but it is exactly the bespoke fragility a vetted AEAD removes. The multi-format trial-decrypt
paths widen that surface. **Fix:** use **AES-GCM-SIV** ([RFC 8452](https://www.rfc-editor.org/rfc/rfc8452))
or ChaCha20-Poly1305 ([RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)) — both already in your
`cryptography` dependency. Prefer **GCM-SIV** here because your security currently hinges on
never reusing `effective_seed` within a slot; GCM-SIV makes a nonce collision leak only
message-equality instead of the keystream. Authenticate the cleartext header
(`slot_timestamp‖nonce‖backend`) as **AAD**.

> **Note:** this overrides `CLAUDE.md` "Architecture Decisions That Should NOT Change" #3
> (XOR-only Vernam, no AES). That rule was a reasonable stance, but the OTP framing is the
> weakest part of the project's story (see §4). This is your call — flagged, not assumed.

### 3.3 Forward secrecy — **claimed but absent (it's key separation)**
Every `session_key`/`slot_seed` is a deterministic HKDF/HMAC function of a **static** ECDH
secret plus public inputs (the session date; the slot timestamp and nonce are sent in cleartext
in the packet). So compromising either long-term X25519 key recomputes the entire hierarchy and
decrypts **all past and future** traffic — the exact failure PFS is defined against
([Diffie–van Oorschot–Wiener 1992](https://doi.org/10.1007/BF00124891)). The HKDF hierarchy
gives **key separation** (a leaked `slot_seed` can't be inverted to its parent), which is real
but is *not* forward secrecy. For a tool whose premise is that the adversary **captures and
archives** your ciphertext, this is first-order: one future key compromise unmasks the whole
archive.

Real PFS needs **ephemeral keys that are deleted after use**
([TLS 1.3, RFC 8446 §1.2](https://datatracker.ietf.org/doc/html/rfc8446);
[Signal Double Ratchet](https://signal.org/docs/specifications/doubleratchet/);
[X3DH](https://signal.org/docs/specifications/x3dh/)). That is **fundamentally incompatible**
with "recompute any slot offline from a static secret." You must choose:

- **(A) Keep offline determinism** (the project's unique selling point) and **relabel** the FS
  claim honestly, documenting the archive-capture risk. *(Recommended — it preserves the
  project's identity.)*
- **(B) Add a ratchet** for real PFS (Noise Rekey / symmetric ratchet for FS without
  post-compromise recovery; a DH ratchet for both) — which requires synchronized mutable state,
  secure deletion, and transmitting fresh key material, **sacrificing** the offline/zero-traffic
  property.

### 3.4 Documentation claims to correct (academic integrity)
- "One-Time Pad / Shannon information-theoretic security" → it's a **stream cipher**
  (computationally secure; the seed is 32 bytes). ChaCha20 is excellent — just name it correctly.
- "Perfect Forward Secrecy / forward secrecy STRONG" → **key separation** (see §3.3).
- "encrypt-then-MAC at the frame level" → **MAC-then-encrypt** (see §3.2).
- "Babel Index compression / 4:1" → impossible for a reversible codec (see §2); it buys
  appearance, not bits.
- The per-message nonce prevents keystream reuse (real benefit) but is **not** forward secrecy
  (it's sent in cleartext).

---

## 4. The sound architecture

Split the design cleanly and claim only what each layer delivers:

```
SECRET layer (confidentiality + integrity)        ← all security lives here
  X25519 ECDH  →  HKDF  →  keystream (ChaCha20)  →  AEAD (ChaCha20-Poly1305 / AES-GCM-SIV)
  + authenticated key exchange (SAS / Noise-KK)

PUBLIC coordination layer (covertness only — adds ZERO confidentiality)
  Babel Index (keyed addressing/polymorphism)  +  optional astronomy/beacon slot selection
  → ciphertext encoded as innocuous-looking coordinates (the "undetectability" thesis)
```

This is your own **V3 "hybrid"** vision, done so it survives review: *"a covert channel that
encodes keyed ciphertext as benign-looking astronomical coordinates, plus a detection
analysis"* is novel and defensible; *"public-key crypto from planetary motion"* is not.

And be precise about covertness itself — it's the **Prisoners' Problem** / covert-channel
setting ([Simmons 1983](https://doi.org/10.1007/978-1-4684-4730-9_5);
[Lampson 1973](https://www.bwlampson.site/11-Confinement/WebPage.html)), where success means
*statistical indistinguishability from innocent cover*. Naive LSB image stego is reliably
detectable ([Fridrich–Goljan–Du RS steganalysis](https://www.cs.uaf.edu/2015/spring/cs463/lecture/04_06_stego/stego_detection_2001.pdf),
down to ~0.5–1% of pixels; deep-learning steganalysis is an active field —
[Kheddar et al. 2024](https://arxiv.org/abs/2308.04522), covers image/audio/video), and
encrypting the payload makes it high-entropy, which stands out *more*. The genuinely strong
claim remains the **offline math-only mode**: no channel to detect but the final blob.

---

## 5. Reading list (verified)

**Public-key hardness & why astronomy isn't it**
- Trapdoor function — https://en.wikipedia.org/wiki/Trapdoor_function
- Elliptic-curve cryptography (ECDLP) — https://en.wikipedia.org/wiki/Elliptic-curve_cryptography
- Discrete logarithm (hardness is group-dependent) — https://en.wikipedia.org/wiki/Discrete_logarithm
- Kerckhoffs's principle — https://en.wikipedia.org/wiki/Kerckhoffs%27s_principle
- Álvarez & Li, *Cryptographic requirements for chaotic secure communications* — https://arxiv.org/abs/nlin/0311039
- *Analog chaos-based secure comms & cryptanalysis: a survey* — https://arxiv.org/abs/0710.5455
- Schneier's Law — https://www.schneier.com/blog/archives/2015/05/amateurs_produc.html
- JPL DE440/DE441 ephemerides (public) — https://ssd.jpl.nasa.gov/planets/eph_export.html

**Public randomness (what the "oracle" really is)**
- NIST Randomness Beacon v2.0 ("do not use as secret keys") — https://csrc.nist.gov/Projects/interoperable-randomness-beacons/beacon-20
- drand / League of Entropy — https://drand.love/ · https://docs.drand.love/docs/cryptography/
- Verifiable Delay Functions (Boneh et al., CRYPTO 2018) — https://crypto.stanford.edu/~dabo/pubs/abstracts/VDF.html

**Authenticated key exchange (fix the MITM)**
- ZRTP / SAS, RFC 6189 — https://www.rfc-editor.org/rfc/rfc6189
- Signal safety numbers — https://support.signal.org/hc/en-us/articles/360007060632
- Noise Protocol Framework (KK pattern) — https://noiseprotocol.org/noise.html
- SPAKE2 RFC 9382 — https://www.rfc-editor.org/rfc/rfc9382.html · OPAQUE RFC 9807 — https://www.rfc-editor.org/rfc/rfc9807.html · CPace draft — https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/
- X3DH — https://signal.org/docs/specifications/x3dh/

**Forward secrecy / ratcheting**
- Diffie–van Oorschot–Wiener 1992 (PFS definition) — https://doi.org/10.1007/BF00124891
- Signal Double Ratchet — https://signal.org/docs/specifications/doubleratchet/
- TLS 1.3 RFC 8446 (ephemeral-only) — https://datatracker.ietf.org/doc/html/rfc8446
- HKDF RFC 5869 (key separation ≠ FS) — https://datatracker.ietf.org/doc/html/rfc5869

**AEAD & covert channels**
- ChaCha20-Poly1305 RFC 8439 — https://www.rfc-editor.org/rfc/rfc8439
- AES-GCM NIST SP 800-38D — https://csrc.nist.gov/pubs/sp/800/38/d/final · AES-GCM-SIV RFC 8452 — https://www.rfc-editor.org/rfc/rfc8452
- Bellare–Namprempre (generic composition) — https://eprint.iacr.org/2000/025 · Krawczyk (order of enc/auth) — https://eprint.iacr.org/2001/045 · Cryptographic Doom Principle — https://moxie.org/2011/12/13/the-cryptographic-doom-principle.html
- Lampson, confinement/covert channels (1973) — https://www.bwlampson.site/11-Confinement/WebPage.html · Simmons, Prisoners' Problem (1983) — https://doi.org/10.1007/978-1-4684-4730-9_5
- Zander et al., covert-channel survey — (IEEE COMST 2007) · Fridrich–Goljan–Du, LSB steganalysis — https://www.cs.uaf.edu/2015/spring/cs463/lecture/04_06_stego/stego_detection_2001.pdf

**Library of Babel**
- Basile, Theory — https://libraryofbabel.info/theory4.html · About — https://libraryofbabel.info/About.html
- Basile's algorithm repo — https://github.com/librarianofbabel/libraryofbabel.info-algo · tdjsnelling/babel (affine-cipher restatement) — https://github.com/tdjsnelling/babel
- Borges, "The Library of Babel" (1941) — https://en.wikipedia.org/wiki/The_Library_of_Babel

---

## 6. Proposed fix sequence (pending your decisions in §7)

1. **Docs-only relabel** (safe, no behavior change): fix OTP→stream-cipher, PFS→key-separation,
   MtE labeling, Babel compression claim. Honest `CLAUDE.md`/README.
2. **Remove legacy/fallback decrypt paths**; one wire format, reject the rest.
3. **AEAD swap** (if approved): AES-GCM-SIV with header as AAD, in `core.py` *and* the inline
   copy in `babel_oracle.py`.
4. **Authenticate key exchange**: SAS/safety-number compare (minimal) or Noise-KK (robust).
5. **Forward secrecy**: relabel + document (option A) or ratchet (option B).
6. **Reframe astronomy/Babel** as the covert-addressing layer in docs; optionally prototype a
   keyed bijective Babel codec (§2) or an astronomy-based slot selector (public, XOR-mixed only).

---

## 7. Decisions required before editing crypto

- **D1 — Astronomy's role:** covert-addressing layer on a real ECC+AEAD core *(recommended)*;
  keep pursuing it as the key-exchange/secret (shown insecure above); or drop it.
- **D2 — Encryption core:** adopt vetted AEAD (AES-GCM-SIV) *(recommended)* — overrides the
  XOR-only invariant; or keep XOR+HMAC and only harden + relabel.
- **D3 — Forward secrecy:** keep offline determinism + relabel honestly *(recommended)*; or add
  a ratchet for real PFS, sacrificing offline/zero-traffic operation.

---

## 8. Implementation status (2026-12-29)

Decisions taken: **D1** = astronomy is a covert-addressing layer (not the key exchange);
**D2** = adopt AEAD (AES-GCM-SIV default, ChaCha20-Poly1305 optional), overriding the former
XOR-only invariant; **D3** = keep offline determinism and relabel "forward secrecy" honestly as
key separation.

### Done (in `core.py` + the inline copy in `babel_oracle.py`, verified by `demo.py`)

- **AEAD message encryption.** New wire format
  `version(1=0x02) || slot_ts(8) || algo(1) || nonce(12) || AEAD(ct+tag)`; the 22-byte header is
  the AEAD associated data; the original length is carried authenticated inside the AEAD and
  padding stripped after verification. `aead_seal()` / `aead_open()`.
- **One format only.** All legacy/XOR/HMAC/MAGIC frames and decrypt fallbacks removed.
- **Per-slot, per-algorithm key separation.** `aead_key = HKDF(slot_seed, "babel-aead-key-"+algo)`
  — distinct key per session, per slot, and per cipher.
- **Key-exchange authentication.** `safety_number()` — order-independent 256-bit fingerprint of
  both public keys, compared out-of-band (CLI: "Verify peer (safety number)").
- **Honest docs.** `CLAUDE.md`, `README.md`, `PROTOCOL_EXPLANATION.md` relabelled: OTP→keystream,
  "one-time pad / Shannon"→computational AEAD, "forward secrecy"→key separation, Babel
  "compression"→expansion/addressing.

### Post-implementation adversarial review — findings and disposition

An independent review pass confirmed the AEAD core is sound (correct AAD binding, slot-keyed
nonces so a random 96-bit nonce only repeats within one 60 s slot-key, robust length parsing,
byte-for-byte parity between the two files). It found the real gaps in the surrounding protocol:

- **FIXED — Replay bypass (was HIGH).** `cmd_decrypt_message` retries the previous session key, so
  a packet is decryptable for ~2×TTL, but the replay log pruned at 1×TTL — a stale packet could
  replay after its entry was pruned. `_replay_max_age()` now prunes at `2×max(86400, TTL)`.
- **FIXED — Safety number margin (was MEDIUM).** Was 160-bit (≈2²⁰ two-sided MITM margin); now the
  full 256-bit digest (≈128-bit), matching X25519.
- **FIXED — AEAD key not algorithm-bound (was MEDIUM).** Key now separated per cipher (above).
- **FIXED — Crash path (was LOW).** `aead_open()` also catches `UnsupportedAlgorithm` (OpenSSL
  < 3.2 lacks AES-GCM-SIV) and returns `None` instead of raising.
- **FIXED — Reflection / no direction binding (was MEDIUM, pre-existing).** The session key is
  symmetric and the AAD carried no sender identity, so a captured A→B packet reflected back to A
  used to decrypt and be accepted as if from B (A never logged it as a *decrypt*). The sealer's
  X25519 public key is now bound into the AEAD associated data (`AAD = header || sender_pub`) but
  is NOT transmitted — the receiver reconstructs the EXPECTED sender from the peer key it already
  holds, so a reflected packet carries the wrong sender key and fails the tag. Plumbed through
  `aead_seal`/`aead_open`, `Party.encrypt`/`decrypt` (own key / `_peer_public`), and
  `encrypt_data`/`decrypt_data` + the CLI (`cmd_encrypt_message` binds the sender's key,
  `cmd_decrypt_message` the peer's). Regression-tested in `demo.py` (Phase 3d2) and proven with a
  red→green TDD check. The wire bytes are unchanged, and v2 was never released off this branch, so
  this finalizes the v2 AAD rather than bumping the wire version.

### Remaining gaps (recommended follow-ups, NOT yet implemented)

- **ChaCha20-Poly1305 nonce cap (LOW).** Safe in practice (random 96-bit nonce under a per-60 s
  slot key → collision only near ~2³² msgs/slot), but document/enforce a per-slot cap or keep the
  misuse-resistant SIV default for bulk use.
- **Minor:** replay store could be a set (O(1)); `aead_seal` could raise on an unknown algorithm
  name instead of coercing to the default. Cosmetic.
