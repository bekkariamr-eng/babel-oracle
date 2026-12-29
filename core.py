"""
Babel Oracle Protocol - Core Cryptographic Primitives
=====================================================
Offline mode: both parties derive an identical deterministic keystream
from a shared secret + timestamp (zero network traffic). Messages are
protected with a vetted AEAD (AES-GCM-SIV by default, ChaCha20-Poly1305
optional), keyed from the per-slot seed — authenticated encryption, not
a hand-rolled XOR-then-HMAC frame.

Author: Amr Bekkari
"""

import hashlib
import hmac
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV, ChaCha20Poly1305
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm


# =============================================================================
# 1. KEY EXCHANGE — ECDH (Curve25519)
# =============================================================================

@dataclass
class KeyPair:
    """An ECDH keypair (Curve25519)."""
    private_key: X25519PrivateKey
    public_bytes: bytes  # 32 bytes raw public key

    @classmethod
    def generate(cls) -> "KeyPair":
        sk = X25519PrivateKey.generate()
        pk_bytes = sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return cls(private_key=sk, public_bytes=pk_bytes)

    def derive_shared_secret(self, peer_public_bytes: bytes) -> bytes:
        """Compute ECDH shared secret with peer's public key."""
        peer_pk = X25519PublicKey.from_public_bytes(peer_public_bytes)
        shared = self.private_key.exchange(peer_pk)
        return shared  # 32 bytes


# =============================================================================
# 2. KEY DERIVATION — HKDF via HMAC-SHA256
# =============================================================================

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract (RFC 5869): PRK = HMAC-SHA256(salt, ikm)"""
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand (RFC 5869): derive `length` bytes from PRK."""
    n = (length + 31) // 32
    okm = b""
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
    return okm[:length]


def derive_master_key(shared_secret: bytes) -> bytes:
    """Derive master key from ECDH shared secret."""
    prk = hkdf_extract(b"babel-oracle-v1-salt", shared_secret)
    return hkdf_expand(prk, b"babel-oracle-master-key", 32)


def derive_session_key(master_key: bytes, session_id: int) -> bytes:
    """Derive per-session key (e.g., one per day)."""
    info = b"babel-session-" + struct.pack(">Q", session_id)
    prk = hkdf_extract(master_key, info)
    return hkdf_expand(prk, b"session-key", 32)


def derive_slot_seed(session_key: bytes, timestamp: int) -> bytes:
    """Derive per-slot seed from session key + time slot."""
    return hmac.new(
        session_key,
        struct.pack(">Q", timestamp),
        hashlib.sha256,
    ).digest()


# =============================================================================
# 3. DETERMINISTIC KEYSTREAM — the offline "oracle"
# =============================================================================
# Both parties derive the SAME keystream from the same slot seed with no
# communication. This is the project's core property. It is used for
# statistical validation (NIST SP 800-22 suite) and as the basis for the
# optional covert-addressing layer (Babel Index). Message confidentiality
# and integrity are NOT provided by XORing against this stream — that is the
# job of the AEAD in section 5.

class SHA256_CTR_OTP:
    """
    Deterministic keystream generator using SHA-256 in counter mode.

    Given a 32-byte seed, produces a stream of pseudo-random bytes:
    stream[i] = SHA-256(seed || counter_i)

    Properties:
    - Deterministic: same seed → same stream (both parties)
    - CSPRNG-grade: SHA-256 pre-image resistance guarantees unpredictability
    - Offline: zero network traffic
    - 32 bytes output per iteration
    """

    def __init__(self, seed: bytes):
        if len(seed) != 32:
            raise ValueError(f"Seed must be 32 bytes, got {len(seed)}")
        self.seed = seed
        self.counter = 0
        self.buffer = b""

    def generate(self, length: int) -> bytes:
        """Generate `length` bytes of keystream."""
        while len(self.buffer) < length:
            block = hashlib.sha256(
                self.seed + struct.pack(">Q", self.counter)
            ).digest()
            self.buffer += block
            self.counter += 1

        result = self.buffer[:length]
        self.buffer = self.buffer[length:]
        return result

    def reset(self):
        """Reset to beginning of stream."""
        self.counter = 0
        self.buffer = b""


class ChaCha20_OTP:
    """
    Deterministic keystream generator using the ChaCha20 stream cipher.
    Same interface as SHA256_CTR_OTP but ~100x faster via OpenSSL.
    """

    def __init__(self, seed: bytes):
        if len(seed) != 32:
            raise ValueError(f"Seed must be 32 bytes, got {len(seed)}")
        from cryptography.hazmat.primitives.ciphers import Cipher
        from cryptography.hazmat.primitives.ciphers.algorithms import ChaCha20
        key = hkdf_expand(seed, b"chacha20-key", 32)
        nonce = hkdf_expand(seed, b"chacha20-nonce", 16)
        algorithm = ChaCha20(key, nonce)
        self._cipher = Cipher(algorithm, mode=None)
        self._encryptor = self._cipher.encryptor()
        self._seed = seed
        self._key = key
        self._nonce = nonce

    def generate(self, length: int) -> bytes:
        """Generate `length` bytes of keystream. Maintains state across calls."""
        return self._encryptor.update(b"\x00" * length)

    def reset(self):
        """Reset to beginning of stream."""
        from cryptography.hazmat.primitives.ciphers import Cipher
        from cryptography.hazmat.primitives.ciphers.algorithms import ChaCha20
        algorithm = ChaCha20(self._key, self._nonce)
        self._cipher = Cipher(algorithm, mode=None)
        self._encryptor = self._cipher.encryptor()


def get_otp_generator(seed: bytes, backend: str = "sha256-ctr"):
    """Factory: create a keystream generator by backend name."""
    if backend == "chacha20":
        return ChaCha20_OTP(seed)
    return SHA256_CTR_OTP(seed)


# =============================================================================
# 4. XOR (Vernam) — keystream utility
# =============================================================================
# Retained for the keystream/addressing layer and tests. Message encryption
# uses the AEAD below, NOT raw XOR.

def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR data with key (Vernam combiner)."""
    if len(data) > len(key):
        raise ValueError(f"Key too short: {len(key)} < {len(data)}")
    return bytes(a ^ b for a, b in zip(data, key))


# =============================================================================
# 5. AUTHENTICATED ENCRYPTION — AEAD (AES-GCM-SIV / ChaCha20-Poly1305)
# =============================================================================
# Confidentiality AND integrity come from a standard AEAD, keyed from the
# per-slot seed. The cleartext header (version, slot timestamp, algorithm,
# nonce) is bound to the ciphertext as associated data, so any tampering with
# it is detected. The sender's public key is also bound into the AAD (but not
# transmitted), tying each packet to its originator so it cannot be reflected
# back to its own sender. The original (unpadded) length is carried
# authenticated inside the AEAD plaintext so length-hiding padding can be
# stripped after verification. One wire format only — no legacy fallbacks.

PROTOCOL_VERSION = 0x02                       # wire-format version ("BABEL02")
PAD_BUCKETS = [256, 512, 1024, 2048, 4096]    # length-hiding bucket sizes

AEAD_CHACHA20POLY1305 = 0x00
AEAD_AESGCMSIV = 0x01
DEFAULT_AEAD = "aes-gcm-siv"

_AEAD_NAME_TO_BYTE = {
    "chacha20-poly1305": AEAD_CHACHA20POLY1305,
    "aes-gcm-siv": AEAD_AESGCMSIV,
}
_AEAD_BYTE_TO_NAME = {v: k for k, v in _AEAD_NAME_TO_BYTE.items()}

# Header: version(1) || slot_ts(8) || algo(1) || nonce(12)
_HEADER_LEN = 1 + 8 + 1 + 12
_NONCE_LEN = 12
_TAG_LEN = 16


def _aead_cipher(name: str, key: bytes):
    """Return an AEAD cipher instance for the given algorithm name."""
    if name == "chacha20-poly1305":
        return ChaCha20Poly1305(key)
    if name == "aes-gcm-siv":
        return AESGCMSIV(key)
    raise ValueError(f"Unknown AEAD algorithm: {name}")


def derive_aead_key(slot_seed: bytes, aead: str) -> bytes:
    """Derive a dedicated 32-byte AEAD key from the slot seed, bound to the
    algorithm name — key separation across sessions, slots AND ciphers so the
    two AEADs never share a key."""
    return hkdf_expand(slot_seed, b"babel-aead-key-" + aead.encode(), 32)


def _pad_to_bucket(data: bytes) -> bytes:
    """Pad `data` up to the next fixed bucket size (defeats length analysis)."""
    size = len(data)
    for bucket in PAD_BUCKETS:
        if size <= bucket:
            return data + os.urandom(bucket - size)
    target = ((size + 4095) // 4096) * 4096
    return data + os.urandom(target - size)


def pad_plaintext(plaintext: bytes) -> bytes:
    """Backward-compatible alias for :func:`_pad_to_bucket`."""
    return _pad_to_bucket(plaintext)


def aead_seal(plaintext: bytes, session_key: bytes, slot_ts: int,
              aead: str = DEFAULT_AEAD, pad: bool = True,
              sender_pub: bytes = b"") -> bytes:
    """Encrypt-and-authenticate a message into a wire packet.

    Packet: version(1) || slot_ts(8) || algo(1) || nonce(12) || AEAD(ct+tag)

    The AEAD associated data is ``header || sender_pub``. ``sender_pub`` (the
    sealer's X25519 public key) is authenticated but NOT transmitted — the
    receiver reconstructs it from the peer key it already holds. Because the
    session key is symmetric (identical in both directions), this identity
    binding is what stops a captured packet from being reflected back to its own
    sender and accepted as the peer's. With the default empty ``sender_pub`` the
    AAD is just the header (no direction binding).
    """
    algo_byte = _AEAD_NAME_TO_BYTE.get(aead, AEAD_AESGCMSIV)
    aead = _AEAD_BYTE_TO_NAME[algo_byte]
    inner = struct.pack(">I", len(plaintext)) + plaintext
    if pad:
        inner = _pad_to_bucket(inner)
    nonce = os.urandom(_NONCE_LEN)
    header = (struct.pack(">B", PROTOCOL_VERSION)
              + struct.pack(">Q", slot_ts)
              + struct.pack(">B", algo_byte)
              + nonce)
    slot_seed = derive_slot_seed(session_key, slot_ts)
    key = derive_aead_key(slot_seed, aead)
    ct = _aead_cipher(aead, key).encrypt(nonce, inner, header + sender_pub)
    return header + ct


def aead_open(packet: bytes, session_key: bytes,
              sender_pub: bytes = b"") -> Optional[Tuple[int, bytes, bytes]]:
    """Verify and decrypt a wire packet.

    Returns (slot_ts, nonce, plaintext) on success, or None if the packet is
    malformed, the version is unknown, the algorithm is unknown, or the AEAD
    authentication tag fails (wrong key, wrong slot, tampering, or wrong sender).

    ``sender_pub`` is the EXPECTED sender's public key (the peer, from the
    receiver's point of view). It must be bound into the AAD exactly as the
    sealer bound its own key; a packet reflected to its originator carries the
    wrong sender key here and fails the tag.
    """
    if len(packet) < _HEADER_LEN + _TAG_LEN:
        return None
    if packet[0] != PROTOCOL_VERSION:
        return None
    slot_ts = struct.unpack(">Q", packet[1:9])[0]
    algo_byte = packet[9]
    nonce = packet[10:22]
    ct = packet[22:]
    aead = _AEAD_BYTE_TO_NAME.get(algo_byte)
    if aead is None:
        return None
    header = packet[:_HEADER_LEN]
    slot_seed = derive_slot_seed(session_key, slot_ts)
    key = derive_aead_key(slot_seed, aead)
    try:
        inner = _aead_cipher(aead, key).decrypt(nonce, ct, header + sender_pub)
    except (InvalidTag, UnsupportedAlgorithm):
        # Auth failure, or the platform's OpenSSL lacks this AEAD — reject.
        return None
    if len(inner) < 4:
        return None
    length = struct.unpack(">I", inner[:4])[0]
    plaintext = inner[4:4 + length]
    if len(plaintext) != length:
        return None
    return slot_ts, nonce, plaintext


# =============================================================================
# 6. KEY-EXCHANGE AUTHENTICATION — safety number (MITM detection)
# =============================================================================
# ECDH alone is unauthenticated: an active attacker who substitutes public
# keys during the one-time exchange can sit in the middle. The safety number
# is a short fingerprint of BOTH public keys that each party computes locally
# and compares over an authenticated out-of-band channel (voice call, in
# person). Identical numbers ⇒ no MITM. It does not change the wire format.

def safety_number(pub_a: bytes, pub_b: bytes) -> str:
    """Stable, order-independent fingerprint of two public keys.

    Both parties compute the SAME value regardless of argument order; render
    it, read it aloud to each other over an authenticated channel, and confirm
    they match before trusting the exchange.
    """
    lo, hi = sorted([pub_a, pub_b])
    digest = hashlib.sha256(b"babel-safety-number-v1" + lo + hi).hexdigest().upper()
    # Full 256-bit digest (8 groups of 8 hex) → ~128-bit collision resistance,
    # matching X25519's level so the SAS is not the weakest link.
    return " ".join(digest[i:i + 8] for i in range(0, 64, 8))


# =============================================================================
# 7. HIGH-LEVEL PROTOCOL — Party abstraction
# =============================================================================

@dataclass
class Party:
    """
    A protocol participant (Alice or Bob).

    Holds key material and can encrypt/decrypt messages in a given time slot.
    """
    name: str
    keypair: KeyPair = field(default_factory=KeyPair.generate)
    master_key: Optional[bytes] = None
    session_key: Optional[bytes] = None
    _session_id: int = 0
    aead: str = DEFAULT_AEAD
    _peer_public: Optional[bytes] = None   # set by establish_key; bound into AAD

    @property
    def public_key(self) -> bytes:
        return self.keypair.public_bytes

    def establish_key(self, peer_public: bytes):
        """Phase 0: Derive shared master key from peer's public key."""
        shared = self.keypair.derive_shared_secret(peer_public)
        self.master_key = derive_master_key(shared)
        self._peer_public = peer_public

    def safety_number(self, peer_public: bytes = None) -> str:
        """Fingerprint of this party's and the peer's public keys (MITM check)."""
        peer = peer_public or self._peer_public
        if peer is None:
            raise RuntimeError("Call establish_key or pass peer_public")
        return safety_number(self.public_key, peer)

    def open_session(self, session_id: int = 0):
        """Phase 1a: Derive session key."""
        if self.master_key is None:
            raise RuntimeError("Call establish_key before open_session")
        self._session_id = session_id
        self.session_key = derive_session_key(self.master_key, session_id)

    def get_otp(self, slot_timestamp: int, length: int,
                backend: str = "sha256-ctr", seed_override: bytes = None) -> bytes:
        """Generate the deterministic shared keystream for a time slot.

        This is the offline oracle both parties agree on without communicating;
        it underpins statistical validation and the optional covert-addressing
        layer. It is NOT the message cipher — confidentiality and integrity are
        provided by the AEAD in encrypt()/decrypt().
        """
        if self.session_key is None:
            raise RuntimeError("Call open_session before get_otp")
        seed = seed_override or derive_slot_seed(self.session_key, slot_timestamp)
        gen = get_otp_generator(seed, backend)
        return gen.generate(length)

    def encrypt(self, plaintext: bytes, slot_timestamp: int, pad: bool = True) -> bytes:
        """Authenticated-encrypt a message for a time slot.

        Wire format: version(1) || slot_ts(8) || algo(1) || nonce(12) || AEAD.
        """
        if self.session_key is None:
            raise RuntimeError("Call open_session before encrypt")
        return aead_seal(plaintext, self.session_key, slot_timestamp,
                         aead=self.aead, pad=pad, sender_pub=self.public_key)

    def decrypt(self, packet: bytes, slot_timestamp: int = None,
                seen_slots: set = None) -> Optional[bytes]:
        """Verify-and-decrypt a packet.

        The slot timestamp is read from the packet; `slot_timestamp` is accepted
        for backward compatibility but ignored. Returns the plaintext, or None
        if authentication fails or the (slot_ts, nonce) pair was already seen
        (replay) when `seen_slots` is provided.
        """
        if self.session_key is None:
            raise RuntimeError("Call open_session before decrypt")
        if self._peer_public is None:
            raise RuntimeError("Call establish_key before decrypt")
        # Bind the EXPECTED sender (the peer) so a reflected packet is rejected.
        opened = aead_open(packet, self.session_key, sender_pub=self._peer_public)
        if opened is None:
            return None
        slot_ts, nonce, plaintext = opened
        replay_key = f"{slot_ts}:{nonce.hex()}"
        if seen_slots is not None:
            if replay_key in seen_slots:
                return None
            seen_slots.add(replay_key)
        return plaintext
