"""
Babel Oracle Protocol - Core Cryptographic Primitives
=====================================================
Offline mode: SHA-256 CTR as deterministic OTP generator.
Zero network traffic. Both parties derive identical keystreams
from a shared secret + timestamp.

Author: Amr Bekkari
"""

import hashlib
import hmac
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives import serialization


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
# 3. OTP GENERATOR — SHA-256 Counter Mode (offline, zero network)
# =============================================================================

class SHA256_CTR_OTP:
    """
    Deterministic OTP generator using SHA-256 in counter mode.
    
    Given a 32-byte seed, produces an infinite stream of pseudo-random
    bytes: OTP[i] = SHA-256(seed || counter_i)
    
    Properties:
    - Deterministic: same seed → same stream (both parties)
    - CSPRNG: SHA-256 pre-image resistance guarantees unpredictability
    - Offline: zero network traffic
    - Speed: ~300 MB/s on modern CPU
    - 32 bytes output per iteration
    """

    def __init__(self, seed: bytes):
        if len(seed) != 32:
            raise ValueError(f"Seed must be 32 bytes, got {len(seed)}")
        self.seed = seed
        self.counter = 0
        self.buffer = b""

    def generate(self, length: int) -> bytes:
        """Generate `length` bytes of OTP."""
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
    Deterministic OTP generator using ChaCha20 stream cipher.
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
    """Factory: create an OTP generator by backend name."""
    if backend == "chacha20":
        return ChaCha20_OTP(seed)
    return SHA256_CTR_OTP(seed)


# =============================================================================
# 4. XOR ENCRYPTION (Vernam cipher)
# =============================================================================

def xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR data with key (Vernam cipher)."""
    if len(data) > len(key):
        raise ValueError(f"Key too short: {len(key)} < {len(data)}")
    return bytes(a ^ b for a, b in zip(data, key))


# =============================================================================
# 5. MESSAGE FRAMING — with HMAC integrity
# =============================================================================

MAGIC = b"BABEL01"
PAD_BUCKETS = [256, 512, 1024, 2048, 4096]


def _derive_auth_key(session_key: bytes) -> bytes:
    """Derive a dedicated authentication key from the session key (key separation)."""
    return hkdf_expand(session_key, b"babel-auth-key", 32)


def pad_plaintext(plaintext: bytes) -> bytes:
    """Pad plaintext to a fixed bucket size to defeat length-based analysis."""
    size = len(plaintext)
    for bucket in PAD_BUCKETS:
        if size <= bucket:
            return plaintext + os.urandom(bucket - size)
    # Larger than max bucket: pad to next multiple of 4096
    target = ((size + 4095) // 4096) * 4096
    return plaintext + os.urandom(target - size)


def frame_message(plaintext: bytes, session_key: bytes, pad: bool = True) -> bytes:
    """
    Frame a message with length + HMAC for integrity verification.
    Format: MAGIC(7) || LENGTH(4) || PLAINTEXT(N) || HMAC(32)
    Uses a derived auth_key for HMAC (key separation from slot derivation).
    """
    auth_key = _derive_auth_key(session_key)
    original_length = len(plaintext)
    if pad:
        plaintext = pad_plaintext(plaintext)
    length = struct.pack(">I", original_length)
    mac_data = MAGIC + length + plaintext
    mac = hmac.new(auth_key, mac_data, hashlib.sha256).digest()
    return mac_data + mac


def unframe_message(frame: bytes, session_key: bytes) -> Optional[bytes]:
    """
    Unframe and verify a message. Returns plaintext or None if MAC fails.
    Tries derived auth_key first, then raw session_key for legacy compat.
    """
    if len(frame) < 7 + 4 + 32:
        return None
    if frame[:7] != MAGIC:
        return None

    mac_received = frame[-32:]
    mac_data = frame[:-32]

    # Try derived auth_key first (new key-separated format)
    auth_key = _derive_auth_key(session_key)
    mac_computed = hmac.new(auth_key, mac_data, hashlib.sha256).digest()
    if hmac.compare_digest(mac_received, mac_computed):
        length = struct.unpack(">I", frame[7:11])[0]
        plaintext = frame[11 : 11 + length]
        return plaintext if len(plaintext) == length else None

    # Fallback: raw session_key (legacy messages before key separation)
    mac_computed = hmac.new(session_key, mac_data, hashlib.sha256).digest()
    if hmac.compare_digest(mac_received, mac_computed):
        length = struct.unpack(">I", frame[7:11])[0]
        plaintext = frame[11 : 11 + length]
        return plaintext if len(plaintext) == length else None

    return None


# =============================================================================
# 6. HIGH-LEVEL PROTOCOL — Party abstraction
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
    backend: str = "sha256-ctr"

    @property
    def public_key(self) -> bytes:
        return self.keypair.public_bytes

    def establish_key(self, peer_public: bytes):
        """Phase 0: Derive shared master key from peer's public key."""
        shared = self.keypair.derive_shared_secret(peer_public)
        self.master_key = derive_master_key(shared)

    def open_session(self, session_id: int = 0):
        """Phase 1a: Derive session key."""
        if self.master_key is None:
            raise RuntimeError("Call establish_key before open_session")
        self._session_id = session_id
        self.session_key = derive_session_key(self.master_key, session_id)

    def get_otp(self, slot_timestamp: int, length: int, seed_override: bytes = None) -> bytes:
        """Phase 1b: Generate OTP for a given time slot."""
        if self.session_key is None:
            raise RuntimeError("Call open_session before get_otp")
        seed = seed_override or derive_slot_seed(self.session_key, slot_timestamp)
        gen = get_otp_generator(seed, self.backend)
        return gen.generate(length)

    def encrypt(self, plaintext: bytes, slot_timestamp: int, pad: bool = True) -> bytes:
        """Encrypt with embedded timestamp, per-message nonce, and backend byte.
        Wire format: timestamp(8) || nonce(16) || backend(1) || ciphertext"""
        frame = frame_message(plaintext, self.session_key, pad=pad)
        nonce = os.urandom(16)
        seed = derive_slot_seed(self.session_key, slot_timestamp)
        effective_seed = hmac.new(seed, nonce, hashlib.sha256).digest()
        gen = get_otp_generator(effective_seed, self.backend)
        otp = gen.generate(len(frame))
        ciphertext = xor_bytes(frame, otp)
        backend_byte = b"\x01" if self.backend == "chacha20" else b"\x00"
        return struct.pack(">Q", slot_timestamp) + nonce + backend_byte + ciphertext

    def decrypt(self, packet: bytes, slot_timestamp: int = None,
                seen_slots: set = None) -> Optional[bytes]:
        """Decrypt a packet. Tries three wire formats in order:
        1. Unified: timestamp(8) + nonce(16) + backend(1) + ciphertext
        2. Intermediate: nonce(16) + backend(1) + ciphertext (needs slot_timestamp)
        3. Legacy: raw ciphertext (needs slot_timestamp)
        If slot_timestamp is None, derives candidates from current time."""

        # --- Format 1: unified (timestamp embedded) ---
        if len(packet) > 25:
            ts = struct.unpack(">Q", packet[:8])[0]
            nonce = packet[8:24]
            backend_byte = packet[24]
            ct = packet[25:]
            backend = "chacha20" if backend_byte == 0x01 else "sha256-ctr"
            replay_key = f"{ts}:{nonce.hex()}"
            if seen_slots is not None and replay_key in seen_slots:
                return None
            seed = derive_slot_seed(self.session_key, ts)
            effective_seed = hmac.new(seed, nonce, hashlib.sha256).digest()
            gen = get_otp_generator(effective_seed, backend)
            otp = gen.generate(len(ct))
            frame = xor_bytes(ct, otp)
            result = unframe_message(frame, self.session_key)
            if result is not None:
                if seen_slots is not None:
                    seen_slots.add(replay_key)
                return result

        # Slot candidates for legacy formats
        if slot_timestamp is not None:
            ts_list = [slot_timestamp]
        else:
            cur = int(time.time()) // 60 * 60
            ts_list = [cur + off for off in (0, -60, 60, -120, 120)]

        # --- Format 2: intermediate (nonce + backend, no timestamp) ---
        if len(packet) > 17:
            nonce = packet[:16]
            backend_byte = packet[16]
            ct = packet[17:]
            backend = "chacha20" if backend_byte == 0x01 else "sha256-ctr"
            for ts in ts_list:
                replay_key = f"{ts}:{nonce.hex()}"
                if seen_slots is not None and replay_key in seen_slots:
                    continue
                seed = derive_slot_seed(self.session_key, ts)
                effective_seed = hmac.new(seed, nonce, hashlib.sha256).digest()
                gen = get_otp_generator(effective_seed, backend)
                otp = gen.generate(len(ct))
                frame = xor_bytes(ct, otp)
                result = unframe_message(frame, self.session_key)
                if result is not None:
                    if seen_slots is not None:
                        seen_slots.add(replay_key)
                    return result

        # --- Format 3: legacy (raw ciphertext, no nonce, no backend) ---
        for ts in ts_list:
            if seen_slots is not None and ts in seen_slots:
                continue
            seed = derive_slot_seed(self.session_key, ts)
            gen = SHA256_CTR_OTP(seed)
            otp = gen.generate(len(packet))
            frame = xor_bytes(packet, otp)
            result = unframe_message(frame, self.session_key)
            if result is not None:
                if seen_slots is not None:
                    seen_slots.add(ts)
                return result

        return None
