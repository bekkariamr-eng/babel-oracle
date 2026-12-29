#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║          BABEL ORACLE — Covert Communication Tool           ║
║         Zero Infrastructure. Zero Detection. OTP.           ║
║                                                             ║
║  Author: Amr Bekkari                                        ║
║  ENSA Tanger — Cybersecurity Engineering                    ║
╚══════════════════════════════════════════════════════════════╝

Standalone offline covert channel using:
  - ECDH Curve25519 key exchange (+ safety-number MITM check)
  - HKDF hierarchical key derivation
  - Deterministic per-slot keystream (zero network)
  - AEAD message encryption (AES-GCM-SIV / ChaCha20-Poly1305)
  - Header-bound authentication (associated data)
"""

import hashlib
import hmac
import os
import sys
import struct
import time
import math
import json
import base64
import getpass
from pathlib import Path
from typing import Optional, Tuple

# ═══════════════════════════════════════════════════════════════
# CRYPTO CORE
# ═══════════════════════════════════════════════════════════════

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey,
    )
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives.ciphers.aead import (
        AESGCM, AESGCMSIV, ChaCha20Poly1305,
    )
    from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
except ImportError:
    print("\n  FATAL: 'cryptography' package is required.")
    print("  Install it with: pip install cryptography")
    sys.exit(1)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()

def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    n = (length + 31) // 32
    okm, t = b"", b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
    return okm[:length]

def derive_master_key(shared_secret: bytes) -> bytes:
    prk = hkdf_extract(b"babel-oracle-v1-salt", shared_secret)
    return hkdf_expand(prk, b"babel-oracle-master-key", 32)

def derive_session_key(master_key: bytes, session_id: int) -> bytes:
    info = b"babel-session-" + struct.pack(">Q", session_id)
    prk = hkdf_extract(master_key, info)
    return hkdf_expand(prk, b"session-key", 32)

def derive_slot_seed(session_key: bytes, timestamp: int) -> bytes:
    return hmac.new(session_key, struct.pack(">Q", timestamp), hashlib.sha256).digest()

def sha256_ctr_generate(seed: bytes, length: int) -> bytes:
    """SHA-256 Counter Mode OTP generator."""
    out, ctr = b"", 0
    while len(out) < length:
        out += hashlib.sha256(seed + struct.pack(">Q", ctr)).digest()
        ctr += 1
    return out[:length]

def chacha20_generate(seed: bytes, length: int) -> bytes:
    """ChaCha20 keystream generator (fast, hardware-accelerated)."""
    from cryptography.hazmat.primitives.ciphers import Cipher
    from cryptography.hazmat.primitives.ciphers.algorithms import ChaCha20
    key = hkdf_expand(seed, b"chacha20-key", 32)
    nonce = hkdf_expand(seed, b"chacha20-nonce", 16)
    cipher = Cipher(ChaCha20(key, nonce), mode=None)
    encryptor = cipher.encryptor()
    return encryptor.update(b"\x00" * length)


def generate_otp(seed: bytes, length: int, backend: str = "sha256-ctr") -> bytes:
    """Generate OTP bytes using the configured backend."""
    if backend == "chacha20":
        return chacha20_generate(seed, length)
    return sha256_ctr_generate(seed, length)

def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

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

_HEADER_LEN = 1 + 8 + 1 + 12    # version || slot_ts || algo || nonce(12)
_NONCE_LEN = 12
_TAG_LEN = 16


def _aead_cipher(name: str, key: bytes):
    if name == "chacha20-poly1305":
        return ChaCha20Poly1305(key)
    if name == "aes-gcm-siv":
        return AESGCMSIV(key)
    raise ValueError(f"Unknown AEAD algorithm: {name}")


def derive_aead_key(slot_seed: bytes, aead: str) -> bytes:
    """Derive a dedicated 32-byte AEAD key from the slot seed, bound to the
    algorithm name — key separation across sessions, slots AND ciphers."""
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
    """Backward-compatible alias for _pad_to_bucket."""
    return _pad_to_bucket(plaintext)


def aead_seal(plaintext: bytes, session_key: bytes, slot_ts: int,
              aead: str = DEFAULT_AEAD, pad: bool = True,
              sender_pub: bytes = b"") -> bytes:
    """Encrypt-and-authenticate a message into a wire packet.
    Packet: version(1) || slot_ts(8) || algo(1) || nonce(12) || AEAD(ct+tag).

    AAD = header || sender_pub. The sender's X25519 public key is authenticated
    but not transmitted (the receiver reconstructs it from the peer key it holds),
    binding each packet to its originator so it cannot be reflected back to its
    own sender under the symmetric session key."""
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


def aead_open(packet: bytes, session_key: bytes, sender_pub: bytes = b""):
    """Verify and decrypt a wire packet.
    Returns (slot_ts, nonce, plaintext) or None on malformed/auth failure.
    sender_pub is the EXPECTED sender (the peer); it is bound into the AAD so a
    packet reflected to its originator carries the wrong sender key and fails."""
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


def safety_number(pub_a: bytes, pub_b: bytes) -> str:
    """Order-independent fingerprint of two public keys for MITM detection.
    Both parties compute the SAME value; compare it over an authenticated
    out-of-band channel (voice, in person) before trusting the key exchange."""
    lo, hi = sorted([pub_a, pub_b])
    digest = hashlib.sha256(b"babel-safety-number-v1" + lo + hi).hexdigest().upper()
    # Full 256-bit digest (8 groups of 8 hex) → ~128-bit collision resistance.
    return " ".join(digest[i:i + 8] for i in range(0, 64, 8))


# ═══════════════════════════════════════════════════════════════
# KEY MANAGEMENT
# ═══════════════════════════════════════════════════════════════

KEYS_DIR = Path.home() / ".babel-oracle"

def ensure_keys_dir():
    KEYS_DIR.mkdir(parents=True, exist_ok=True)

def generate_keypair() -> Tuple[bytes, bytes]:
    """Generate ECDH keypair (X25519). Returns (private_bytes, public_bytes)."""
    sk = X25519PrivateKey.generate()
    priv = sk.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub = sk.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return priv, pub

def compute_shared_secret(my_priv: bytes, peer_pub: bytes) -> bytes:
    """Compute ECDH shared secret (X25519)."""
    sk = X25519PrivateKey.from_private_bytes(my_priv)
    pk = X25519PublicKey.from_public_bytes(peer_pub)
    return sk.exchange(pk)

def encrypt_private_key(priv_bytes: bytes, passphrase: str) -> dict:
    """Encrypt a private key with PBKDF2 + AES-256-GCM."""
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    derived_key = kdf.derive(passphrase.encode("utf-8"))
    nonce = os.urandom(12)
    ct = AESGCM(derived_key).encrypt(nonce, priv_bytes, None)
    return {
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ct).decode(),
    }


def decrypt_private_key(enc_data: dict, passphrase: str) -> bytes:
    """Decrypt a private key encrypted with PBKDF2 + AES-256-GCM."""
    salt = base64.b64decode(enc_data["salt"])
    nonce = base64.b64decode(enc_data["nonce"])
    ct = base64.b64decode(enc_data["ciphertext"])
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    derived_key = kdf.derive(passphrase.encode("utf-8"))
    return AESGCM(derived_key).decrypt(nonce, ct, None)


def save_identity(name: str, priv: bytes, pub: bytes, passphrase: str = None):
    ensure_keys_dir()
    if passphrase:
        data = {
            "name": name,
            "version": 2,
            "encrypted": True,
            "private_enc": encrypt_private_key(priv, passphrase),
            "public": base64.b64encode(pub).decode(),
        }
    else:
        data = {"name": name, "private": base64.b64encode(priv).decode(),
                "public": base64.b64encode(pub).decode()}
    path = KEYS_DIR / f"{name}.identity.json"
    path.write_text(json.dumps(data, indent=2))
    if sys.platform != "win32":
        import stat
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    return path

def load_identity(name: str) -> Tuple[bytes, bytes]:
    path = KEYS_DIR / f"{name}.identity.json"
    if not path.exists():
        raise FileNotFoundError(f"Identity '{name}' not found at {path}")
    data = json.loads(path.read_text())

    if data.get("encrypted"):
        passphrase = getpass.getpass("  Passphrase for identity: ")
        try:
            priv = decrypt_private_key(data["private_enc"], passphrase)
        except Exception:
            raise ValueError("Wrong passphrase or corrupted key file")
        return priv, base64.b64decode(data["public"])

    return base64.b64decode(data["private"]), base64.b64decode(data["public"])


def load_identity_public(name: str) -> bytes:
    """Read only the (cleartext) public key of an identity — no passphrase."""
    path = KEYS_DIR / f"{name}.identity.json"
    if not path.exists():
        raise FileNotFoundError(f"Identity '{name}' not found at {path}")
    data = json.loads(path.read_text())
    return base64.b64decode(data["public"])


def save_peer_key(peer_name: str, pub: bytes):
    ensure_keys_dir()
    data = {"name": peer_name, "public": base64.b64encode(pub).decode()}
    path = KEYS_DIR / f"{peer_name}.peer.json"
    path.write_text(json.dumps(data, indent=2))
    return path

def load_peer_key(peer_name: str) -> bytes:
    path = KEYS_DIR / f"{peer_name}.peer.json"
    if not path.exists():
        raise FileNotFoundError(f"Peer key '{peer_name}' not found at {path}")
    data = json.loads(path.read_text())
    return base64.b64decode(data["public"])

def derive_session(my_priv: bytes, peer_pub: bytes, session_id: int) -> bytes:
    shared = compute_shared_secret(my_priv, peer_pub)
    master = derive_master_key(shared)
    return derive_session_key(master, session_id)


# ═══════════════════════════════════════════════════════════════
# REPLAY PROTECTION
# ═══════════════════════════════════════════════════════════════

REPLAY_LOG_PATH = KEYS_DIR / "replay_log.json"


def _replay_max_age() -> int:
    """Replay entries must outlive the FULL decrypt window. cmd_decrypt_message
    also retries with the PREVIOUS session key, so a packet stays decryptable for
    up to ~2x the TTL; pruning sooner would let a stale packet replay after its
    entry is gone but while the prev-session key still accepts it."""
    cfg = load_config()
    return 2 * max(86400, cfg.get("session_ttl", 86400))


def load_replay_log() -> dict:
    """Load replay log from disk. Prune entries older than the session TTL."""
    if not REPLAY_LOG_PATH.exists():
        return {}
    try:
        log = json.loads(REPLAY_LOG_PATH.read_text())
    except (json.JSONDecodeError, IOError):
        return {}
    cutoff = int(time.time()) - _replay_max_age()
    for peer in list(log.keys()):
        kept = []
        for entry in log[peer]:
            if isinstance(entry, int):
                if entry >= cutoff:
                    kept.append(entry)
            else:
                # New format: "slot_ts:nonce_hex" — extract the numeric timestamp
                try:
                    ts = int(entry.split(":")[0])
                    if ts >= cutoff:
                        kept.append(entry)
                except (ValueError, IndexError):
                    pass  # discard malformed entries
        log[peer] = kept
        if not log[peer]:
            del log[peer]
    return log


def save_replay_log(log: dict):
    """Save replay log to disk."""
    ensure_keys_dir()
    REPLAY_LOG_PATH.write_text(json.dumps(log, indent=2))


SESSION_TTL = 86400  # Default: 24 hours
CONFIG_PATH = KEYS_DIR / "config.json"



def load_config() -> dict:
    """Load config from disk. Returns defaults if not found."""
    defaults = {"session_ttl": SESSION_TTL, "aead": DEFAULT_AEAD}
    if not CONFIG_PATH.exists():
        return defaults
    try:
        cfg = json.loads(CONFIG_PATH.read_text())
        for k, v in defaults.items():
            cfg.setdefault(k, v)
        return cfg
    except (json.JSONDecodeError, IOError):
        return defaults


def save_config(cfg: dict):
    """Save config to disk."""
    ensure_keys_dir()
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2))


def get_session_id(ttl: int = 86400) -> int:
    """Derive session ID from UTC epoch, consistent across timezones."""
    return int(time.time()) // ttl


def check_session_expiry(ttl: int) -> int:
    """Return seconds remaining in the current session epoch.
    Derived directly from the clock — no stored state needed."""
    now = int(time.time())
    return ttl - (now % ttl)


# ═══════════════════════════════════════════════════════════════
# ENCRYPT / DECRYPT ENGINE
# ═══════════════════════════════════════════════════════════════

def get_slot_timestamp() -> int:
    """Current 60-second time slot."""
    return int(time.time()) // 60 * 60

def encrypt_data(plaintext: bytes, session_key: bytes, slot_ts: int,
                 pad: bool = True, aead: str = DEFAULT_AEAD,
                 sender_pub: bytes = b"") -> bytes:
    """Authenticated-encrypt plaintext into a wire packet.
    Packet: version(1) || slot_ts(8) || algo(1) || nonce(12) || AEAD(ct+tag).
    Pass sender_pub (the sender's public key) to bind sender identity into the
    AAD and defeat reflection."""
    if not sender_pub:
        raise ValueError("encrypt_data requires sender_pub (the sender's public "
                         "key) to bind sender identity and defeat reflection")
    return aead_seal(plaintext, session_key, slot_ts, aead=aead, pad=pad,
                     sender_pub=sender_pub)


def decrypt_data(packet: bytes, session_key: bytes,
                 peer_name: str = None, replay_log: dict = None,
                 sender_pub: bytes = b"") -> Optional[bytes]:
    """Verify-and-decrypt a wire packet. Returns plaintext, or None on auth
    failure / replay. One format only — no legacy fallback. Pass sender_pub (the
    EXPECTED sender = the peer's public key) to reject reflected packets."""
    if not sender_pub:
        raise ValueError("decrypt_data requires sender_pub (the EXPECTED sender's "
                         "public key) to reject reflected packets")
    opened = aead_open(packet, session_key, sender_pub=sender_pub)
    if opened is None:
        return None
    slot_ts, nonce, plaintext = opened
    replay_key = f"{slot_ts}:{nonce.hex()}"
    if peer_name and replay_log is not None:
        if replay_key in replay_log.get(peer_name, []):
            return None
        replay_log.setdefault(peer_name, []).append(replay_key)
    return plaintext


# ═══════════════════════════════════════════════════════════════
# NIST SP 800-22 TESTS
# ═══════════════════════════════════════════════════════════════

def frequency_test(data: bytes) -> Tuple[float, bool]:
    n = len(data) * 8
    s = sum(bin(b).count("1") for b in data)
    s_obs = abs(2 * s - n) / math.sqrt(n)
    p = math.erfc(s_obs / math.sqrt(2))
    return p, p >= 0.01

def entropy_per_byte(data: bytes) -> float:
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return -sum((f/n) * math.log2(f/n) for f in freq if f > 0)

def run_quality_tests(seed: bytes, size: int = 50000) -> dict:
    data = sha256_ctr_generate(seed, size)
    p_freq, pass_freq = frequency_test(data)
    ent = entropy_per_byte(data)
    return {
        "frequency_monobit": {"p": round(p_freq, 6), "pass": pass_freq},
        "entropy_per_byte": {"value": round(ent, 4), "pass": ent >= 7.9},
        "sample_size": size,
    }


# ═══════════════════════════════════════════════════════════════
# CLI INTERFACE
# ═══════════════════════════════════════════════════════════════

BANNER = r"""
 ____        _          _    ___                 _      
| __ )  __ _| |__   ___| |  / _ \ _ __ __ _  ___| | ___ 
|  _ \ / _` | '_ \ / _ \ | | | | | '__/ _` |/ __| |/ _ \
| |_) | (_| | |_) |  __/ | | |_| | | | (_| | (__| |  __/
|____/ \__,_|_.__/ \___|_|  \___/|_|  \__,_|\___|_|\___|

  Covert Communication Protocol — Zero Infrastructure
  By Amr Bekkari | ENSA Tanger | Cybersecurity Engineering
"""

def clear():
    os.system("cls" if os.name == "nt" else "clear")

def pause():
    input("\n  Press Enter to continue...")

def header(title: str):
    w = 60
    print(f"\n  {'─'*w}")
    print(f"  {title}")
    print(f"  {'─'*w}")

def menu_choice(options: list) -> int:
    for i, opt in enumerate(options, 1):
        print(f"  [{i}] {opt}")
    print()
    while True:
        try:
            c = int(input("  > "))
            if 1 <= c <= len(options):
                return c
        except (ValueError, EOFError):
            pass
        print("  Invalid choice. Try again.")


def cmd_generate_identity():
    header("GENERATE IDENTITY (ECDH Keypair)")
    name = input("  Your identity name (e.g., alice): ").strip().lower()
    if not name:
        print("  Cancelled.")
        return

    priv, pub = generate_keypair()

    # Offer passphrase protection
    passphrase = None
    protect = input("  Protect private key with a passphrase? [y/N]: ").strip().lower()
    if protect == "y":
        p1 = getpass.getpass("  Passphrase: ")
        p2 = getpass.getpass("  Confirm passphrase: ")
        if p1 != p2:
            print("  Passphrases do not match. Saving WITHOUT encryption.")
        elif not p1:
            print("  Empty passphrase. Saving WITHOUT encryption.")
        else:
            passphrase = p1

    path = save_identity(name, priv, pub, passphrase=passphrase)

    print(f"\n  Identity '{name}' created!")
    if passphrase:
        print(f"  Private key is ENCRYPTED (PBKDF2 + AES-256-GCM)")
    print(f"  Saved to: {path}")
    print(f"\n  Your PUBLIC KEY (share this with your peer):\n")
    print(f"  {base64.b64encode(pub).decode()}")
    print(f"\n  Copy this key and send it to your peer via any channel.")
    print(f"  The public key reveals nothing about your private key.")
    pause()


def cmd_import_peer():
    header("IMPORT PEER PUBLIC KEY")
    peer_name = input("  Peer name (e.g., bob): ").strip().lower()
    if not peer_name:
        print("  Cancelled.")
        return
    pub_b64 = input("  Peer's public key (base64): ").strip()
    try:
        pub = base64.b64decode(pub_b64)
        if len(pub) != 32:
            print(f"  Error: key must be 32 bytes, got {len(pub)}")
            return
    except Exception as e:
        print(f"  Error: {e}")
        return

    path = save_peer_key(peer_name, pub)
    print(f"\n  Peer '{peer_name}' imported!")
    print(f"  Saved to: {path}")
    print(f"  Next: run 'Verify peer (safety number)' to rule out a MITM.")
    pause()


def cmd_verify_peer():
    header("VERIFY PEER (SAFETY NUMBER)")
    print("  The safety number is a fingerprint of BOTH public keys.")
    print("  Compare it with your peer over an authenticated channel")
    print("  (phone call, in person). If it matches on both sides, no")
    print("  attacker substituted keys during the exchange.\n")
    my_name = input("  Your identity name: ").strip().lower()
    peer_name = input("  Peer name: ").strip().lower()
    try:
        my_pub = load_identity_public(my_name)
        peer_pub = load_peer_key(peer_name)
    except FileNotFoundError as e:
        print(f"\n  Error: {e}")
        pause()
        return
    sn = safety_number(my_pub, peer_pub)
    print(f"\n  Safety number for {my_name} <-> {peer_name}:\n")
    print(f"      {sn}\n")
    print("  Read it aloud to your peer and confirm it matches theirs.")
    pause()


def cmd_encrypt_message():
    header("ENCRYPT MESSAGE")
    my_name = input("  Your identity name: ").strip().lower()
    peer_name = input("  Peer name: ").strip().lower()

    try:
        my_priv, my_pub = load_identity(my_name)
        peer_pub = load_peer_key(peer_name)
    except FileNotFoundError as e:
        print(f"\n  Error: {e}")
        pause()
        return

    cfg = load_config()
    ttl = cfg["session_ttl"]
    session_id = get_session_id(ttl)
    session_key = derive_session(my_priv, peer_pub, session_id)

    remaining = check_session_expiry(ttl)
    if remaining < 120:
        print(f"\n  WARNING: Session rotates in {remaining}s — recipient may need the next key")
    else:
        hours_left = remaining / 3600
        print(f"  Session TTL: {hours_left:.1f}h remaining")

    slot_ts = get_slot_timestamp()
    aead = cfg.get("aead", DEFAULT_AEAD)

    print(f"\n  Session ID: {session_id}")
    print(f"  Time slot:  {slot_ts} ({time.strftime('%H:%M UTC', time.gmtime(slot_ts))})")
    print()

    mode = input("  [1] Text message  [2] File\n  > ").strip()

    if mode == "2":
        filepath = input("  File path: ").strip().strip('"')
        try:
            plaintext = Path(filepath).read_bytes()
            print(f"  Read {len(plaintext)} bytes from {filepath}")
        except Exception as e:
            print(f"  Error: {e}")
            pause()
            return
    else:
        msg = input("  Message: ")
        plaintext = msg.encode("utf-8")

    # Compute padded size for display
    padded_size = len(plaintext)
    for bucket in PAD_BUCKETS:
        if padded_size <= bucket:
            padded_size = bucket
            break
    else:
        padded_size = ((padded_size + 4095) // 4096) * 4096

    t0 = time.perf_counter()
    packet = encrypt_data(plaintext, session_key, slot_ts, aead=aead,
                          sender_pub=my_pub)
    elapsed = time.perf_counter() - t0

    encoded = base64.b64encode(packet).decode()

    print(f"\n  Encrypted in {elapsed*1e6:.0f} us")
    print(f"  AEAD cipher: {aead}")
    print(f"  Plaintext:   {len(plaintext)} bytes")
    print(f"  Padded to:   {padded_size} bytes")
    print(f"  Ciphertext:  {len(packet)} bytes")
    print(f"  Base64:      {len(encoded)} chars")

    # Save to file
    out_path = KEYS_DIR / f"msg_{int(time.time())}.babel"
    out_path.write_text(encoded)
    print(f"\n  Saved to: {out_path}")

    print(f"\n  {'─'*60}")
    print(f"  CIPHERTEXT (copy the line below)")
    print(f"  {'─'*60}")
    print(f"\n{encoded}\n")
    print(f"  {'─'*60}")

    # Auto-copy to clipboard (platform-aware)
    copied = False
    try:
        import subprocess
        if os.name == "nt":
            subprocess.run("clip", input=encoded.encode(), check=True)
            copied = True
        elif sys.platform == "darwin":
            subprocess.run("pbcopy", input=encoded.encode(), check=True)
            copied = True
        else:
            subprocess.run(["xclip", "-selection", "clipboard"],
                           input=encoded.encode(), check=True)
            copied = True
    except Exception:
        pass

    if copied:
        print(f"  [OK] Auto-copied to clipboard!")
    else:
        print(f"  [!] Could not auto-copy. Please select and copy manually.")

    ent = entropy_per_byte(packet[22:])  # skip cleartext header
    print(f"\n  Entropy: {ent:.2f} bits/byte (ciphertext is indistinguishable from noise)")
    pause()


def cmd_decrypt_message():
    header("DECRYPT MESSAGE")
    my_name = input("  Your identity name: ").strip().lower()
    peer_name = input("  Peer name (sender): ").strip().lower()

    try:
        my_priv, my_pub = load_identity(my_name)
        peer_pub = load_peer_key(peer_name)
    except FileNotFoundError as e:
        print(f"\n  Error: {e}")
        pause()
        return

    cfg = load_config()
    ttl = cfg["session_ttl"]
    session_id = get_session_id(ttl)
    session_key = derive_session(my_priv, peer_pub, session_id)

    print()
    mode = input("  [1] Paste base64  [2] Load .babel file\n  > ").strip()

    if mode == "2":
        filepath = input("  File path: ").strip().strip('"')
        try:
            encoded = Path(filepath).read_text().strip()
        except Exception as e:
            print(f"  Error: {e}")
            pause()
            return
    else:
        print("  Paste ciphertext (base64), then press Enter:")
        encoded = input("  > ").strip()

    try:
        packet = base64.b64decode(encoded)
    except Exception as e:
        print(f"\n  Error decoding base64: {e}")
        pause()
        return

    # Load replay log for protection
    replay_log = load_replay_log()

    t0 = time.perf_counter()
    plaintext = decrypt_data(packet, session_key,
                             peer_name=peer_name, replay_log=replay_log,
                             sender_pub=peer_pub)

    # If current session key fails, try the previous session's key
    # (handles messages sent just before a TTL boundary)
    if plaintext is None:
        prev_session_id = session_id - 1
        prev_session_key = derive_session(my_priv, peer_pub, prev_session_id)
        plaintext = decrypt_data(packet, prev_session_key,
                                 peer_name=peer_name, replay_log=replay_log,
                                 sender_pub=peer_pub)
    elapsed = time.perf_counter() - t0

    if plaintext is None:
        slot_ts = struct.unpack(">Q", packet[1:9])[0] if len(packet) >= 9 else 0
        peer_entries = replay_log.get(peer_name, [])
        nonce_hex = packet[10:22].hex() if len(packet) >= 22 else ""
        replay_key = f"{slot_ts}:{nonce_hex}"
        is_replay = replay_key in peer_entries

        if is_replay:
            print(f"\n  REPLAY DETECTED! This message has already been received.")
        else:
            print(f"\n  DECRYPTION FAILED!")
            print(f"  Possible causes:")
            print(f"  - Wrong identity or peer key")
            print(f"  - Message was tampered with")
            print(f"  - Different session (different day?)")
        pause()
        return

    # Save updated replay log
    save_replay_log(replay_log)

    print(f"\n  Decrypted in {elapsed*1e6:.0f} us")
    print(f"  HMAC integrity: VERIFIED")

    # Try to decode as text
    try:
        text = plaintext.decode("utf-8")
        print(f"\n  ┌─ MESSAGE ────────────────────────────────────────┐")
        for line in text.split("\n"):
            print(f"  │ {line:<52s} │")
        print(f"  └──────────────────────────────────────────────────┘")
    except UnicodeDecodeError:
        print(f"\n  Binary data: {len(plaintext)} bytes")
        out_path = KEYS_DIR / f"decrypted_{int(time.time())}.bin"
        out_path.write_bytes(plaintext)
        print(f"  Saved to: {out_path}")

    pause()


def cmd_run_tests():
    header("STATISTICAL QUALITY TESTS (NIST SP 800-22)")
    seed = os.urandom(32)
    print(f"  Testing SHA-256 CTR with random seed...")
    print(f"  Generating 50 KB of keystream...\n")

    results = run_quality_tests(seed)
    all_pass = True
    for name, r in results.items():
        if isinstance(r, dict):
            if "p" in r:
                status = "PASS" if r["pass"] else "FAIL"
                if not r["pass"]: all_pass = False
                print(f"  {name:.<40s} p={r['p']:.6f}  [{status}]")
            elif "value" in r:
                status = "PASS" if r["pass"] else "FAIL"
                if not r["pass"]: all_pass = False
                print(f"  {name:.<40s} val={r['value']}  [{status}]")

    print(f"\n  {'ALL TESTS PASSED' if all_pass else 'SOME TESTS FAILED'}")
    pause()


def cmd_show_info():
    header("PROTOCOL INFORMATION")
    print("""
  The Babel Oracle Protocol enables covert communication with:

  ZERO network traffic    — keystream derived locally, no servers
  ZERO infrastructure     — no servers, no domains, no accounts
  ZERO direct contact     — after initial key exchange, parties
                            never communicate again
  CONFIDENTIALITY         — AEAD (AES-GCM-SIV / ChaCha20-Poly1305)
  INTEGRITY + AUTH        — AEAD tag over header-bound associated data
  KEY SEPARATION          — distinct key per session and per time slot
  MITM CHECK              — compare the safety number out-of-band

  HOW IT WORKS:
  1. Alice and Bob exchange ECDH public keys (once), then compare
     their safety number over an authenticated channel (anti-MITM)
  2. Both derive identical master key → session key → slot seed
  3. The slot seed keys an AEAD (AES-GCM-SIV by default)
  4. AEAD(message) = ciphertext + tag (indistinguishable from noise)
  5. Ciphertext transmitted via any channel (copy-paste, USB, etc.)
  6. Receiver derives the same slot key, verifies the tag, decrypts

  The ciphertext looks like random noise. Even with full network
  capture, an adversary cannot determine that communication occurred.
  NOTE: this is computational security, not a true one-time pad, and
  "forward secrecy" here means key separation — a compromised master
  key still exposes past traffic. See SECURITY_REVIEW.md.

  Keys stored in: """ + str(KEYS_DIR) + """
    """)
    pause()


def cmd_demo():
    header("FULL PROTOCOL DEMO (Alice ↔ Bob)")

    print("  Setting up Alice and Bob...\n")

    # Generate keypairs
    a_priv, a_pub = generate_keypair()
    b_priv, b_pub = generate_keypair()

    print(f"  Alice pubkey: {base64.b64encode(a_pub).decode()[:40]}...")
    print(f"  Bob pubkey:   {base64.b64encode(b_pub).decode()[:40]}...")

    # Derive shared session
    cfg = load_config()
    session_id = get_session_id(cfg["session_ttl"])
    sk_a = derive_session(a_priv, b_pub, session_id)
    sk_b = derive_session(b_priv, a_pub, session_id)
    assert sk_a == sk_b
    print(f"\n  Session keys match: YES")
    print(f"  Session ID: {session_id}")

    # Encrypt
    slot = get_slot_timestamp()
    message = "Rendez-vous demain a 14h. Apporte les documents confidentiels.".encode()

    print(f"\n  Alice encrypts: \"{message.decode()}\"")
    print(f"  Original size: {len(message)} bytes")
    t0 = time.perf_counter()
    packet = encrypt_data(message, sk_a, slot, sender_pub=a_pub)
    t_enc = time.perf_counter() - t0

    # Show padding info
    padded_size = len(message)
    for bucket in PAD_BUCKETS:
        if padded_size <= bucket:
            padded_size = bucket
            break
    print(f"  Padded to: {padded_size} bytes (anti length-analysis)")
    print(f"  Encrypted in {t_enc*1e6:.0f} us → {len(packet)} bytes ciphertext")
    print(f"  Ciphertext (hex): {packet[:32].hex()}...")

    # Decrypt
    t0 = time.perf_counter()
    recovered = decrypt_data(packet, sk_b, sender_pub=a_pub)
    t_dec = time.perf_counter() - t0

    assert recovered == message
    print(f"\n  Bob decrypts in {t_dec*1e6:.0f} us")
    print(f"  Recovered: \"{recovered.decode()}\"")
    print(f"  HMAC: VERIFIED")

    # Tamper test
    tampered = bytearray(packet)
    tampered[20] ^= 0xFF
    result = decrypt_data(bytes(tampered), sk_b, sender_pub=a_pub)
    assert result is None
    print(f"\n  Tamper test: tampered ciphertext REJECTED (HMAC failed)")

    # Replay protection test
    replay_log = {}
    r1 = decrypt_data(packet, sk_b, peer_name="alice", replay_log=replay_log, sender_pub=a_pub)
    assert r1 == message
    r2 = decrypt_data(packet, sk_b, peer_name="alice", replay_log=replay_log, sender_pub=a_pub)
    assert r2 is None
    print(f"  Replay test: duplicate message correctly REJECTED")

    # Reflection test: the same packet opened as if from a different sender
    # (b_pub instead of a_pub) is rejected — sender identity is bound into the AAD.
    assert decrypt_data(packet, sk_b, sender_pub=b_pub) is None
    print(f"  Reflection test: packet opened as the wrong sender REJECTED")

    # OTP quality
    seed = derive_slot_seed(sk_a, slot)
    tests = run_quality_tests(seed)
    print(f"\n  OTP Quality (NIST SP 800-22):")
    for name, r in tests.items():
        if isinstance(r, dict) and "pass" in r:
            print(f"    {name}: {'PASS' if r['pass'] else 'FAIL'}")

    print(f"\n  === Demo complete. Zero network requests made. ===")
    pause()


def cmd_configure():
    """Interactive settings menu for session TTL and AEAD cipher."""
    header("CONFIGURATION")
    cfg = load_config()
    print(f"  Current settings:")
    print(f"    Session TTL: {cfg['session_ttl']}s ({cfg['session_ttl']/3600:.1f} hours)")
    print(f"    AEAD cipher: {cfg['aead']}")
    print()

    choice = input("  [1] Change session TTL  [2] Change AEAD cipher  [3] Back\n  > ").strip()
    if choice == "1":
        try:
            ttl = int(input("  New TTL in seconds (e.g., 3600 for 1h, 86400 for 24h): "))
            if ttl < 60:
                print("  TTL must be at least 60 seconds.")
                return
            cfg["session_ttl"] = ttl
            save_config(cfg)
            print(f"  TTL updated to {ttl}s ({ttl/3600:.1f} hours)")
        except ValueError:
            print("  Invalid number.")
    elif choice == "2":
        print("  [1] aes-gcm-siv (default)  [2] chacha20-poly1305")
        bc = input("  > ").strip()
        if bc == "2":
            cfg["aead"] = "chacha20-poly1305"
        else:
            cfg["aead"] = "aes-gcm-siv"
        save_config(cfg)
        print(f"  AEAD cipher set to: {cfg['aead']}")
    pause()


def main():
    clear()
    print(BANNER)

    while True:
        header("MAIN MENU")
        choice = menu_choice([
            "Generate my identity (ECDH keypair)",
            "Import peer's public key",
            "Encrypt a message / file",
            "Decrypt a message / file",
            "Run full demo (Alice ↔ Bob)",
            "Statistical quality tests (NIST)",
            "Protocol information",
            "Configure settings",
            "Verify peer (safety number)",
            "Exit",
        ])

        if choice == 1:
            cmd_generate_identity()
        elif choice == 2:
            cmd_import_peer()
        elif choice == 3:
            cmd_encrypt_message()
        elif choice == 4:
            cmd_decrypt_message()
        elif choice == 5:
            cmd_demo()
        elif choice == 6:
            cmd_run_tests()
        elif choice == 7:
            cmd_show_info()
        elif choice == 8:
            cmd_configure()
        elif choice == 9:
            cmd_verify_peer()
        elif choice == 10:
            print("\n  Goodbye.\n")
            sys.exit(0)


if __name__ == "__main__":
    main()
