#!/usr/bin/env python3
"""
babel_mini.py - Minimal, deployable Babel Oracle (offline covert messaging).

A single-file distillation of the Babel Oracle protocol. Two parties swap
X25519 public keys ONCE (any channel), then independently derive identical
per-minute keys from the shared ECDH secret with ZERO network traffic, and
exchange ChaCha20-Poly1305 ciphertext blobs that look like random noise.
It talks to another copy of itself.

  Dependency:  pip install cryptography
  Python:      3.8+

Usage:
  python babel_mini.py keygen                     # create your identity (once)
  python babel_mini.py id                         # print your public key to share
  python babel_mini.py safety <PEER_PUB>          # MITM check: compare out-of-band
  python babel_mini.py encrypt <PEER_PUB> [msg]   # msg (or stdin)  -> noise blob
  python babel_mini.py decrypt <PEER_PUB> [blob]  # blob (or stdin) -> message

Identity is stored in ~/.babel-mini/ (override the folder with $BABEL_MINI_HOME,
handy for testing both sides on one machine). This is a research PoC, not
audited production crypto -- see the NOTES at the bottom of this file.

Wire format (its own; NOT interoperable with the full babel_oracle.py):
  version(1=0x02) || slot_ts(8) || nonce(12) || ChaCha20-Poly1305(ct+tag)
AEAD associated data = header(21 bytes) || sender_public_key(32 bytes),
authenticated but NOT transmitted -- the receiver reconstructs the expected
sender from the peer key it holds, so a captured packet cannot be reflected
back to its own sender and accepted as the peer's.
"""
import os
import sys
import json
import time
import base64
import hashlib
import argparse
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

VERSION = 0x02
SLOT_SECONDS = 60
PAD_BUCKETS = [256, 512, 1024, 2048, 4096]
HOME = Path(os.environ.get("BABEL_MINI_HOME", Path.home() / ".babel-mini"))
IDENTITY = HOME / "identity.json"


def b64e(b):
    return base64.b64encode(b).decode()


def b64d(s):
    return base64.b64decode(s)


# ---------- key derivation ----------
def _hkdf(ikm, salt, info, length=32):
    return HKDF(algorithm=hashes.SHA256(), length=length,
                salt=salt, info=info).derive(ikm)


def _slot_key(priv, peer_pub_raw, slot_ts):
    """Deterministic per-slot key: both sides compute the same bytes offline."""
    shared = priv.exchange(X25519PublicKey.from_public_bytes(peer_pub_raw))
    master = _hkdf(shared, b"babel-mini-v1-salt", b"babel-mini-master")
    return _hkdf(master, slot_ts.to_bytes(8, "big"), b"babel-mini-slot")


def safety_number(pub_a, pub_b):
    """Order-independent 160-bit fingerprint; compare out-of-band to catch a MITM."""
    lo, hi = sorted((pub_a, pub_b))
    d = hashlib.sha256(b"babel-mini-safety-v1" + lo + hi).hexdigest()
    return " ".join(d[i:i + 8] for i in range(0, 40, 8))


# ---------- padding (length hiding) ----------
def _pad(inner):
    target = next((b for b in PAD_BUCKETS if b >= len(inner)), None)
    if target is None:
        target = ((len(inner) // 4096) + 1) * 4096
    return inner + os.urandom(target - len(inner))


# ---------- AEAD ----------
def encrypt(priv, peer_pub_raw, plaintext):
    my_pub = priv.public_key().public_bytes_raw()
    slot = int(time.time()) // SLOT_SECONDS * SLOT_SECONDS
    key = _slot_key(priv, peer_pub_raw, slot)
    nonce = os.urandom(12)
    header = bytes([VERSION]) + slot.to_bytes(8, "big") + nonce
    inner = _pad(len(plaintext).to_bytes(4, "big") + plaintext)
    ct = ChaCha20Poly1305(key).encrypt(nonce, inner, header + my_pub)
    return header + ct


def decrypt(priv, peer_pub_raw, packet):
    if len(packet) < 21 + 16 or packet[0] != VERSION:
        return None
    slot = int.from_bytes(packet[1:9], "big")
    nonce = packet[9:21]
    header, ct = packet[:21], packet[21:]
    key = _slot_key(priv, peer_pub_raw, slot)
    try:
        inner = ChaCha20Poly1305(key).decrypt(nonce, ct, header + peer_pub_raw)
    except Exception:
        return None  # wrong key / tampered / reflected / wrong peer
    n = int.from_bytes(inner[:4], "big")
    return inner[4:4 + n]


# ---------- identity ----------
def load_or_create(create=False):
    if IDENTITY.exists():
        d = json.loads(IDENTITY.read_text())
        return X25519PrivateKey.from_private_bytes(b64d(d["private"]))
    if not create:
        sys.exit("No identity yet. Run:  python babel_mini.py keygen")
    HOME.mkdir(parents=True, exist_ok=True)
    priv = X25519PrivateKey.generate()
    IDENTITY.write_text(json.dumps({
        "private": b64e(priv.private_bytes_raw()),
        "public": b64e(priv.public_key().public_bytes_raw()),
    }))
    try:
        os.chmod(IDENTITY, 0o600)  # best-effort owner-only (POSIX)
    except OSError:
        pass
    return priv


# ---------- CLI ----------
def main():
    ap = argparse.ArgumentParser(
        description="Minimal offline Babel Oracle messenger.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen", help="create your identity (once)")
    sub.add_parser("id", help="print your public key to share")
    sp = sub.add_parser("safety", help="MITM check vs a peer key")
    sp.add_argument("peer")
    sp = sub.add_parser("encrypt", help="message -> noise blob")
    sp.add_argument("peer")
    sp.add_argument("msg", nargs="?")
    sp = sub.add_parser("decrypt", help="noise blob -> message")
    sp.add_argument("peer")
    sp.add_argument("blob", nargs="?")
    a = ap.parse_args()

    if a.cmd == "keygen":
        priv = load_or_create(create=True)
        print("Identity ready. Your public key (share this):")
        print(b64e(priv.public_key().public_bytes_raw()))
        return
    if a.cmd == "id":
        print(b64e(load_or_create().public_key().public_bytes_raw()))
        return

    priv = load_or_create()
    peer = b64d(a.peer)
    if len(peer) != 32:
        sys.exit("Bad peer public key (expected 32-byte base64).")

    if a.cmd == "safety":
        print(safety_number(priv.public_key().public_bytes_raw(), peer))
    elif a.cmd == "encrypt":
        msg = a.msg.encode() if a.msg is not None else sys.stdin.buffer.read()
        print(b64e(encrypt(priv, peer, msg)))
    elif a.cmd == "decrypt":
        blob = (a.blob if a.blob is not None else sys.stdin.read()).strip()
        pt = decrypt(priv, peer, b64d(blob))
        if pt is None:
            sys.exit("DECRYPT FAILED (wrong peer key, tampered, or wrong identity).")
        sys.stdout.buffer.write(pt)
        if sys.stdout.isatty():
            print()


if __name__ == "__main__":
    main()

# ---------------------------------------------------------------------------
# NOTES / honest limitations (read before relying on this):
#   * Research PoC. The primitives (X25519, HKDF, ChaCha20-Poly1305) are
#     standard and vetted; this specific composition is NOT audited.
#   * No forward secrecy: keys are static. If a private key leaks, every past
#     message that was captured can be decrypted. (Key separation only.)
#   * The identity file here is stored UNENCRYPTED (the full babel_oracle.py
#     adds optional passphrase encryption). Protect ~/.babel-mini/ accordingly.
#   * No replay protection in this minimal build (the full tool tracks seen
#     nonces per peer). A captured blob can be re-delivered.
#   * "Covert" is about the CARRIER, not this file. The blob is pure noise but
#     still has to travel somehow (paste, file, QR, image LSB...). This script
#     does not implement a steganographic channel -- that is the hard part.
# ---------------------------------------------------------------------------
