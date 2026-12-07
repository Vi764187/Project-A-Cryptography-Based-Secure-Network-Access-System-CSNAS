"""
Cryptographic Engine for CSNAS.
Implements:
- Argon2id password hashing (A-SR-03)
- X25519 Ephemeral Diffie-Hellman key agreement + HKDF-SHA256 session key derivation (A-SR-02)
- AES-256-GCM authenticated encryption with deterministic counter + CSPRNG nonces (A-SR-01, A-SR-04, A-SR-06)
- SHA-256 content digests for file transfer integrity verification (A-SR-07)
"""
import base64
import hashlib
import os
import secrets
from typing import Tuple

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_ph = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


def hash_password(plain_password: str) -> str:
    return _ph.hash(plain_password)


def verify_password(stored_hash: str, candidate_password: str) -> bool:
    try:
        return _ph.verify(stored_hash, candidate_password)
    except VerifyMismatchError:
        return False


def generate_x25519_keypair() -> Tuple[X25519PrivateKey, str]:
    priv = X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, base64.b64encode(pub_bytes).decode("ascii")


def derive_session_key(
    private_key: X25519PrivateKey, peer_public_b64: str, session_salt: bytes
) -> bytes:
    peer_bytes = base64.b64decode(peer_public_b64)
    peer_pub = X25519PublicKey.from_public_bytes(peer_bytes)
    shared_secret = private_key.exchange(peer_pub)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=session_salt,
        info=b"CSNAS-v1-AES256GCM-SessionKey",
    )
    return hkdf.derive(shared_secret)


def generate_session_id() -> str:
    return secrets.token_urlsafe(32)


def generate_salt() -> bytes:
    return secrets.token_bytes(16)


def encrypt_payload(
    session_key: bytes, plaintext: bytes, aad: bytes
) -> Tuple[str, str]:
    """
    Encrypts plaintext with AES-256-GCM using a fresh 96-bit CSPRNG nonce.
    AAD binds session_id, sequence_number, and timestamp to prevent replay/splice attacks.
    """
    nonce = os.urandom(12)
    aesgcm = AESGCM(session_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    return (
        base64.b64encode(nonce).decode("ascii"),
        base64.b64encode(ciphertext).decode("ascii"),
    )


def decrypt_payload(
    session_key: bytes, nonce_b64: str, ciphertext_b64: str, aad: bytes
) -> bytes:
    """
    Verifies GCM authentication tag over ciphertext and AAD before returning plaintext.
    Raises cryptography.exceptions.InvalidTag on any modification or replay mismatch.
    """
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    if len(nonce) != 12:
        raise ValueError("Invalid nonce length; expected 96 bits (12 bytes).")
    aesgcm = AESGCM(session_key)
    return aesgcm.decrypt(nonce, ciphertext, aad)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
