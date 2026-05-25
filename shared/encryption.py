"""
SyntexChub – Cryptographic Engine
==================================

Provides the full cryptographic pipeline for secure chat communication:

1.  **Key Exchange** – X25519 Elliptic-Curve Diffie-Hellman (ECDH) generates a
    shared secret between two parties without ever transmitting private keys.

2.  **Key Derivation** – HKDF-SHA256 stretches the raw ECDH shared secret into
    a 32-byte AES-256 session key.  A fixed, publicly-known salt is used so
    that both peers independently derive the *same* key from the same shared
    secret (the salt is NOT a secret – it only improves the entropy
    distribution of the KDF output).

3.  **Authenticated Encryption** – AES-256-GCM provides confidentiality *and*
    integrity in a single pass.  Each message uses a fresh 12-byte random
    nonce, and the GCM tag is transmitted alongside the ciphertext so the
    receiver can detect any tampering.

Security Properties
-------------------
*   **Forward Secrecy** – Ephemeral X25519 keypairs mean that compromise of a
    long-term identity does not reveal past session keys.
*   **Authenticated Encryption** – GCM mode guarantees that ciphertext cannot
    be modified undetected (AEAD).
*   **Nonce Uniqueness** – ``os.urandom(12)`` provides a cryptographically
    random 96-bit nonce per message, making nonce reuse astronomically unlikely.

Dependencies
------------
*   ``cryptography`` (pyca/cryptography) – the *only* crypto library used.
"""

from __future__ import annotations

import base64
import os
from typing import Dict, Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_HKDF_SALT: bytes = b"syntexchub-secure-salt-v1"
"""Fixed HKDF salt shared by all peers so that both sides of an ECDH exchange
derive the identical session key.  The salt is public knowledge – its purpose
is to bind the KDF invocation to this application and improve entropy
extraction, *not* to act as a secret."""

_HKDF_INFO_DEFAULT: bytes = b"syntexchub-session-v1"
"""Default *info* parameter for HKDF.  The *info* field contextually binds the
derived key to a specific purpose (here: chat session encryption)."""

_AES_KEY_LENGTH: int = 32  # 256 bits
_GCM_NONCE_LENGTH: int = 12  # 96 bits – recommended for AES-GCM


# ---------------------------------------------------------------------------
# Key-pair generation & serialisation
# ---------------------------------------------------------------------------

def generate_keypair() -> Tuple[X25519PrivateKey, X25519PublicKey]:
    """Generate an ephemeral X25519 ECDH keypair.

    Returns:
        A ``(private_key, public_key)`` tuple.  The private key **must never**
        be transmitted; the public key is sent to the remote peer during the
        handshake.
    """
    private_key = X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_public_key(public_key: X25519PublicKey) -> bytes:
    """Serialize an X25519 public key to its 32-byte Raw encoding.

    Args:
        public_key: The X25519 public key to serialize.

    Returns:
        32 raw bytes representing the public key on the Curve25519 group.
    """
    return public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def deserialize_public_key(raw: bytes) -> X25519PublicKey:
    """Deserialize 32 raw bytes back into an :class:`X25519PublicKey`.

    Args:
        raw: Exactly 32 bytes previously produced by :func:`serialize_public_key`.

    Returns:
        The reconstructed :class:`X25519PublicKey` instance.

    Raises:
        ValueError: If *raw* is not a valid 32-byte X25519 public key.
    """
    return X25519PublicKey.from_public_bytes(raw)


# ---------------------------------------------------------------------------
# ECDH + HKDF key derivation
# ---------------------------------------------------------------------------

def derive_session_key(
    private_key: X25519PrivateKey,
    peer_public_key: X25519PublicKey,
    info: bytes = _HKDF_INFO_DEFAULT,
) -> bytes:
    """Compute an ECDH shared secret and derive a 32-byte AES-256 session key.

    The raw 32-byte X25519 shared secret is fed into **HKDF-SHA256** with:

    *   A **fixed salt** (``_HKDF_SALT``) so both peers independently derive
        the same key without an extra round-trip.
    *   An **info** string that domain-separates this key from any other
        derivation using the same shared secret.

    Args:
        private_key:     Our ephemeral X25519 private key.
        peer_public_key: The remote peer's X25519 public key (received during
                         the handshake).
        info:            Application-specific context bytes for HKDF (default:
                         ``b'syntexchub-session-v1'``).

    Returns:
        A 32-byte (256-bit) derived key suitable for AES-256-GCM.
    """
    shared_secret: bytes = private_key.exchange(peer_public_key)

    hkdf = HKDF(
        algorithm=SHA256(),
        length=_AES_KEY_LENGTH,
        salt=_HKDF_SALT,
        info=info,
    )
    return hkdf.derive(shared_secret)


# ---------------------------------------------------------------------------
# AES-256-GCM authenticated encryption
# ---------------------------------------------------------------------------

def encrypt_message(key: bytes, plaintext: str) -> Dict[str, str]:
    """Encrypt a plaintext string with AES-256-GCM.

    A fresh 12-byte random nonce is generated for every invocation.  The
    ciphertext and authentication tag are returned alongside the nonce so the
    receiver can decrypt and verify integrity.

    Args:
        key:       A 32-byte AES-256 key (as returned by
                   :func:`derive_session_key`).
        plaintext: The UTF-8 string to encrypt.

    Returns:
        A dict with base64-encoded fields::

            {
                "nonce":      "<base64>",
                "ciphertext": "<base64>",
                "tag":        "<base64>",
            }

    Note:
        The ``cryptography`` AESGCM implementation appends the 16-byte GCM tag
        to the ciphertext.  We split them apart for explicit clarity in the
        wire format.
    """
    nonce: bytes = os.urandom(_GCM_NONCE_LENGTH)
    aesgcm = AESGCM(key)

    # AESGCM.encrypt returns  ciphertext || tag  (tag is last 16 bytes)
    ct_with_tag: bytes = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)

    ciphertext = ct_with_tag[:-16]
    tag = ct_with_tag[-16:]

    return {
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def decrypt_message(key: bytes, payload: Dict[str, str]) -> str:
    """Decrypt an AES-256-GCM payload and verify its authenticity.

    Args:
        key:     The 32-byte AES-256 session key shared with the sender.
        payload: A dict containing base64-encoded ``nonce``, ``ciphertext``,
                 and ``tag`` (as produced by :func:`encrypt_message`).

    Returns:
        The decrypted plaintext string.

    Raises:
        ValueError: If the authentication tag is invalid (i.e. the message was
                    tampered with) or if any required field is missing /
                    malformed.
    """
    try:
        nonce = base64.b64decode(payload["nonce"])
        ciphertext = base64.b64decode(payload["ciphertext"])
        tag = base64.b64decode(payload["tag"])
    except (KeyError, Exception) as exc:
        raise ValueError(f"Malformed encryption payload: {exc}") from exc

    aesgcm = AESGCM(key)

    # Reconstruct the  ciphertext || tag  blob expected by AESGCM.decrypt
    ct_with_tag = ciphertext + tag

    try:
        plaintext_bytes: bytes = aesgcm.decrypt(nonce, ct_with_tag, None)
    except Exception as exc:
        raise ValueError(
            "Decryption failed – message may have been tampered with."
        ) from exc

    return plaintext_bytes.decode("utf-8")
