"""
Client-side cryptographic state manager for SyntexChub Secure Chat.

Manages all cryptographic keys and operations for a connected client,
including transport-layer encryption (X25519 ECDH + AES-256-GCM) and
per-peer End-to-End Encryption (E2EE) sessions using ephemeral keypairs.

Security Model:
    - Transport key protects all client<->server traffic after handshake.
    - E2EE keys are negotiated per-peer using fresh ephemeral X25519 pairs,
      providing forward secrecy for private messages even if the server is
      compromised.
"""

from __future__ import annotations

import base64
import json
from typing import Dict, Optional

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from shared.encryption import (
    generate_keypair,
    serialize_public_key,
    deserialize_public_key,
    derive_session_key,
    encrypt_message,
    decrypt_message,
)


class CryptoState:
    """Manages all cryptographic keys and operations for a single client session.

    Attributes:
        private_key: Our long-lived (per-session) X25519 private key for transport.
        public_key: Corresponding public key shared with the server during handshake.
        transport_key: Symmetric AES-256 key derived via ECDH with the server.
        e2ee_keys: Mapping of ``username -> derived AES-256 E2EE session key``.
        e2ee_pending: Mapping of ``username -> ephemeral X25519PrivateKey`` while
            awaiting the peer's E2EE response.
        session_id: Server-assigned session identifier (set after AUTH).
        seq_num: Monotonically-increasing sequence counter for replay protection.
    """

    def __init__(self) -> None:
        self.private_key, self.public_key = generate_keypair()
        self.transport_key: Optional[bytes] = None
        self.e2ee_keys: Dict[str, bytes] = {}
        self.e2ee_pending: Dict[str, X25519PrivateKey] = {}
        self.session_id: Optional[str] = None
        self.seq_num: int = 0

    # ------------------------------------------------------------------
    # Transport-layer helpers
    # ------------------------------------------------------------------

    def get_public_key_b64(self) -> str:
        """Return the client's public key as a URL-safe Base64 string.

        The raw 32-byte X25519 public key is serialized and then encoded so
        it can be safely embedded in JSON handshake packets.
        """
        raw_bytes: bytes = serialize_public_key(self.public_key)
        return base64.b64encode(raw_bytes).decode("utf-8")

    def establish_transport_key(self, server_public_key_b64: str) -> None:
        """Derive and store the transport-layer symmetric key.

        Args:
            server_public_key_b64: The server's X25519 public key encoded in
                Base64, received during the HANDSHAKE_RESP phase.

        Side Effects:
            Sets ``self.transport_key`` to the 256-bit AES key derived via
            X25519 ECDH with the server's public key.
        """
        raw_bytes: bytes = base64.b64decode(server_public_key_b64)
        server_public_key = deserialize_public_key(raw_bytes)
        self.transport_key = derive_session_key(self.private_key, server_public_key)

    def encrypt(self, data: dict) -> dict:
        """Encrypt an arbitrary dict for transport to the server.

        The dict is serialised to a compact JSON string, then encrypted with
        AES-256-GCM using the established transport key.

        Args:
            data: Any JSON-serialisable dictionary (typically a protocol packet).

        Returns:
            An encrypted payload dict as produced by ``encrypt_message()``.

        Raises:
            RuntimeError: If the transport key has not been established yet.
        """
        if self.transport_key is None:
            raise RuntimeError("Transport key not established – handshake incomplete")
        plaintext: str = json.dumps(data, separators=(",", ":"))
        return encrypt_message(self.transport_key, plaintext)

    def decrypt(self, payload: dict) -> dict:
        """Decrypt an encrypted payload received from the server.

        Args:
            payload: The encrypted payload dict (ciphertext + nonce + tag).

        Returns:
            The decrypted and JSON-deserialised dictionary.

        Raises:
            RuntimeError: If the transport key has not been established yet.
        """
        if self.transport_key is None:
            raise RuntimeError("Transport key not established – handshake incomplete")
        plaintext: str = decrypt_message(self.transport_key, payload)
        return json.loads(plaintext)

    # ------------------------------------------------------------------
    # Sequence number management
    # ------------------------------------------------------------------

    def get_next_seq(self) -> int:
        """Return the current sequence number and post-increment.

        Sequence numbers are included in every encrypted packet to allow the
        server to detect replayed or re-ordered messages.
        """
        current = self.seq_num
        self.seq_num += 1
        return current

    # ------------------------------------------------------------------
    # End-to-End Encryption (E2EE) key negotiation
    # ------------------------------------------------------------------

    def initiate_e2ee(self, target_username: str) -> str:
        """Begin an E2EE key exchange with *target_username*.

        Generates a **new** ephemeral X25519 keypair exclusively for this
        E2EE session.  The private key is stashed in ``self.e2ee_pending``
        until the peer responds.

        Args:
            target_username: The peer we want to establish E2EE with.

        Returns:
            Our ephemeral public key as a Base64 string (to embed in the
            ``E2EE_KEY_INIT`` packet).
        """
        ephemeral_private, ephemeral_public = generate_keypair()
        self.e2ee_pending[target_username] = ephemeral_private
        raw_bytes: bytes = serialize_public_key(ephemeral_public)
        return base64.b64encode(raw_bytes).decode("utf-8")

    def complete_e2ee_as_initiator(
        self, target_username: str, peer_public_key_b64: str
    ) -> None:
        """Finalise the E2EE session from the *initiator's* side.

        Called when we receive the ``E2EE_KEY_RESP`` containing the peer's
        ephemeral public key.

        Args:
            target_username: The peer who responded.
            peer_public_key_b64: The peer's ephemeral public key (Base64).

        Raises:
            KeyError: If there is no pending E2EE initiation for this user.
        """
        if target_username not in self.e2ee_pending:
            raise KeyError(
                f"No pending E2EE initiation for '{target_username}'"
            )
        our_private = self.e2ee_pending.pop(target_username)
        peer_public = deserialize_public_key(
            base64.b64decode(peer_public_key_b64)
        )
        self.e2ee_keys[target_username] = derive_session_key(
            our_private, peer_public
        )

    def complete_e2ee_as_responder(
        self, target_username: str, peer_public_key_b64: str
    ) -> str:
        """Accept an incoming E2EE key exchange as the *responder*.

        Generates a fresh ephemeral keypair, derives the shared secret with
        the initiator's public key, and returns our public key so the caller
        can send it back via ``E2EE_KEY_RESP``.

        Args:
            target_username: The peer who initiated E2EE.
            peer_public_key_b64: The initiator's ephemeral public key (Base64).

        Returns:
            Our ephemeral public key as a Base64 string.
        """
        ephemeral_private, ephemeral_public = generate_keypair()
        peer_public = deserialize_public_key(
            base64.b64decode(peer_public_key_b64)
        )
        self.e2ee_keys[target_username] = derive_session_key(
            ephemeral_private, peer_public
        )
        raw_bytes: bytes = serialize_public_key(ephemeral_public)
        return base64.b64encode(raw_bytes).decode("utf-8")

    # ------------------------------------------------------------------
    # E2EE message encryption / decryption
    # ------------------------------------------------------------------

    def encrypt_e2ee(self, target_username: str, plaintext: str) -> dict:
        """Encrypt a message with the E2EE session key for *target_username*.

        Args:
            target_username: The intended recipient.
            plaintext: The cleartext message body.

        Returns:
            An encrypted payload dict (ciphertext + nonce + tag).

        Raises:
            KeyError: If no E2EE session exists with *target_username*.
        """
        if target_username not in self.e2ee_keys:
            raise KeyError(
                f"No E2EE session with '{target_username}'. "
                "Use /e2ee <user> to establish one first."
            )
        return encrypt_message(self.e2ee_keys[target_username], plaintext)

    def decrypt_e2ee(self, sender_username: str, payload: dict) -> str:
        """Decrypt an E2EE-protected message from *sender_username*.

        Args:
            sender_username: The peer who sent the encrypted payload.
            payload: The encrypted payload dict.

        Returns:
            The decrypted plaintext string.

        Raises:
            KeyError: If no E2EE session exists with *sender_username*.
        """
        if sender_username not in self.e2ee_keys:
            raise KeyError(
                f"No E2EE session with '{sender_username}'"
            )
        return decrypt_message(self.e2ee_keys[sender_username], payload)

    def has_e2ee(self, username: str) -> bool:
        """Check whether an E2EE session is active with *username*."""
        return username in self.e2ee_keys
