#!/usr/bin/env python3
"""
Test suite for the cryptographic engine (shared/encryption.py).

Validates:
    - X25519 ECDH key pair generation
    - Key serialization / deserialization
    - Symmetric session key derivation (HKDF-SHA256)
    - AES-256-GCM encryption and decryption
    - Tamper detection (ciphertext modification)
    - Unique nonce generation per encryption call
"""

import sys
import os
import unittest
import base64

# Ensure project root is on path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.encryption import (
    generate_keypair,
    serialize_public_key,
    deserialize_public_key,
    derive_session_key,
    encrypt_message,
    decrypt_message,
)


class TestKeyGeneration(unittest.TestCase):
    """Test X25519 key pair generation and serialization."""

    def test_generate_keypair_returns_pair(self):
        private_key, public_key = generate_keypair()
        self.assertIsNotNone(private_key)
        self.assertIsNotNone(public_key)

    def test_serialize_deserialize_roundtrip(self):
        _, public_key = generate_keypair()
        raw = serialize_public_key(public_key)
        self.assertIsInstance(raw, bytes)
        self.assertEqual(len(raw), 32)  # X25519 public keys are 32 bytes

        restored = deserialize_public_key(raw)
        self.assertEqual(
            serialize_public_key(restored),
            raw,
        )

    def test_different_keypairs_are_unique(self):
        _, pub1 = generate_keypair()
        _, pub2 = generate_keypair()
        self.assertNotEqual(
            serialize_public_key(pub1),
            serialize_public_key(pub2),
        )


class TestKeyDerivation(unittest.TestCase):
    """Test ECDH shared secret derivation produces identical keys on both sides."""

    def test_symmetric_derivation(self):
        """Both parties must derive the SAME session key."""
        priv_a, pub_a = generate_keypair()
        priv_b, pub_b = generate_keypair()

        key_a = derive_session_key(priv_a, pub_b)
        key_b = derive_session_key(priv_b, pub_a)

        self.assertEqual(key_a, key_b)
        self.assertEqual(len(key_a), 32)  # 256 bits

    def test_different_peers_different_keys(self):
        """Sessions with different peers must produce different keys."""
        priv_a, _ = generate_keypair()
        _, pub_b = generate_keypair()
        _, pub_c = generate_keypair()

        key_ab = derive_session_key(priv_a, pub_b)
        key_ac = derive_session_key(priv_a, pub_c)

        self.assertNotEqual(key_ab, key_ac)


class TestAESGCMEncryption(unittest.TestCase):
    """Test AES-256-GCM encrypt/decrypt cycle."""

    def setUp(self):
        priv, pub = generate_keypair()
        priv2, pub2 = generate_keypair()
        self.key = derive_session_key(priv, pub2)

    def test_encrypt_decrypt_roundtrip(self):
        plaintext = "Hello, this is a secret message! 🔐"
        payload = encrypt_message(self.key, plaintext)

        self.assertIn("nonce", payload)
        self.assertIn("ciphertext", payload)
        self.assertIn("tag", payload)

        decrypted = decrypt_message(self.key, payload)
        self.assertEqual(decrypted, plaintext)

    def test_empty_message(self):
        plaintext = ""
        payload = encrypt_message(self.key, plaintext)
        decrypted = decrypt_message(self.key, payload)
        self.assertEqual(decrypted, plaintext)

    def test_large_message(self):
        plaintext = "A" * 10000
        payload = encrypt_message(self.key, plaintext)
        decrypted = decrypt_message(self.key, payload)
        self.assertEqual(decrypted, plaintext)

    def test_unique_nonces(self):
        """Every encryption must use a fresh nonce."""
        payload1 = encrypt_message(self.key, "msg1")
        payload2 = encrypt_message(self.key, "msg1")
        self.assertNotEqual(payload1["nonce"], payload2["nonce"])

    def test_tampered_ciphertext_rejected(self):
        """Modified ciphertext must fail authentication."""
        payload = encrypt_message(self.key, "sensitive data")

        # Tamper with ciphertext
        ct_bytes = base64.b64decode(payload["ciphertext"])
        tampered = bytes([ct_bytes[0] ^ 0xFF]) + ct_bytes[1:]
        payload["ciphertext"] = base64.b64encode(tampered).decode()

        with self.assertRaises((ValueError, Exception)):
            decrypt_message(self.key, payload)

    def test_tampered_tag_rejected(self):
        """Modified authentication tag must fail."""
        payload = encrypt_message(self.key, "sensitive data")

        tag_bytes = base64.b64decode(payload["tag"])
        tampered = bytes([tag_bytes[0] ^ 0xFF]) + tag_bytes[1:]
        payload["tag"] = base64.b64encode(tampered).decode()

        with self.assertRaises((ValueError, Exception)):
            decrypt_message(self.key, payload)

    def test_wrong_key_rejected(self):
        """Decryption with a different key must fail."""
        priv3, pub3 = generate_keypair()
        priv4, pub4 = generate_keypair()
        wrong_key = derive_session_key(priv3, pub4)

        payload = encrypt_message(self.key, "secret")
        with self.assertRaises((ValueError, Exception)):
            decrypt_message(wrong_key, payload)


class TestUnicodeAndSpecialChars(unittest.TestCase):
    """Test encryption handles unicode and special characters."""

    def setUp(self):
        priv, pub = generate_keypair()
        priv2, pub2 = generate_keypair()
        self.key = derive_session_key(priv, pub2)

    def test_unicode_message(self):
        plaintext = "مرحبا بالعالم 🌍 こんにちは 你好世界"
        payload = encrypt_message(self.key, plaintext)
        decrypted = decrypt_message(self.key, payload)
        self.assertEqual(decrypted, plaintext)

    def test_json_special_chars(self):
        plaintext = '{"key": "value", "nested": {"a": [1,2,3]}}'
        payload = encrypt_message(self.key, plaintext)
        decrypted = decrypt_message(self.key, payload)
        self.assertEqual(decrypted, plaintext)


if __name__ == "__main__":
    unittest.main(verbosity=2)
