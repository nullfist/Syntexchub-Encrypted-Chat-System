"""
SyntexChub Shared Package
=========================

Core shared modules for the Advanced Encrypted Multi-Client Secure Chat System.

Modules:
    encryption  – X25519 ECDH key exchange and AES-256-GCM authenticated encryption.
    protocol    – Length-prefixed JSON packet framing with async and sync transports.
    utils       – Cryptographic token generation, timestamp handling, and input sanitation.
"""

from . import encryption
from . import protocol
from . import utils

__all__ = ["encryption", "protocol", "utils"]
