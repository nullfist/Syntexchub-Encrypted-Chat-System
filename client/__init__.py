"""
SyntexChub Secure Chat Client Package.

Provides the encrypted multi-client chat client with:
- Transport-layer encryption (AES-256-GCM over X25519 ECDH)
- End-to-End Encryption (E2EE) for private messaging
- Rich terminal UI with security indicators
"""

from client.crypto import CryptoState
from client.ui import ChatUI
from client.client import SecureChatClient, run_client

__all__ = ["CryptoState", "ChatUI", "SecureChatClient", "run_client"]
__version__ = "1.0.0"
