# 🔐 Syntexchub Encrypted Chat System

> **Advanced Multi-Client Secure Communication Platform**  
> Enterprise-grade encrypted messaging with AES-256-GCM, X25519 ECDH Key Exchange, and End-to-End Encryption (E2EE)

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://www.python.org/)
[![Encryption](https://img.shields.io/badge/Encryption-AES--256--GCM-green.svg)](#)
[![Key Exchange](https://img.shields.io/badge/Key%20Exchange-X25519%20ECDH-orange.svg)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](#)

---

## 📋 Table of Contents

- [Overview](#overview)
- [Secure Architecture](#secure-architecture)
- [Encryption Workflow](#encryption-workflow)
- [Threat Model](#threat-model)
- [Features](#features)
- [Project Structure](#project-structure)
- [Installation](#installation)
- [Usage](#usage)
- [Commands Reference](#commands-reference)
- [Security Mechanisms](#security-mechanisms)
- [Security Limitations](#security-limitations)
- [Ethical Usage Notice](#ethical-usage-notice)

---

## Overview

**Syntexchub Encrypted Chat System** is a professional-grade, lightweight secure communications platform built in Python. It demonstrates real-world cybersecurity engineering principles including:

- **Transport Layer Encryption** — All client-server communication is encrypted using AES-256-GCM with ephemeral session keys derived via X25519 ECDH
- **End-to-End Encryption (E2EE)** — Private messages between clients are encrypted with separate ephemeral E2EE keys that the server cannot decrypt
- **Perfect Forward Secrecy** — Every session uses fresh ephemeral keys; compromising one session reveals nothing about past or future sessions
- **Replay Attack Prevention** — Monotonic sequence numbers and packet ID tracking prevent packet replay attacks
- **Integrity Verification** — GCM authentication tags cryptographically validate every packet against tampering

This system simulates secure communication concepts used in enterprise environments and is designed for educational purposes and authorized security research.

---

## Secure Architecture

```
┌────────────────────────────────────────────────────────────────┐
│                    SYNTEXCHUB ARCHITECTURE                      │
├────────────────────────────────────────────────────────────────┤
│                                                                │
│  ┌──────────┐    X25519 ECDH     ┌──────────────┐              │
│  │ Client A │◄──────────────────►│              │              │
│  │          │  AES-256-GCM       │   SECURE     │              │
│  │ Transport│  Transport Layer   │   TCP        │              │
│  │ Key: K_A │                    │   SERVER     │              │
│  └────┬─────┘                    │              │              │
│       │                          │  • Session   │              │
│       │ E2EE Channel             │    Manager   │              │
│       │ (Server-Opaque)          │  • Rate      │              │
│       │                          │    Limiter   │              │
│  ┌────┴─────┐                    │  • Secure    │              │
│  │ Client B │◄──────────────────►│    Logger    │              │
│  │          │  AES-256-GCM       │              │              │
│  │ Transport│  Transport Layer   └──────────────┘              │
│  │ Key: K_B │                                                  │
│  └──────────┘                                                  │
│                                                                │
│  E2EE Private Messages:                                        │
│  Client A ──[Encrypt(K_E2EE)]──► Server ──[Relay]──► Client B │
│            (Server CANNOT decrypt E2EE payloads)               │
│                                                                │
└────────────────────────────────────────────────────────────────┘
```

### Key Components

| Component | Description |
|-----------|-------------|
| **TCP Server** | Asyncio-based concurrent server handling multiple clients |
| **Session Manager** | Tracks authenticated sessions, keys, and sequence numbers |
| **Rate Limiter** | Token bucket algorithm preventing DoS and brute-force |
| **Secure Logger** | Logs metadata only — NEVER logs plaintext or key material |
| **Transport Encryption** | AES-256-GCM with per-session X25519 ECDH keys |
| **E2EE Layer** | Client-to-client encryption the server cannot access |

---

## Encryption Workflow

### 1. Transport Key Establishment (Client ↔ Server)

```
Client                                          Server
  │                                               │
  │  1. Generate X25519 keypair (ephemeral)        │
  │  ──── HANDSHAKE_INIT {client_public_key} ────► │
  │                                               │  2. Generate X25519 keypair
  │                                               │  3. ECDH: shared_secret = DH(server_priv, client_pub)
  │                                               │  4. HKDF-SHA256 → 256-bit AES key
  │  ◄── HANDSHAKE_RESP {server_public_key} ───── │
  │                                               │
  │  5. ECDH: shared_secret = DH(client_priv, server_pub)
  │  6. HKDF-SHA256 → 256-bit AES key (identical) │
  │                                               │
  │  ══════ ALL FURTHER TRAFFIC ENCRYPTED ════════ │
  │                                               │
  │  ──── AUTH {username} [AES-256-GCM] ─────────► │
  │  ◄── AUTH_RESP {status: ok} [AES-256-GCM] ─── │
```

### 2. E2EE Key Establishment (Client ↔ Client)

```
Alice                    Server                    Bob
  │                        │                        │
  │  Generate E2EE keypair │                        │
  │  ── E2EE_KEY_INIT ───► │ ── relay (opaque) ──► │
  │                        │                        │  Generate E2EE keypair
  │                        │  ◄── relay (opaque) ── │  ── E2EE_KEY_RESP
  │  ◄── E2EE_KEY_RESP ── │                        │
  │                        │                        │
  │  Both derive E2EE key via ECDH + HKDF           │
  │  ══════════ E2EE CHANNEL ACTIVE ════════════════ │
```

### 3. Message Encryption (Per-Packet)

```
Plaintext → JSON serialize → AES-256-GCM Encrypt (fresh 12-byte nonce)
         → { nonce (b64), ciphertext (b64), tag (b64) }
         → Length-prefix frame → TCP send
```

---

## Threat Model

### Threats Addressed

| Threat | Mitigation |
|--------|-----------|
| **Eavesdropping** | All traffic encrypted with AES-256-GCM |
| **Message Tampering** | GCM authentication tags detect any modification |
| **Replay Attacks** | Monotonic sequence numbers + packet ID deduplication |
| **Session Hijacking** | Unique cryptographic session tokens per connection |
| **Key Compromise (past sessions)** | Ephemeral X25519 keys provide Perfect Forward Secrecy |
| **Server-side Message Access** | E2EE private messages are opaque to the server |
| **Brute Force / DoS** | Token bucket rate limiting per client session |
| **Log Data Leakage** | Secure logger redacts key material and plaintext |

### Known Limitations & Risks

| Risk | Description |
|------|-------------|
| **No TLS Certificate Validation** | Transport uses raw TCP with application-layer crypto, not TLS. No PKI/CA chain. |
| **No Identity Verification** | Usernames are self-asserted. No certificates or public key fingerprints for MITM detection. |
| **Man-in-the-Middle (MITM)** | Without authenticated key exchange (e.g., SAS, PKI), an active MITM on the initial handshake is theoretically possible. |
| **No Message Persistence** | Messages exist only in memory; no encrypted database storage. |
| **Static Key Reuse Risk** | If the same pre-shared key were reused across sessions (Option A), compromising it exposes all past and future traffic. Our ECDH approach mitigates this. |
| **Local Memory Security** | Keys reside in process memory and could be extracted via memory forensics on a compromised host. |

---

## Features

### Core Security
- ✅ AES-256-GCM authenticated encryption
- ✅ X25519 Elliptic Curve Diffie-Hellman key exchange
- ✅ HKDF-SHA256 key derivation
- ✅ Perfect Forward Secrecy (ephemeral keys)
- ✅ End-to-End Encryption (E2EE) for private messages
- ✅ Fresh 12-byte nonce per message (never reused)
- ✅ Replay attack prevention (sequence numbers + packet IDs)
- ✅ GCM integrity/authentication tags

### Communication
- ✅ Multi-client concurrent connections
- ✅ Broadcast messaging (to all users)
- ✅ Private messaging (transport-encrypted)
- ✅ E2EE private messaging (end-to-end encrypted)
- ✅ Real-time user list updates
- ✅ Delivery receipts
- ✅ System notifications (join/leave)

### Security Hardening
- ✅ Token bucket rate limiting
- ✅ Packet structure validation
- ✅ Timestamp drift rejection (replay window)
- ✅ Graceful malformed packet handling
- ✅ Secure random token generation
- ✅ Username sanitization

### Operations
- ✅ Secure server logging (no plaintext, no keys)
- ✅ Connection lifecycle management
- ✅ Rich CLI terminal dashboard
- ✅ Colored security status indicators
- ✅ Modular, clean project architecture

---

## Project Structure

```
Syntexchub_EncryptedChatSystem/
│
├── server/                     # Server-side components
│   ├── __init__.py
│   ├── server.py               # Async TCP server, handshake, routing
│   ├── sessions.py             # Session management, rate limiting
│   └── logger.py               # Secure logging (no plaintext)
│
├── client/                     # Client-side components
│   ├── __init__.py
│   ├── client.py               # Main client, threading, input loop
│   ├── crypto.py               # Client crypto state (transport + E2EE)
│   └── ui.py                   # Rich terminal dashboard
│
├── shared/                     # Shared cryptographic & protocol library
│   ├── __init__.py
│   ├── encryption.py           # AES-256-GCM, X25519, HKDF
│   ├── protocol.py             # Packet framing, validation, types
│   └── utils.py                # Tokens, timestamps, sanitization
│
├── tests/                      # Automated test suites
│   ├── __init__.py
│   ├── test_crypto.py          # Cryptographic engine tests
│   └── test_protocol.py        # Protocol framing tests
│
├── logs/                       # Server logs (auto-generated)
├── main.py                     # Unified CLI entry point
├── requirements.txt            # Python dependencies
└── README.md                   # This document
```

---

## Installation

### Prerequisites

- **Python 3.11+** (required)
- **pip** (Python package manager)

### Steps

```bash
# 1. Clone or extract the project
cd Syntexchub_EncryptedChatSystem

# 2. (Recommended) Create a virtual environment
python -m venv venv

# Windows:
venv\Scripts\activate

# macOS/Linux:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Verify installation
python -m pytest tests/ -v
```

---

## Usage

### Starting the Server

```bash
# Default: 127.0.0.1:9000
python main.py server

# Custom host and port
python main.py server --host 0.0.0.0 --port 8443

# With custom rate limit (messages per second per client)
python main.py server --host 127.0.0.1 --port 9000 --rate-limit 5
```

### Connecting a Client

Open a **new terminal window** for each client:

```bash
# Connect with username
python main.py client --username Alice

# Connect to custom server
python main.py client --host 192.168.1.100 --port 8443 --username Bob

# Interactive username prompt
python main.py client
```

### Quick Demo (3 terminals)

```bash
# Terminal 1: Start server
python main.py server

# Terminal 2: Connect as Alice
python main.py client -u Alice

# Terminal 3: Connect as Bob
python main.py client -u Bob

# In Alice's terminal:
Hello everyone!                    # Broadcast to all
/pm Bob Hey, private message       # Transport-encrypted private message
/e2ee Bob                          # Establish E2EE channel
/epm Bob Top secret message        # End-to-End encrypted message

# In Bob's terminal:
/users                             # See online users
/epm Alice E2EE reply!             # Reply over E2EE channel
/quit                              # Disconnect
```

---

## Commands Reference

| Command | Description | Encryption Level |
|---------|-------------|-----------------|
| `<message>` | Broadcast to all users | 🔐 Transport (AES-256-GCM) |
| `/broadcast <message>` | Explicit broadcast | 🔐 Transport |
| `/pm <user> <message>` | Private message | 🔐 Transport |
| `/e2ee <user>` | Establish E2EE session | 🔑 Key Exchange |
| `/epm <user> <message>` | E2EE private message | 🔒 End-to-End |
| `/users` | List online users | — |
| `/status` | Show connection info | — |
| `/help` | Show command help | — |
| `/quit` | Disconnect securely | — |

---

## Security Mechanisms

### AES-256-GCM (Galois/Counter Mode)
- **Key Size:** 256 bits (32 bytes)
- **Nonce Size:** 96 bits (12 bytes), cryptographically random, unique per message
- **Authentication Tag:** 128 bits — provides data integrity and authenticity
- **Mode:** Authenticated Encryption with Associated Data (AEAD)
- **Advantage over CBC:** No padding oracle attacks, built-in integrity

### X25519 ECDH Key Exchange
- **Curve:** Curve25519 (128-bit security level, equivalent to RSA-3072)
- **Key Size:** 256 bits (32 bytes)
- **Property:** Ephemeral keys generated per session → Perfect Forward Secrecy
- **Derivation:** HKDF-SHA256 with application-specific info string

### Rate Limiting
- **Algorithm:** Token Bucket
- **Default Rate:** 10 tokens/second, burst capacity of 20
- **Purpose:** Prevents flooding, DoS, and brute-force attacks

### Replay Prevention
- **Mechanism 1:** Monotonically increasing sequence numbers per session
- **Mechanism 2:** UUID-based packet ID deduplication (bounded set of 10,000)
- **Mechanism 3:** Timestamp validation with configurable clock drift window (default: 30s)

---

## Security Limitations

> ⚠️ **This is an educational prototype, not production software.**

1. **No TLS/PKI:** Uses application-layer encryption over raw TCP, not TLS with certificate authorities
2. **No Identity Authentication:** Usernames are self-asserted; no X.509 certificates or out-of-band key verification
3. **Vulnerable to Active MITM on First Connect:** Without authenticated key exchange, the initial ECDH handshake can be intercepted by an active man-in-the-middle
4. **No Persistent Storage:** Messages are not stored; no offline message delivery
5. **Memory-Resident Keys:** Session keys exist in process memory until disconnect
6. **Single Server:** No federation, clustering, or redundancy
7. **No Formal Security Audit:** This code has not been reviewed by professional cryptographers

---

## Ethical Usage Notice

> **⚠️ IMPORTANT LEGAL NOTICE**
>
> This software is developed **exclusively for educational purposes** and authorized security research. 
>
> **You MUST NOT use this software to:**
> - Intercept, monitor, or eavesdrop on communications without explicit consent
> - Conduct unauthorized penetration testing against systems you do not own
> - Violate any local, national, or international laws regarding communications privacy
> - Bypass security controls on production systems
>
> **Unauthorized interception of communications is a criminal offense** in most jurisdictions, including under the U.S. Computer Fraud and Abuse Act (CFAA), the EU General Data Protection Regulation (GDPR), and similar legislation worldwide.
>
> The authors accept **no responsibility** for misuse of this software. By using this software, you agree to use it only in legal and ethical ways.

---

## Running Tests

```bash
# Run all tests
python -m pytest tests/ -v

# Run specific test suite
python -m pytest tests/test_crypto.py -v
python -m pytest tests/test_protocol.py -v
```

---

## Technology Stack

| Technology | Purpose |
|-----------|---------|
| Python 3.11+ | Core language |
| `cryptography` | X25519 ECDH, AES-256-GCM, HKDF-SHA256 |
| `asyncio` | Concurrent server architecture |
| `threading` | Client-side concurrent I/O |
| `socket` | TCP network communication |
| `rich` | Professional terminal UI |
| `colorama` | Cross-platform terminal colors |
| `hashlib` / `hmac` | Hashing utilities |
| `secrets` | Cryptographically secure random generation |

---

## License

MIT License — See [LICENSE](LICENSE) for details.

---

<p align="center">
  <strong>🔐 Syntexchub Security Engineering Team</strong><br>
  <em>Building secure communications, one packet at a time.</em>
</p>
