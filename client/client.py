"""
Main client application for SyntexChub Secure Chat.

Implements the full client lifecycle:
    1. TCP connection to the chat server
    2. X25519 ECDH handshake → transport-layer AES-256-GCM encryption
    3. Encrypted authentication
    4. Threaded message receive loop + main-thread input loop
    5. Per-peer E2EE key negotiation and encrypted private messaging

Usage::

    python -m client.client --host 127.0.0.1 --port 9000 --username Alice
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import traceback
from typing import Optional

# ---------------------------------------------------------------------------
# Ensure the project root (parent of ``client/``) is on sys.path so that
# ``shared.*`` imports resolve regardless of how the script is launched.
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from client.crypto import CryptoState
from client.ui import ChatUI
from shared.encryption import (
    generate_keypair,
    serialize_public_key,
    deserialize_public_key,
    derive_session_key,
    encrypt_message,
    decrypt_message,
)
from shared.protocol import (
    HANDSHAKE_INIT,
    HANDSHAKE_RESP,
    HANDSHAKE_VERIFY,
    AUTH,
    AUTH_RESP,
    BROADCAST,
    PRIVATE_MSG,
    E2EE_KEY_INIT,
    E2EE_KEY_RESP,
    USER_LIST,
    SYSTEM_NOTICE,
    DISCONNECT,
    DELIVERY_RECEIPT,
    ERROR,
    create_packet,
    validate_packet,
    send_packet_sync,
    receive_packet_sync,
)
from shared.utils import sanitize_username, get_utc_timestamp


class SecureChatClient:
    """Encrypted multi-feature chat client.

    Attributes:
        host: Server hostname / IP.
        port: Server TCP port.
        username: Sanitised display name.
        crypto: :class:`CryptoState` managing all key material.
        ui: :class:`ChatUI` providing terminal output.
        sock: Connected TCP socket (set after :meth:`connect`).
        running: ``True`` while the client event loops are active.
        receive_thread: Background daemon thread reading server packets.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9000,
        username: str = "User",
    ) -> None:
        self.host: str = host
        self.port: int = port
        self.username: str = sanitize_username(username)
        self.crypto: CryptoState = CryptoState()
        self.ui: ChatUI = ChatUI(self.username)
        self.sock: Optional[socket.socket] = None
        self.running: bool = False
        self.receive_thread: Optional[threading.Thread] = None

    # ------------------------------------------------------------------
    # Connection & handshake
    # ------------------------------------------------------------------

    def connect(self) -> None:
        """Establish a secure connection to the server.

        Performs the full handshake (ECDH key exchange), encrypted
        authentication, then spawns the receive thread and drops into
        the interactive input loop.
        """
        # --- TCP connect ---
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.settimeout(15.0)
        self.sock.connect((self.host, self.port))

        self.ui.display_banner()

        # --- 1. HANDSHAKE_INIT → server ---
        handshake_init = create_packet(
            HANDSHAKE_INIT,
            {"public_key": self.crypto.get_public_key_b64()},
        )
        send_packet_sync(self.sock, handshake_init)

        # --- 2. HANDSHAKE_RESP ← server ---
        handshake_resp = receive_packet_sync(self.sock)
        if handshake_resp is None or handshake_resp.get("type") != HANDSHAKE_RESP:
            raise ConnectionError(
                "Server did not respond with a valid HANDSHAKE_RESP"
            )

        server_pub_b64: str = handshake_resp["payload"]["public_key"]
        session_id: str = handshake_resp["payload"]["session_id"]

        # --- 3. Derive transport key ---
        self.crypto.establish_transport_key(server_pub_b64)
        self.crypto.session_id = session_id

        # --- 4. AUTH (encrypted) → server ---
        auth_inner = create_packet(
            AUTH,
            {"username": self.username},
            seq_num=self.crypto.get_next_seq(),
        )
        auth_encrypted = self.crypto.encrypt(auth_inner)
        auth_envelope: dict = {"encrypted": True, "data": auth_encrypted}
        send_packet_sync(self.sock, auth_envelope)

        # --- 5. AUTH_RESP ← server (encrypted) ---
        auth_resp_env = receive_packet_sync(self.sock)
        if auth_resp_env is None:
            raise ConnectionError("No AUTH_RESP received from server")

        if auth_resp_env.get("encrypted"):
            auth_resp_inner = self.crypto.decrypt(auth_resp_env["data"])
        else:
            auth_resp_inner = auth_resp_env

        status = auth_resp_inner.get("payload", {}).get("status")
        if status != "ok":
            error_msg = auth_resp_inner.get("payload", {}).get(
                "message", "Authentication rejected"
            )
            raise ConnectionError(f"Authentication failed: {error_msg}")

        # --- 6. UI feedback ---
        self.ui.is_connected = True
        self.ui.is_encrypted = True
        self.ui.display_connection_status(self.host, self.port, session_id)
        self.ui.display_help()

        # --- 7. Start receive thread & input loop ---
        self.running = True
        self.sock.settimeout(None)  # blocking reads in receive thread
        self.receive_thread = threading.Thread(
            target=self.receive_loop, daemon=True, name="recv-loop"
        )
        self.receive_thread.start()
        self.input_loop()

    # ------------------------------------------------------------------
    # Receive loop (background thread)
    # ------------------------------------------------------------------

    def receive_loop(self) -> None:
        """Continuously read packets from the server and dispatch them.

        This runs on a daemon thread.  Every iteration is wrapped in a
        broad ``try/except`` so that a single malformed packet never
        kills the loop.
        """
        while self.running:
            try:
                envelope = receive_packet_sync(self.sock)
                if envelope is None:
                    # Server closed the connection
                    self.ui.display_error("Connection lost – server closed the socket.")
                    self.running = False
                    break

                # Decrypt if the server wrapped the packet
                if envelope.get("encrypted"):
                    packet = self.crypto.decrypt(envelope["data"])
                else:
                    packet = envelope

                pkt_type: str = packet.get("type", "")
                payload: dict = packet.get("payload", {})
                timestamp: Optional[str] = packet.get("timestamp")

                # ----- Routing -----
                if pkt_type == BROADCAST:
                    sender = payload.get("sender", "???")
                    content = payload.get("content", "")
                    self.ui.display_message(sender, content, "broadcast", timestamp)

                elif pkt_type == PRIVATE_MSG:
                    sender = payload.get("sender", "???")
                    e2ee_payload = payload.get("e2ee_payload")
                    if e2ee_payload is not None:
                        try:
                            cleartext = self.crypto.decrypt_e2ee(sender, e2ee_payload)
                            self.ui.display_message(
                                sender, cleartext, "e2ee", timestamp
                            )
                        except Exception as exc:
                            self.ui.display_error(
                                f"Failed to decrypt E2EE message from {sender}: {exc}"
                            )
                    else:
                        content = payload.get("content", "")
                        self.ui.display_message(
                            sender, content, "private", timestamp
                        )

                elif pkt_type == SYSTEM_NOTICE:
                    message = payload.get("message", "")
                    self.ui.display_message("SYSTEM", message, "system", timestamp)

                elif pkt_type == USER_LIST:
                    users = payload.get("users", [])
                    self.ui.display_user_list(users)
                    self.ui.online_users = list(users)

                elif pkt_type == DELIVERY_RECEIPT:
                    target = payload.get("target", "?")
                    msg_id = payload.get("msg_id", "—")
                    self.ui.display_delivery_receipt(target, msg_id)

                elif pkt_type == E2EE_KEY_INIT:
                    initiator: str = payload.get("initiator", "")
                    their_pub_b64: str = payload.get("public_key", "")
                    our_pub_b64 = self.crypto.complete_e2ee_as_responder(
                        initiator, their_pub_b64
                    )
                    # Send E2EE_KEY_RESP back
                    self.send_encrypted_packet(
                        E2EE_KEY_RESP,
                        {
                            "target": initiator,
                            "public_key": our_pub_b64,
                            "responder": self.username,
                        },
                    )
                    self.ui.e2ee_users.add(initiator)
                    self.ui.display_message(
                        "SYSTEM",
                        f"🔒 E2EE session established with {initiator}",
                        "system",
                    )

                elif pkt_type == E2EE_KEY_RESP:
                    responder: str = payload.get("responder", "")
                    their_pub_b64_resp: str = payload.get("public_key", "")
                    self.crypto.complete_e2ee_as_initiator(
                        responder, their_pub_b64_resp
                    )
                    self.ui.e2ee_users.add(responder)
                    self.ui.display_message(
                        "SYSTEM",
                        f"🔒 E2EE session established with {responder}",
                        "system",
                    )

                elif pkt_type == ERROR:
                    self.ui.display_error(payload.get("message", "Unknown server error"))

                else:
                    # Unknown packet type – log but don't crash
                    self.ui.display_error(f"Unhandled packet type: {pkt_type}")

            except OSError:
                # Socket closed / reset
                if self.running:
                    self.ui.display_error("Connection lost.")
                    self.running = False
                break
            except Exception:
                if self.running:
                    self.ui.display_error(
                        f"Receive error:\n{traceback.format_exc()}"
                    )
                # Continue – one bad packet should not kill the loop

    # ------------------------------------------------------------------
    # Input loop (main thread)
    # ------------------------------------------------------------------

    def input_loop(self) -> None:
        """Read user input and dispatch commands / messages.

        Runs on the **main** thread so that ``input()`` can be
        interrupted by *Ctrl-C* naturally.
        """
        while self.running:
            try:
                text: str = self.ui.prompt_input().strip()
                if not text:
                    continue

                # ---- /quit ----
                if text.lower() == "/quit":
                    self._cmd_quit()
                    break

                # ---- /help ----
                elif text.lower() == "/help":
                    self.ui.display_help()

                # ---- /users ----
                elif text.lower() == "/users":
                    if self.ui.online_users:
                        self.ui.display_user_list(self.ui.online_users)
                    else:
                        self.send_encrypted_packet(
                            USER_LIST, {"request": True}
                        )

                # ---- /status ----
                elif text.lower() == "/status":
                    self.ui.display_connection_status(
                        self.host, self.port, self.crypto.session_id or "N/A"
                    )

                # ---- /e2ee <user> ----
                elif text.lower().startswith("/e2ee "):
                    self._cmd_e2ee(text)

                # ---- /epm <user> <msg> ----
                elif text.lower().startswith("/epm "):
                    self._cmd_epm(text)

                # ---- /pm <user> <msg> ----
                elif text.lower().startswith("/pm "):
                    self._cmd_pm(text)

                # ---- /broadcast <msg> ----
                elif text.lower().startswith("/broadcast "):
                    content = text[len("/broadcast "):].strip()
                    if content:
                        self.send_encrypted_packet(
                            BROADCAST,
                            {"content": content, "sender": self.username},
                        )

                # ---- default: broadcast ----
                elif not text.startswith("/"):
                    self.send_encrypted_packet(
                        BROADCAST,
                        {"content": text, "sender": self.username},
                    )

                else:
                    self.ui.display_error(
                        f"Unknown command: {text.split()[0]}. Type /help for help."
                    )

            except (EOFError, KeyboardInterrupt):
                self._cmd_quit()
                break
            except OSError:
                if self.running:
                    self.ui.display_error("Connection error during send.")
                break
            except Exception:
                self.ui.display_error(traceback.format_exc())

    # ------------------------------------------------------------------
    # Command handlers
    # ------------------------------------------------------------------

    def _cmd_quit(self) -> None:
        """Send DISCONNECT and tear down."""
        try:
            self.send_encrypted_packet(DISCONNECT, {"username": self.username})
        except Exception:
            pass  # best-effort
        self.disconnect()

    def _cmd_e2ee(self, text: str) -> None:
        """Initiate E2EE key exchange: ``/e2ee <username>``."""
        parts = text.split(maxsplit=1)
        if len(parts) < 2 or not parts[1].strip():
            self.ui.display_error("Usage: /e2ee <username>")
            return
        target = parts[1].strip()
        if target == self.username:
            self.ui.display_error("Cannot establish E2EE with yourself.")
            return
        pub_b64 = self.crypto.initiate_e2ee(target)
        self.send_encrypted_packet(
            E2EE_KEY_INIT,
            {
                "target": target,
                "public_key": pub_b64,
                "initiator": self.username,
            },
        )
        self.ui.display_message(
            "SYSTEM",
            f"🔑 E2EE key exchange initiated with {target} – waiting for response…",
            "system",
        )

    def _cmd_epm(self, text: str) -> None:
        """Send an E2EE private message: ``/epm <user> <msg>``."""
        parts = text.split(maxsplit=2)
        if len(parts) < 3:
            self.ui.display_error("Usage: /epm <username> <message>")
            return
        target = parts[1]
        message = parts[2]
        if not self.crypto.has_e2ee(target):
            self.ui.display_error(
                f"No E2EE session with '{target}'. Use /e2ee {target} first."
            )
            return
        e2ee_payload = self.crypto.encrypt_e2ee(target, message)
        self.send_encrypted_packet(
            PRIVATE_MSG,
            {
                "target": target,
                "content": "[E2EE Protected]",
                "e2ee_payload": e2ee_payload,
                "sender": self.username,
            },
        )
        # Echo locally
        self.ui.display_message(self.username, message, "e2ee")

    def _cmd_pm(self, text: str) -> None:
        """Send a transport-encrypted private message: ``/pm <user> <msg>``."""
        parts = text.split(maxsplit=2)
        if len(parts) < 3:
            self.ui.display_error("Usage: /pm <username> <message>")
            return
        target = parts[1]
        message = parts[2]
        self.send_encrypted_packet(
            PRIVATE_MSG,
            {
                "target": target,
                "content": message,
                "sender": self.username,
            },
        )
        self.ui.display_message(
            self.username, f"[PM → {target}] {message}", "private"
        )

    # ------------------------------------------------------------------
    # Encrypted send helper
    # ------------------------------------------------------------------

    def send_encrypted_packet(self, packet_type: str, payload: dict) -> None:
        """Create, encrypt, and send a packet to the server.

        All post-handshake packets are routed through this method to
        guarantee consistent encryption and sequencing.

        Args:
            packet_type: A protocol constant (e.g. ``BROADCAST``).
            payload: The packet payload dict.

        Raises:
            OSError: If the socket write fails.
        """
        inner_packet = create_packet(
            packet_type,
            payload,
            seq_num=self.crypto.get_next_seq(),
        )
        encrypted = self.crypto.encrypt(inner_packet)
        envelope: dict = {"encrypted": True, "data": encrypted}
        send_packet_sync(self.sock, envelope)

    # ------------------------------------------------------------------
    # Teardown
    # ------------------------------------------------------------------

    def disconnect(self) -> None:
        """Gracefully shut down the client."""
        self.running = False
        if self.sock is not None:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self.ui.is_connected = False
        self.ui.console.print(
            "\n[bold bright_cyan]👋 Disconnected. Goodbye![/]\n"
        )


# ----------------------------------------------------------------------
# Convenience entry point
# ----------------------------------------------------------------------


def run_client(
    host: str = "127.0.0.1",
    port: int = 9000,
    username: str = "User",
) -> None:
    """Create a :class:`SecureChatClient` and connect.

    Handles ``KeyboardInterrupt`` gracefully.
    """
    client = SecureChatClient(host=host, port=port, username=username)
    try:
        client.connect()
    except KeyboardInterrupt:
        client.disconnect()
    except ConnectionError as exc:
        client.ui.display_error(f"Connection failed: {exc}")
        client.disconnect()
    except Exception as exc:
        client.ui.display_error(f"Fatal error: {exc}\n{traceback.format_exc()}")
        client.disconnect()


# ----------------------------------------------------------------------
# CLI entry point
# ----------------------------------------------------------------------

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="SyntexChub Encrypted Chat Client",
    )
    parser.add_argument(
        "--host", default="127.0.0.1", help="Server host (default: 127.0.0.1)"
    )
    parser.add_argument(
        "--port", type=int, default=9000, help="Server port (default: 9000)"
    )
    parser.add_argument(
        "--username", "-u", default="User", help="Your display name"
    )
    args = parser.parse_args()

    run_client(host=args.host, port=args.port, username=args.username)
