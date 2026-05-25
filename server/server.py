"""
SyntexChub Secure Chat Server — Main Async TCP Server.

Implements the full encrypted handshake protocol, authenticated
session management, and message routing (broadcast, private,
end-to-end encrypted key exchange relay).  Every client connection
is wrapped in an X25519 ECDH key exchange that derives an
AES-256-GCM transport key; all subsequent traffic is symmetrically
encrypted.

Usage::

    from server.server import run_server
    run_server(host='127.0.0.1', port=9000)
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import traceback
from datetime import datetime, timezone
from typing import Optional

# ---------------------------------------------------------------------------
# Ensure the project root is on sys.path so ``shared`` is importable
# regardless of the working directory used to launch the server.
# ---------------------------------------------------------------------------
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from server.logger import (
    log_connection,
    log_message_metadata,
    log_security_event,
    setup_server_logger,
)
from server.sessions import ClientSession, SessionManager
from shared.encryption import (
    decrypt_message,
    derive_session_key,
    deserialize_public_key,
    encrypt_message,
    serialize_public_key,
)
from shared.protocol import (
    AUTH,
    AUTH_RESP,
    BROADCAST,
    DELIVERY_RECEIPT,
    DISCONNECT,
    E2EE_KEY_INIT,
    E2EE_KEY_RESP,
    ERROR,
    HANDSHAKE_INIT,
    HANDSHAKE_RESP,
    PRIVATE_MSG,
    SYSTEM_NOTICE,
    USER_LIST,
    MAX_PACKET_SIZE,
    create_packet,
    receive_packet,
    send_packet,
    validate_packet,
)
from shared.utils import sanitize_username

# ---------------------------------------------------------------------------
# Rich console for server startup banner / admin output
# ---------------------------------------------------------------------------
_console: Console = Console()


class SecureChatServer:
    """Asynchronous TCP chat server with per-client encryption.

    Each accepted connection goes through a three-phase lifecycle:

    1. **Handshake** — X25519 ECDH exchange → AES-256-GCM transport key.
    2. **Authentication** — encrypted ``AUTH`` packet with a username.
    3. **Session loop** — encrypted message routing until disconnect.
    """

    def __init__(
        self,
        host: str = '127.0.0.1',
        port: int = 9000,
        rate_limit: float = 10.0,
    ) -> None:
        """Initialise the server (does **not** start listening).

        Args:
            host: Interface address to bind to.
            port: TCP port to listen on.
            rate_limit: Default token-bucket rate (tokens/sec) per client.
        """
        self.host: str = host
        self.port: int = port
        self.rate_limit: float = rate_limit
        self.session_manager: SessionManager = SessionManager()
        self.logger = setup_server_logger()

    # ------------------------------------------------------------------
    # Server lifecycle
    # ------------------------------------------------------------------

    async def start(self) -> None:
        """Create the TCP server, print the startup banner, and serve."""
        server = await asyncio.start_server(
            self.handle_client,
            self.host,
            self.port,
        )

        # ---- Rich startup banner ----
        info_table = Table(show_header=False, box=None, padding=(0, 2))
        info_table.add_column(style="bold cyan")
        info_table.add_column(style="green")
        info_table.add_row("Host", self.host)
        info_table.add_row("Port", str(self.port))
        info_table.add_row("Encryption", "AES-256-GCM + X25519 ECDH")
        info_table.add_row("Rate Limit", f"{self.rate_limit} tok/s")

        banner = Panel(
            info_table,
            title="[bold magenta]SYNTEXCHUB SECURE SERVER[/bold magenta]",
            subtitle="[dim]Ctrl+C to stop[/dim]",
            border_style="bright_blue",
            padding=(1, 3),
        )
        _console.print(banner)

        self.logger.info(
            "Server started on %s:%d (rate_limit=%.1f)",
            self.host,
            self.port,
            self.rate_limit,
        )

        async with server:
            await server.serve_forever()

    # ------------------------------------------------------------------
    # Per-client handler
    # ------------------------------------------------------------------

    async def handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Top-level handler for a newly accepted client connection."""
        session: ClientSession = self.session_manager.create_session(
            reader, writer,
        )
        log_connection(
            self.logger, session.client_ip, session.session_id, 'connected',
        )

        try:
            await self.perform_handshake(session)
            await self.handle_authenticated_session(session)
        except (
            ConnectionResetError,
            ConnectionAbortedError,
            asyncio.IncompleteReadError,
            BrokenPipeError,
        ) as exc:
            self.logger.warning(
                "Client %s (%s) disconnected unexpectedly: %s",
                session.username or session.session_id,
                session.client_ip,
                exc,
            )
        except Exception:
            self.logger.error(
                "Unhandled error for %s:\n%s",
                session.session_id,
                traceback.format_exc(),
            )
        finally:
            await self._cleanup_session(session)

    # ------------------------------------------------------------------
    # Handshake + Authentication
    # ------------------------------------------------------------------

    async def perform_handshake(self, session: ClientSession) -> None:
        """Execute the three-step handshake and authentication flow.

        Steps:
            a. Receive ``HANDSHAKE_INIT`` with client's X25519 public key.
            b. Derive the shared transport key (ECDH).
            c. Send ``HANDSHAKE_RESP`` with the server's public key.
            d. Receive encrypted ``AUTH`` with the desired username.
            e. Send encrypted ``AUTH_RESP`` confirming registration.
            f. Broadcast a ``SYSTEM_NOTICE`` to existing clients.
            g. Push an updated ``USER_LIST`` to everyone.

        Raises:
            ConnectionError: On network-level failures.
            ValueError: On invalid / malformed protocol data.
        """
        # (a) Wait for HANDSHAKE_INIT ------------------------------------
        init_envelope: dict = await receive_packet(session.reader)
        if not validate_packet(init_envelope):
            raise ValueError("Invalid HANDSHAKE_INIT packet")
        if init_envelope.get('type') != HANDSHAKE_INIT:
            raise ValueError(
                f"Expected HANDSHAKE_INIT, got {init_envelope.get('type')}"
            )

        client_pub_b64: str = init_envelope['payload']['public_key']
        client_pub_bytes: bytes = base64.b64decode(client_pub_b64)
        client_public_key = deserialize_public_key(client_pub_bytes)

        # (b) Derive transport key ----------------------------------------
        session.transport_key = derive_session_key(
            session.server_private_key, client_public_key,
        )
        session.is_encrypted = True

        self.logger.debug(
            "Transport key derived for session %s", session.session_id,
        )

        # (c) Send HANDSHAKE_RESP -----------------------------------------
        server_pub_bytes: bytes = serialize_public_key(session.server_public_key)
        handshake_resp: dict = create_packet(
            HANDSHAKE_RESP,
            {
                'public_key': base64.b64encode(server_pub_bytes).decode(),
                'session_id': session.session_id,
            },
        )
        await send_packet(session.writer, handshake_resp)

        # (d) Receive encrypted AUTH --------------------------------------
        auth_inner: dict = await self._receive_encrypted(session)
        if auth_inner.get('type') != AUTH:
            raise ValueError(
                f"Expected AUTH, got {auth_inner.get('type')}"
            )

        raw_username: str = auth_inner['payload'].get('username', '')
        username: str = sanitize_username(raw_username)
        if not username:
            await self.send_encrypted(
                session,
                create_packet(ERROR, {'message': 'Invalid username'}),
            )
            raise ValueError("Client provided invalid username")

        if not self.session_manager.register_username(
            session.session_id, username,
        ):
            await self.send_encrypted(
                session,
                create_packet(ERROR, {'message': 'Username already taken'}),
            )
            raise ValueError(f"Username '{username}' already taken")

        session.username = username
        session.is_authenticated = True

        self.logger.info("User '%s' authenticated (%s)", username, session.session_id)

        # (e) Send AUTH_RESP -----------------------------------------------
        auth_resp: dict = create_packet(
            AUTH_RESP,
            {
                'status': 'ok',
                'session_id': session.session_id,
                'username': session.username,
            },
        )
        await self.send_encrypted(session, auth_resp)

        # (f) Broadcast join notice ----------------------------------------
        join_notice: dict = create_packet(
            SYSTEM_NOTICE,
            {'message': f'{username} has joined the chat'},
        )
        await self.broadcast_to_all(join_notice, exclude_session_id=session.session_id)

        # (g) Push updated user list ----------------------------------------
        await self.send_user_list()

    # ------------------------------------------------------------------
    # Authenticated session loop
    # ------------------------------------------------------------------

    async def handle_authenticated_session(self, session: ClientSession) -> None:
        """Continuously receive, validate, and route encrypted packets.

        The loop runs until the client disconnects or sends a
        ``DISCONNECT`` packet.  Every inbound packet is subject to:

        * Rate limiting (token-bucket).
        * Decryption and JSON deserialisation.
        * Structural validation (``validate_packet``).
        * Replay detection (``check_replay``).
        * Sequence number validation.

        Routing:
            * ``BROADCAST`` → re-encrypt and fan out to all others.
            * ``PRIVATE_MSG`` → re-encrypt for the target user.
            * ``E2EE_KEY_INIT`` / ``E2EE_KEY_RESP`` → opaque relay.
            * ``DISCONNECT`` → break.
        """
        while True:
            # ---- Rate limiting ----
            if not session.rate_limiter.consume():
                log_security_event(
                    self.logger,
                    'RATE_LIMIT',
                    f"User '{session.username}' exceeded rate limit",
                )
                error_pkt: dict = create_packet(
                    ERROR,
                    {'message': 'Rate limit exceeded. Slow down.'},
                )
                await self.send_encrypted(session, error_pkt)
                # Briefly pause to let the bucket refill slightly
                await asyncio.sleep(0.5)
                continue

            # ---- Receive & decrypt ----
            inner: dict = await self._receive_encrypted(session)
            session.update_activity()

            # ---- Validate ----
            if not validate_packet(inner):
                log_security_event(
                    self.logger,
                    'INVALID_PACKET',
                    f"User '{session.username}' sent invalid packet",
                )
                continue

            packet_id: Optional[str] = inner.get('id')
            if packet_id and session.check_replay(packet_id):
                log_security_event(
                    self.logger,
                    'REPLAY_ATTEMPT',
                    f"User '{session.username}' replayed packet {packet_id}",
                )
                continue

            seq: Optional[int] = inner.get('seq')
            if seq is not None and not session.validate_inbound_seq(seq):
                log_security_event(
                    self.logger,
                    'SEQ_VIOLATION',
                    f"User '{session.username}' sent out-of-order seq {seq}",
                )
                continue

            pkt_type: str = inner.get('type', '')
            payload: dict = inner.get('payload', {})

            # ---- Route ----
            if pkt_type == BROADCAST:
                await self._handle_broadcast(session, inner, payload)

            elif pkt_type == PRIVATE_MSG:
                await self._handle_private_msg(session, inner, payload)

            elif pkt_type == E2EE_KEY_INIT:
                await self._handle_e2ee_relay(session, inner, payload)

            elif pkt_type == E2EE_KEY_RESP:
                await self._handle_e2ee_relay(session, inner, payload)

            elif pkt_type == DISCONNECT:
                self.logger.info(
                    "User '%s' requested disconnect", session.username,
                )
                break

            else:
                self.logger.warning(
                    "Unknown packet type '%s' from '%s'",
                    pkt_type,
                    session.username,
                )

    # ------------------------------------------------------------------
    # Message routing helpers
    # ------------------------------------------------------------------

    async def _handle_broadcast(
        self,
        sender: ClientSession,
        packet: dict,
        payload: dict,
    ) -> None:
        """Fan out a BROADCAST message to every other authenticated client."""
        log_message_metadata(
            self.logger,
            sender.username or sender.session_id,
            'ALL',
            BROADCAST,
            len(json.dumps(payload)),
        )
        await self.broadcast_to_all(packet, exclude_session_id=sender.session_id)

    async def _handle_private_msg(
        self,
        sender: ClientSession,
        packet: dict,
        payload: dict,
    ) -> None:
        """Deliver a PRIVATE_MSG to a specific target user."""
        target_username: str = payload.get('target', '')
        target_session: Optional[ClientSession] = (
            self.session_manager.get_session_by_username(target_username)
        )

        if target_session is None:
            error_pkt: dict = create_packet(
                ERROR,
                {'message': f"User '{target_username}' not found"},
            )
            await self.send_encrypted(sender, error_pkt)
            return

        log_message_metadata(
            self.logger,
            sender.username or sender.session_id,
            target_username,
            PRIVATE_MSG,
            len(json.dumps(payload)),
        )

        await self.send_encrypted(target_session, packet)

        # Send delivery receipt back to the sender
        receipt: dict = create_packet(
            DELIVERY_RECEIPT,
            {
                'target': target_username,
                'packet_id': packet.get('id', ''),
                'status': 'delivered',
            },
        )
        await self.send_encrypted(sender, receipt)

    async def _handle_e2ee_relay(
        self,
        sender: ClientSession,
        packet: dict,
        payload: dict,
    ) -> None:
        """Relay an E2EE key-exchange packet to the target user.

        The server **cannot** decrypt E2EE payloads; it merely
        re-encrypts the outer envelope with the target's transport
        key and forwards it verbatim.
        """
        target_username: str = payload.get('target', '')
        target_session: Optional[ClientSession] = (
            self.session_manager.get_session_by_username(target_username)
        )

        if target_session is None:
            error_pkt: dict = create_packet(
                ERROR,
                {'message': f"User '{target_username}' not found for E2EE relay"},
            )
            await self.send_encrypted(sender, error_pkt)
            return

        self.logger.debug(
            "Relaying %s from '%s' to '%s'",
            packet.get('type'),
            sender.username,
            target_username,
        )
        await self.send_encrypted(target_session, packet)

    # ------------------------------------------------------------------
    # Encrypted send / receive helpers
    # ------------------------------------------------------------------

    async def send_encrypted(
        self, session: ClientSession, packet: dict,
    ) -> None:
        """Encrypt *packet* with the session's transport key and send.

        The encrypted payload is wrapped in a thin envelope::

            {"encrypted": True, "data": {"nonce": "...", "ciphertext": "...", "tag": "..."}}

        Args:
            session: Destination client session.
            packet: Protocol packet dictionary.
        """
        plaintext: str = json.dumps(packet)
        encrypted_payload: dict = encrypt_message(
            session.transport_key, plaintext
        )
        envelope: dict = {
            'encrypted': True,
            'data': encrypted_payload,
        }
        await send_packet(session.writer, envelope)

    async def _receive_encrypted(self, session: ClientSession) -> dict:
        """Receive an encrypted envelope and return the inner packet.

        Args:
            session: Source client session.

        Returns:
            Decrypted and JSON-parsed inner packet dictionary.

        Raises:
            ValueError: If decryption or parsing fails.
            ConnectionError: If the connection is closed.
        """
        envelope: Optional[dict] = await receive_packet(session.reader)
        if envelope is None:
            raise ConnectionError("Client disconnected")

        if envelope.get('encrypted'):
            encrypted_payload: dict = envelope['data']
            plaintext: str = decrypt_message(
                session.transport_key, encrypted_payload
            )
            return json.loads(plaintext)

        # Fallback for unencrypted packets (should not happen post-handshake)
        return envelope

    # ------------------------------------------------------------------
    # Broadcast / user-list helpers
    # ------------------------------------------------------------------

    async def broadcast_to_all(
        self,
        packet: dict,
        exclude_session_id: Optional[str] = None,
    ) -> None:
        """Send *packet* to every authenticated client.

        Args:
            packet: The protocol packet to broadcast.
            exclude_session_id: Optional session to skip (typically
                the sender).
        """
        for sid, session in list(self.session_manager.sessions.items()):
            if sid == exclude_session_id:
                continue
            if not session.is_authenticated or not session.is_encrypted:
                continue
            try:
                await self.send_encrypted(session, packet)
            except Exception as exc:
                self.logger.warning(
                    "Failed to send to '%s': %s",
                    session.username or sid,
                    exc,
                )

    async def send_user_list(self) -> None:
        """Push the current ``USER_LIST`` to all authenticated clients."""
        usernames: list[str] = self.session_manager.get_all_usernames()
        pkt: dict = create_packet(USER_LIST, {'users': usernames})
        await self.broadcast_to_all(pkt)

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    async def _cleanup_session(self, session: ClientSession) -> None:
        """Remove the session and notify remaining clients."""
        username: Optional[str] = session.username
        self.session_manager.remove_session(session.session_id)

        try:
            session.writer.close()
            await session.writer.wait_closed()
        except Exception:
            pass

        log_connection(
            self.logger,
            session.client_ip,
            session.session_id,
            'disconnected',
        )

        if username:
            leave_notice: dict = create_packet(
                SYSTEM_NOTICE,
                {'message': f'{username} has left the chat'},
            )
            await self.broadcast_to_all(leave_notice)
            await self.send_user_list()


# ----------------------------------------------------------------------
# Entry-point helper
# ----------------------------------------------------------------------

def run_server(
    host: str = '127.0.0.1',
    port: int = 9000,
    rate_limit: float = 10.0,
) -> None:
    """Create a :class:`SecureChatServer` and run it synchronously.

    Args:
        host: Network interface to bind to.
        port: TCP port to listen on.
        rate_limit: Default per-client rate limit (tokens/sec).
    """
    server = SecureChatServer(host=host, port=port, rate_limit=rate_limit)
    try:
        asyncio.run(server.start())
    except KeyboardInterrupt:
        _console.print("\n[bold red]Server shutting down…[/bold red]")
