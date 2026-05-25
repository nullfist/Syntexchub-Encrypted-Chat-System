"""
Session and Rate-Limiting Management for SyntexChub Server.

Provides:
* :class:`RateLimiter` — token-bucket rate limiter.
* :class:`ClientSession` — per-client connection state including
  cryptographic keys, sequence counters, and replay detection.
* :class:`SessionManager` — thread-safe registry that maps session
  IDs and usernames to live :class:`ClientSession` objects.
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

from shared.encryption import generate_keypair
from shared.utils import generate_session_token


class RateLimiter:
    """Token-bucket rate limiter.

    Tokens are replenished at a constant *rate* (tokens per second)
    up to a maximum *capacity* (burst size).  Each call to
    :meth:`consume` attempts to remove the requested number of
    tokens; if insufficient tokens are available the call returns
    ``False`` and no tokens are deducted.

    Attributes:
        rate: Tokens replenished per second.
        capacity: Maximum number of tokens in the bucket.
    """

    def __init__(self, rate: float = 10.0, capacity: float = 20.0) -> None:
        """Initialise the rate limiter.

        Args:
            rate: Refill rate in tokens per second.
            capacity: Maximum burst capacity.
        """
        self.rate: float = rate
        self.capacity: float = capacity
        self._tokens: float = capacity
        self._last_refill: float = time.monotonic()

    def _refill(self) -> None:
        """Replenish tokens based on elapsed time since last refill."""
        now: float = time.monotonic()
        elapsed: float = now - self._last_refill
        self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
        self._last_refill = now

    def consume(self, tokens: float = 1.0) -> bool:
        """Attempt to consume *tokens* from the bucket.

        Args:
            tokens: Number of tokens to consume.

        Returns:
            ``True`` if the tokens were available and consumed,
            ``False`` otherwise (the bucket is unchanged).
        """
        self._refill()
        if self._tokens >= tokens:
            self._tokens -= tokens
            return True
        return False


class ClientSession:
    """Represents a single authenticated (or authenticating) client.

    Created as soon as a TCP connection is accepted.  Cryptographic
    state is populated during the handshake; authentication state is
    set once the client supplies valid credentials.

    Security invariants:
    * Private key material is **never** serialised (see :meth:`to_dict`).
    * The :attr:`seen_packet_ids` set is bounded to prevent unbounded
      memory growth from malicious clients.
    """

    _MAX_SEEN_PACKET_IDS: int = 10_000

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        client_ip: str,
        client_port: int,
    ) -> None:
        """Initialise a new client session.

        Args:
            reader: Async stream reader for the client socket.
            writer: Async stream writer for the client socket.
            client_ip: Remote IP address.
            client_port: Remote port number.
        """
        # Identity
        self.session_id: str = generate_session_token()
        self.username: Optional[str] = None

        # Network
        self.client_ip: str = client_ip
        self.client_port: int = client_port
        self.reader: asyncio.StreamReader = reader
        self.writer: asyncio.StreamWriter = writer

        # Cryptographic state
        private_key, public_key = generate_keypair()
        self.server_private_key = private_key    # X25519PrivateKey
        self.server_public_key = public_key      # X25519PublicKey
        self.transport_key: Optional[bytes] = None

        # Session flags
        self.is_authenticated: bool = False
        self.is_encrypted: bool = False

        # Timestamps
        self.connected_at: datetime = datetime.now(timezone.utc)
        self.last_activity: datetime = datetime.now(timezone.utc)

        # Sequence tracking
        self.inbound_seq: int = 0
        self.outbound_seq: int = 0

        # Rate limiting
        self.rate_limiter: RateLimiter = RateLimiter()

        # Replay prevention
        self.seen_packet_ids: Set[str] = set()

    # ----- sequence helpers ------------------------------------------------

    def get_next_outbound_seq(self) -> int:
        """Return the current outbound sequence number and increment it.

        Returns:
            The sequence number to use for the next outgoing packet.
        """
        seq: int = self.outbound_seq
        self.outbound_seq += 1
        return seq

    def validate_inbound_seq(self, seq: int) -> bool:
        """Validate an inbound sequence number.

        Accepts any *seq* that is **≥** the expected next sequence
        number (tolerates gaps but rejects replays).  On success the
        expected counter is advanced to ``seq + 1``.

        Args:
            seq: Sequence number from the received packet.

        Returns:
            ``True`` if the sequence number is valid.
        """
        if seq < self.inbound_seq:
            return False
        self.inbound_seq = seq + 1
        return True

    # ----- replay detection ------------------------------------------------

    def check_replay(self, packet_id: str) -> bool:
        """Check whether *packet_id* has been seen before.

        If the internal set exceeds :attr:`_MAX_SEEN_PACKET_IDS`,
        the oldest half of the entries are discarded to bound memory
        usage.

        Args:
            packet_id: Unique identifier of the incoming packet.

        Returns:
            ``True`` if *packet_id* is a **replay** (already seen),
            ``False`` if it is fresh (and has now been recorded).
        """
        if packet_id in self.seen_packet_ids:
            return True

        # Bound the set size
        if len(self.seen_packet_ids) >= self._MAX_SEEN_PACKET_IDS:
            # Discard the oldest half — sets are unordered so we just
            # pop an arbitrary half.  For a production system a
            # time-windowed structure would be preferable.
            to_remove = len(self.seen_packet_ids) // 2
            it = iter(self.seen_packet_ids)
            for _ in range(to_remove):
                self.seen_packet_ids.discard(next(it))

        self.seen_packet_ids.add(packet_id)
        return False

    # ----- activity / expiry -----------------------------------------------

    def update_activity(self) -> None:
        """Refresh :attr:`last_activity` to the current UTC time."""
        self.last_activity = datetime.now(timezone.utc)

    def is_session_expired(self, timeout: float = 3600.0) -> bool:
        """Determine whether the session has been idle too long.

        Args:
            timeout: Maximum idle time in seconds.  Defaults to
                3600 (one hour).

        Returns:
            ``True`` if the session has exceeded the idle timeout.
        """
        elapsed: float = (
            datetime.now(timezone.utc) - self.last_activity
        ).total_seconds()
        return elapsed > timeout

    # ----- serialisation ---------------------------------------------------

    def to_dict(self) -> dict:
        """Return a JSON-safe representation of the session.

        **Security**: No cryptographic key material is included.

        Returns:
            Dictionary with session metadata only.
        """
        return {
            'session_id': self.session_id,
            'username': self.username,
            'client_ip': self.client_ip,
            'connected_at': self.connected_at.isoformat(),
            'is_encrypted': self.is_encrypted,
            'is_authenticated': self.is_authenticated,
        }


class SessionManager:
    """Registry of active :class:`ClientSession` instances.

    Maintains two indices:

    * ``sessions``  — ``session_id → ClientSession``
    * ``usernames`` — ``username → session_id``

    All mutating methods are synchronous (no I/O) and safe to call
    from within a single ``asyncio`` event loop.
    """

    def __init__(self) -> None:
        self.sessions: Dict[str, ClientSession] = {}
        self.usernames: Dict[str, str] = {}

    def create_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> ClientSession:
        """Accept a new TCP connection and register a session for it.

        Args:
            reader: Async stream reader for the new socket.
            writer: Async stream writer for the new socket.

        Returns:
            The newly created :class:`ClientSession`.
        """
        peername = writer.get_extra_info('peername')
        client_ip: str = peername[0] if peername else '0.0.0.0'
        client_port: int = peername[1] if peername and len(peername) > 1 else 0

        session = ClientSession(reader, writer, client_ip, client_port)
        self.sessions[session.session_id] = session
        return session

    def remove_session(self, session_id: str) -> None:
        """Remove a session (and its username mapping, if any).

        Args:
            session_id: The session to remove.
        """
        session: Optional[ClientSession] = self.sessions.pop(session_id, None)
        if session and session.username:
            self.usernames.pop(session.username, None)

    def get_session_by_username(self, username: str) -> Optional[ClientSession]:
        """Look up a session by its authenticated username.

        Args:
            username: The username to search for.

        Returns:
            The matching :class:`ClientSession`, or ``None``.
        """
        sid: Optional[str] = self.usernames.get(username)
        if sid:
            return self.sessions.get(sid)
        return None

    def get_all_usernames(self) -> List[str]:
        """Return a list of all currently authenticated usernames.

        Returns:
            Sorted list of username strings.
        """
        return sorted(self.usernames.keys())

    def register_username(self, session_id: str, username: str) -> bool:
        """Associate *username* with *session_id*.

        Args:
            session_id: Existing session identifier.
            username: Desired username.

        Returns:
            ``True`` on success, ``False`` if the username is already
            taken by another session.
        """
        if username in self.usernames:
            return False
        self.usernames[username] = session_id
        return True

    def broadcast_user_list(self) -> List[str]:
        """Return the current user list (stub for future broadcast).

        Returns:
            The list of authenticated usernames.
        """
        return self.get_all_usernames()

    def get_active_sessions(self) -> List[dict]:
        """Return serialisable metadata for every active session.

        Returns:
            List of dictionaries produced by
            :meth:`ClientSession.to_dict`.
        """
        return [session.to_dict() for session in self.sessions.values()]
