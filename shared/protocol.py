"""
SyntexChub – Secure Network Protocol Layer
============================================

Defines the wire protocol used between the chat server and all connected
clients.  Every message on the wire is a **length-prefixed JSON frame**:

    ┌──────────────┬─────────────────────────────────────────┐
    │ 4-byte BE len│          JSON payload (UTF-8)           │
    └──────────────┴─────────────────────────────────────────┘

*   The 4-byte header is an unsigned 32-bit big-endian integer giving the
    length of the JSON body in bytes.
*   No single frame may exceed :data:`MAX_PACKET_SIZE` (64 KiB).

Packet Structure
----------------
Every JSON payload is a dict with the following top-level keys:

*   ``type``      – one of the :ref:`packet-type constants <packet-types>`.
*   ``payload``   – an arbitrary dict whose schema depends on the type.
*   ``timestamp`` – ISO 8601 UTC string (``…Z`` suffix).
*   ``seq``       – monotonically-increasing sequence number (≥ 0).
*   ``id``        – unique packet identifier (UUID4 hex).

Transport Helpers
-----------------
Both **async** (``asyncio.StreamReader`` / ``StreamWriter``) and
**synchronous** (``socket.socket``) send/receive helpers are provided so the
same protocol can be used from both the ``asyncio`` server and blocking
client threads.
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

# ---------------------------------------------------------------------------
# Packet type constants
# ---------------------------------------------------------------------------

HANDSHAKE_INIT: str = "HANDSHAKE_INIT"
HANDSHAKE_RESP: str = "HANDSHAKE_RESP"
HANDSHAKE_VERIFY: str = "HANDSHAKE_VERIFY"
AUTH: str = "AUTH"
AUTH_RESP: str = "AUTH_RESP"
BROADCAST: str = "BROADCAST"
PRIVATE_MSG: str = "PRIVATE_MSG"
E2EE_KEY_INIT: str = "E2EE_KEY_INIT"
E2EE_KEY_RESP: str = "E2EE_KEY_RESP"
USER_LIST: str = "USER_LIST"
SYSTEM_NOTICE: str = "SYSTEM_NOTICE"
DISCONNECT: str = "DISCONNECT"
DELIVERY_RECEIPT: str = "DELIVERY_RECEIPT"
ERROR: str = "ERROR"

_VALID_TYPES: frozenset[str] = frozenset(
    {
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
    }
)

MAX_PACKET_SIZE: int = 65536  # 64 KiB

# Struct format for the 4-byte big-endian length prefix.
_HEADER_FMT: str = "!I"
_HEADER_SIZE: int = struct.calcsize(_HEADER_FMT)


# ---------------------------------------------------------------------------
# Packet creation & validation
# ---------------------------------------------------------------------------

def create_packet(
    packet_type: str,
    payload: Dict[str, Any],
    seq_num: int = 0,
) -> Dict[str, Any]:
    """Build a protocol packet ready for serialisation.

    Args:
        packet_type: One of the module-level packet-type constants
                     (e.g. ``HANDSHAKE_INIT``).
        payload:     Arbitrary dict whose contents depend on the packet type.
        seq_num:     Monotonically-increasing sequence number (default ``0``).

    Returns:
        A dict with keys ``type``, ``payload``, ``timestamp``, ``seq``, and
        ``id``.
    """
    return {
        "type": packet_type,
        "payload": payload,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "seq": seq_num,
        "id": uuid.uuid4().hex,
    }


def validate_packet(
    packet: Dict[str, Any],
    max_clock_drift: float = 30.0,
) -> Tuple[bool, str]:
    """Validate the structural integrity of a received packet.

    Checks performed:

    1.  All required top-level keys are present.
    2.  ``type`` is one of the recognised constants.
    3.  ``payload`` is a dict.
    4.  ``timestamp`` is not older than *max_clock_drift* seconds from the
        current UTC time.
    5.  ``seq`` is a non-negative integer.

    Args:
        packet:          The deserialised packet dict.
        max_clock_drift: Maximum allowable age of the timestamp in seconds.

    Returns:
        ``(True, 'OK')`` on success, or ``(False, '<reason>')`` on failure.
    """
    required_keys = {"type", "payload", "timestamp", "seq", "id"}
    missing = required_keys - set(packet.keys())
    if missing:
        return False, f"Missing required keys: {missing}"

    if packet["type"] not in _VALID_TYPES:
        return False, f"Unknown packet type: {packet['type']!r}"

    if not isinstance(packet["payload"], dict):
        return False, "Payload must be a dict"

    # Timestamp freshness check
    try:
        ts_str: str = packet["timestamp"]
        # Handle both '...Z' and '+00:00' suffixes gracefully
        if ts_str.endswith("Z"):
            ts_str = ts_str[:-1] + "+00:00"
        pkt_time = datetime.fromisoformat(ts_str)
        now = datetime.now(timezone.utc)
        drift = abs((now - pkt_time).total_seconds())
        if drift > max_clock_drift:
            return False, (
                f"Timestamp drift {drift:.1f}s exceeds maximum "
                f"allowed {max_clock_drift:.1f}s"
            )
    except (ValueError, TypeError) as exc:
        return False, f"Invalid timestamp format: {exc}"

    # Sequence number validation
    if not isinstance(packet["seq"], int) or packet["seq"] < 0:
        return False, "Sequence number must be a non-negative integer"

    return True, "OK"


# ---------------------------------------------------------------------------
# Async transport helpers  (asyncio)
# ---------------------------------------------------------------------------

async def send_packet(
    writer: asyncio.StreamWriter,
    data: Dict[str, Any],
) -> None:
    """Serialize *data* as JSON and write it with a 4-byte length prefix.

    Args:
        writer: An :class:`asyncio.StreamWriter` connected to the peer.
        data:   The packet dict to send.

    Raises:
        ValueError: If the serialised JSON exceeds :data:`MAX_PACKET_SIZE`.
    """
    raw: bytes = json.dumps(data, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_PACKET_SIZE:
        raise ValueError(
            f"Serialised packet size {len(raw)} bytes exceeds "
            f"MAX_PACKET_SIZE ({MAX_PACKET_SIZE} bytes)"
        )
    header: bytes = struct.pack(_HEADER_FMT, len(raw))
    writer.write(header + raw)
    await writer.drain()


async def receive_packet(
    reader: asyncio.StreamReader,
) -> Optional[Dict[str, Any]]:
    """Read one length-prefixed JSON packet from *reader*.

    Args:
        reader: An :class:`asyncio.StreamReader` connected to the peer.

    Returns:
        The deserialised packet dict, or ``None`` on EOF / clean disconnect.

    Raises:
        ValueError: If the declared length exceeds :data:`MAX_PACKET_SIZE` or
                    the payload is not valid JSON.
    """
    header: bytes = await reader.read(_HEADER_SIZE)
    if len(header) < _HEADER_SIZE:
        return None  # EOF / peer disconnected

    (length,) = struct.unpack(_HEADER_FMT, header)

    if length > MAX_PACKET_SIZE:
        raise ValueError(
            f"Incoming packet declares {length} bytes, exceeding "
            f"MAX_PACKET_SIZE ({MAX_PACKET_SIZE} bytes)"
        )

    payload_bytes: bytes = await reader.readexactly(length)

    try:
        return json.loads(payload_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Malformed JSON payload: {exc}") from exc


# ---------------------------------------------------------------------------
# Synchronous transport helpers  (socket)
# ---------------------------------------------------------------------------

def _recv_exactly(sock: socket.socket, n: int) -> Optional[bytes]:
    """Read exactly *n* bytes from *sock*, looping as needed.

    Args:
        sock: A connected :class:`socket.socket`.
        n:    Number of bytes to read.

    Returns:
        A ``bytes`` object of length *n*, or ``None`` if the connection was
        closed before *n* bytes could be read.
    """
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None  # Connection closed
        buf.extend(chunk)
    return bytes(buf)


def send_packet_sync(sock: socket.socket, data: Dict[str, Any]) -> None:
    """Synchronous version of :func:`send_packet`.

    Serialises *data* as JSON with a 4-byte big-endian length prefix and
    sends via ``sock.sendall``.

    Args:
        sock: A connected :class:`socket.socket`.
        data: The packet dict to send.

    Raises:
        ValueError: If the serialised JSON exceeds :data:`MAX_PACKET_SIZE`.
    """
    raw: bytes = json.dumps(data, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_PACKET_SIZE:
        raise ValueError(
            f"Serialised packet size {len(raw)} bytes exceeds "
            f"MAX_PACKET_SIZE ({MAX_PACKET_SIZE} bytes)"
        )
    header: bytes = struct.pack(_HEADER_FMT, len(raw))
    sock.sendall(header + raw)


def receive_packet_sync(sock: socket.socket) -> Optional[Dict[str, Any]]:
    """Synchronous version of :func:`receive_packet`.

    Reads one length-prefixed JSON packet from *sock*.

    Args:
        sock: A connected :class:`socket.socket`.

    Returns:
        The deserialised packet dict, or ``None`` on disconnect / EOF.

    Raises:
        ValueError: If the declared length exceeds :data:`MAX_PACKET_SIZE` or
                    the payload is not valid JSON.
    """
    header = _recv_exactly(sock, _HEADER_SIZE)
    if header is None:
        return None

    (length,) = struct.unpack(_HEADER_FMT, header)

    if length > MAX_PACKET_SIZE:
        raise ValueError(
            f"Incoming packet declares {length} bytes, exceeding "
            f"MAX_PACKET_SIZE ({MAX_PACKET_SIZE} bytes)"
        )

    payload_bytes = _recv_exactly(sock, length)
    if payload_bytes is None:
        return None

    try:
        return json.loads(payload_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Malformed JSON payload: {exc}") from exc
