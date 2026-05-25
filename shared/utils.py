"""
SyntexChub – Utility Functions
===============================

General-purpose helpers used across both the server and client code-bases:

*   **Token generation** – cryptographically secure session tokens.
*   **Timestamp handling** – ISO 8601 UTC generation and clock-drift validation.
*   **Input sanitation** – strict username validation to prevent injection and
    encoding issues.
*   **Safe logging** – truncated hex rendering of binary blobs (keys, nonces,
    etc.) so sensitive material is never accidentally written to logs in full.
"""

from __future__ import annotations

import os
import re
import secrets
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_USERNAME_PATTERN: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_]{3,20}$")
"""Regex enforcing 3–20 alphanumeric / underscore characters."""


# ---------------------------------------------------------------------------
# Token generation
# ---------------------------------------------------------------------------

def generate_session_token(length: int = 32) -> str:
    """Generate a cryptographically secure random hex token.

    The returned string contains ``length * 2`` hex characters (each byte
    produces two hex digits).

    Args:
        length: Number of random bytes to sample (default ``32``, yielding a
                64-character hex string with 256 bits of entropy).

    Returns:
        A lowercase hex string.
    """
    return secrets.token_hex(length)


# ---------------------------------------------------------------------------
# Timestamp helpers
# ---------------------------------------------------------------------------

def get_utc_timestamp() -> str:
    """Return the current UTC time as an ISO 8601 string with a ``Z`` suffix.

    Example output::

        '2025-06-15T12:34:56.789012Z'

    Returns:
        ISO 8601 formatted UTC timestamp string.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def validate_timestamp(timestamp_str: str, max_drift: float = 30.0) -> bool:
    """Check whether an ISO 8601 timestamp is within *max_drift* seconds of now.

    This guards against replay attacks by rejecting packets whose timestamps
    are too far in the past (or future, e.g. due to clock skew).

    Args:
        timestamp_str: An ISO 8601 UTC timestamp, expected to end with ``Z``.
        max_drift:     Maximum allowable absolute difference in seconds between
                       the timestamp and the current UTC time (default ``30``).

    Returns:
        ``True`` if the timestamp is within the acceptable drift window,
        ``False`` otherwise (including when *timestamp_str* cannot be parsed).
    """
    try:
        ts = timestamp_str
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        pkt_time = datetime.fromisoformat(ts)
        now = datetime.now(timezone.utc)
        drift = abs((now - pkt_time).total_seconds())
        return drift <= max_drift
    except (ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# Input sanitation
# ---------------------------------------------------------------------------

def sanitize_username(username: str) -> str:
    """Validate and sanitize a chat username.

    Rules:
        *   Leading/trailing whitespace is stripped.
        *   Must be 3–20 characters long.
        *   Only ASCII letters, digits, and underscores are allowed.

    Args:
        username: Raw username string from user input.

    Returns:
        The stripped, validated username.

    Raises:
        ValueError: If the username does not satisfy the above constraints.
    """
    cleaned = username.strip()
    if not _USERNAME_PATTERN.match(cleaned):
        raise ValueError(
            "Username must be 3-20 characters long and contain only "
            "alphanumeric characters or underscores."
        )
    return cleaned


# ---------------------------------------------------------------------------
# Safe binary logging
# ---------------------------------------------------------------------------

def format_bytes_hex(data: bytes, max_len: int = 32) -> str:
    """Format a bytes object as a truncated hex string for safe logging.

    Sensitive binary data (keys, nonces, tokens) should never be logged in
    full.  This helper renders at most *max_len* hex characters, appending
    ``'...'`` if the full hex representation was truncated.

    Args:
        data:    The raw bytes to format.
        max_len: Maximum number of hex characters to include (default ``32``).

    Returns:
        A (possibly truncated) hex string representation of *data*.
    """
    hex_str = data.hex()
    if len(hex_str) > max_len:
        return hex_str[:max_len] + "..."
    return hex_str
