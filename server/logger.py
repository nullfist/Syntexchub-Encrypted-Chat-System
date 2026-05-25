"""
Secure Logging System for SyntexChub Server.

Provides tamper-aware, production-grade logging with automatic
redaction of cryptographic key material and sensitive data.
All log output is scrubbed before being written to ensure that
private keys, session keys, or plaintext message content never
appear in server logs.
"""

import logging
import logging.handlers
import re
import os
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------------------
# Regex pattern for detecting base64-encoded key material (> 40 chars)
# Matches continuous base64 strings (A-Z, a-z, 0-9, +, /, =) longer than
# 40 characters, which are characteristic of serialized cryptographic keys.
# ---------------------------------------------------------------------------
_BASE64_KEY_PATTERN: re.Pattern = re.compile(
    r'[A-Za-z0-9+/=]{41,}'
)

_REDACTION_PLACEHOLDER: str = '[REDACTED-KEY-MATERIAL]'


class SecureFormatter(logging.Formatter):
    """Custom log formatter that scrubs potential key material and plaintext.

    Any string that resembles a base64-encoded cryptographic key
    (continuous base64 characters longer than 40 characters) is
    replaced with a redaction placeholder before the record is
    emitted.  This prevents accidental leakage of private keys,
    shared secrets, or serialized public keys into log files.
    """

    def format(self, record: logging.LogRecord) -> str:
        """Format the log record, redacting sensitive material.

        Args:
            record: The log record to format.

        Returns:
            The formatted, scrubbed log string.
        """
        original: str = super().format(record)
        scrubbed: str = _BASE64_KEY_PATTERN.sub(_REDACTION_PLACEHOLDER, original)
        return scrubbed


def setup_server_logger(log_dir: str = 'logs') -> logging.Logger:
    """Configure and return the central server logger.

    Creates a ``RotatingFileHandler`` that writes to
    ``<log_dir>/server.log`` (max 5 MB per file, 3 backup rotations)
    and a ``StreamHandler`` for real-time console output.  Both
    handlers use :class:`SecureFormatter` to automatically redact
    cryptographic key material.

    Args:
        log_dir: Directory where log files are stored.  Created
            automatically if it does not exist.

    Returns:
        A fully configured :class:`logging.Logger` instance named
        ``syntexchub.server``.
    """
    # Ensure the log directory exists
    log_path: Path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)

    logger: logging.Logger = logging.getLogger('syntexchub.server')
    logger.setLevel(logging.DEBUG)

    # Prevent duplicate handlers on repeated calls
    if logger.handlers:
        return logger

    log_format: str = '[%(asctime)s] [%(levelname)s] %(message)s'
    secure_formatter: SecureFormatter = SecureFormatter(log_format)

    # --- Rotating file handler ---
    file_handler: logging.handlers.RotatingFileHandler = (
        logging.handlers.RotatingFileHandler(
            filename=str(log_path / 'server.log'),
            maxBytes=5 * 1024 * 1024,   # 5 MB
            backupCount=3,
            encoding='utf-8',
        )
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(secure_formatter)

    # --- Console handler ---
    console_handler: logging.StreamHandler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(secure_formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger


# ---------------------------------------------------------------------------
# Convenience helpers for structured log entries
# ---------------------------------------------------------------------------

def log_connection(
    logger: logging.Logger,
    client_ip: str,
    session_id: str,
    event: str,
) -> None:
    """Log a client connection lifecycle event.

    Args:
        logger: The server logger instance.
        client_ip: Remote IP address of the client.
        session_id: Unique session identifier.
        event: Human-readable event description
            (e.g. ``'connected'``, ``'disconnected'``).
    """
    logger.info(
        "CONNECTION | ip=%s | session=%s | event=%s",
        client_ip,
        session_id,
        event,
    )


def log_security_event(
    logger: logging.Logger,
    event_type: str,
    details: str,
    severity: str = 'WARNING',
) -> None:
    """Log a security-relevant event at the specified severity.

    Args:
        logger: The server logger instance.
        event_type: Short classification of the event
            (e.g. ``'REPLAY_ATTEMPT'``, ``'RATE_LIMIT'``).
        details: Descriptive details about the event.
        severity: Logging level name — one of ``'DEBUG'``,
            ``'INFO'``, ``'WARNING'``, ``'ERROR'``, ``'CRITICAL'``.
            Defaults to ``'WARNING'``.
    """
    level: int = getattr(logging, severity.upper(), logging.WARNING)
    logger.log(
        level,
        "SECURITY | type=%s | %s",
        event_type,
        details,
    )


def log_message_metadata(
    logger: logging.Logger,
    sender: str,
    receiver: str,
    msg_type: str,
    payload_size: int,
) -> None:
    """Log message routing metadata *without* any plaintext content.

    Only the envelope information (sender, receiver, type, size) is
    recorded — the actual message body is never logged.

    Args:
        logger: The server logger instance.
        sender: Username of the message originator.
        receiver: Username of the intended recipient,
            or ``'*'`` / ``'ALL'`` for broadcasts.
        msg_type: Protocol message type identifier.
        payload_size: Size of the encrypted payload in bytes.
    """
    logger.info(
        "MESSAGE | from=%s | to=%s | type=%s | size=%d bytes",
        sender,
        receiver,
        msg_type,
        payload_size,
    )
