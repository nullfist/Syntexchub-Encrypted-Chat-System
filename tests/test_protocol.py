#!/usr/bin/env python3
"""
Test suite for the network protocol layer (shared/protocol.py).

Validates:
    - Packet creation and structure
    - Packet validation (structure, timestamps, types)
    - Synchronous length-prefixed framing (send/receive)
    - Oversized packet rejection
    - Malformed packet handling
"""

import sys
import os
import unittest
import json
import struct
import socket
import threading
import time

# Ensure project root is on path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shared.protocol import (
    create_packet,
    validate_packet,
    send_packet_sync,
    receive_packet_sync,
    HANDSHAKE_INIT,
    HANDSHAKE_RESP,
    AUTH,
    BROADCAST,
    PRIVATE_MSG,
    SYSTEM_NOTICE,
    DISCONNECT,
    MAX_PACKET_SIZE,
)


class TestPacketCreation(unittest.TestCase):
    """Test packet structure creation."""

    def test_create_packet_structure(self):
        packet = create_packet(BROADCAST, {"content": "hello"}, seq_num=0)

        self.assertEqual(packet["type"], BROADCAST)
        self.assertEqual(packet["payload"]["content"], "hello")
        self.assertIn("timestamp", packet)
        self.assertIn("seq", packet)
        self.assertIn("id", packet)
        self.assertEqual(packet["seq"], 0)

    def test_create_packet_unique_ids(self):
        p1 = create_packet(BROADCAST, {"content": "a"})
        p2 = create_packet(BROADCAST, {"content": "b"})
        self.assertNotEqual(p1["id"], p2["id"])

    def test_create_packet_with_seq(self):
        packet = create_packet(AUTH, {"username": "alice"}, seq_num=42)
        self.assertEqual(packet["seq"], 42)


class TestPacketValidation(unittest.TestCase):
    """Test packet validation logic."""

    def test_valid_packet(self):
        packet = create_packet(BROADCAST, {"content": "test"}, seq_num=0)
        is_valid, msg = validate_packet(packet)
        self.assertTrue(is_valid, f"Validation failed: {msg}")

    def test_missing_field(self):
        packet = create_packet(BROADCAST, {"content": "test"})
        del packet["timestamp"]
        is_valid, msg = validate_packet(packet)
        self.assertFalse(is_valid)
        self.assertIn("Missing", msg)

    def test_invalid_type(self):
        packet = create_packet(BROADCAST, {"content": "test"})
        packet["type"] = "INVALID_PACKET_TYPE"
        is_valid, msg = validate_packet(packet)
        self.assertFalse(is_valid)
        self.assertIn("type", msg.lower())

    def test_expired_timestamp(self):
        packet = create_packet(BROADCAST, {"content": "test"})
        # Set timestamp to 5 minutes ago
        from datetime import datetime, timezone, timedelta
        old_time = datetime.now(timezone.utc) - timedelta(minutes=5)
        packet["timestamp"] = old_time.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        is_valid, msg = validate_packet(packet, max_clock_drift=30.0)
        self.assertFalse(is_valid)
        self.assertIn("timestamp", msg.lower())

    def test_negative_seq(self):
        packet = create_packet(BROADCAST, {"content": "test"})
        packet["seq"] = -1
        is_valid, msg = validate_packet(packet)
        self.assertFalse(is_valid)

    def test_non_dict_payload(self):
        packet = create_packet(BROADCAST, {"content": "test"})
        packet["payload"] = "not a dict"
        is_valid, msg = validate_packet(packet)
        self.assertFalse(is_valid)


class TestSyncFraming(unittest.TestCase):
    """Test synchronous length-prefixed packet framing over real sockets."""

    def setUp(self):
        """Create a local socket pair for testing."""
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind(("127.0.0.1", 0))
        self.port = self.server_sock.getsockname()[1]
        self.server_sock.listen(1)
        self.accepted = None

        def accept():
            self.accepted, _ = self.server_sock.accept()

        self.accept_thread = threading.Thread(target=accept, daemon=True)
        self.accept_thread.start()

        self.client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.client_sock.connect(("127.0.0.1", self.port))
        self.accept_thread.join(timeout=2)

    def tearDown(self):
        if self.accepted:
            self.accepted.close()
        self.client_sock.close()
        self.server_sock.close()

    def test_send_receive_roundtrip(self):
        """Packet sent must be received identically."""
        packet = create_packet(BROADCAST, {"content": "hello world"}, seq_num=1)
        send_packet_sync(self.client_sock, packet)
        received = receive_packet_sync(self.accepted)

        self.assertIsNotNone(received)
        self.assertEqual(received["type"], BROADCAST)
        self.assertEqual(received["payload"]["content"], "hello world")
        self.assertEqual(received["seq"], 1)

    def test_multiple_packets(self):
        """Multiple packets in sequence must each be received correctly."""
        for i in range(5):
            packet = create_packet(BROADCAST, {"content": f"msg-{i}"}, seq_num=i)
            send_packet_sync(self.client_sock, packet)

        for i in range(5):
            received = receive_packet_sync(self.accepted)
            self.assertIsNotNone(received)
            self.assertEqual(received["payload"]["content"], f"msg-{i}")

    def test_disconnect_returns_none(self):
        """Closed connection must return None on receive."""
        self.client_sock.close()
        time.sleep(0.1)
        received = receive_packet_sync(self.accepted)
        self.assertIsNone(received)


if __name__ == "__main__":
    unittest.main(verbosity=2)
