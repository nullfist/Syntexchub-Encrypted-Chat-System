#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║           SYNTEXCHUB ENCRYPTED CHAT SYSTEM v1.0                 ║
║     Advanced Multi-Client Secure Communication Platform         ║
║                                                                  ║
║  Encryption: AES-256-GCM | Key Exchange: X25519 ECDH            ║
║  Features: E2EE, Forward Secrecy, Replay Protection             ║
╚══════════════════════════════════════════════════════════════════╝

Unified entry point for the Syntexchub Encrypted Chat System.
Run as server or client with full argument control.

Usage:
    python main.py server [--host HOST] [--port PORT] [--rate-limit RATE]
    python main.py client [--host HOST] [--port PORT] [--username NAME]

Author: Syntexchub Security Engineering Team
License: MIT - For educational and authorized use only.
"""

import argparse
import sys
import os

# Ensure the project root is in the Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def create_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser with server and client subcommands."""
    parser = argparse.ArgumentParser(
        prog="syntexchub",
        description=(
            "Syntexchub Encrypted Chat System - "
            "A professional-grade secure messaging platform with "
            "AES-256-GCM encryption and X25519 ECDH key exchange."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python main.py server                        # Start server on 127.0.0.1:9000\n"
            "  python main.py server --port 8443            # Start server on custom port\n"
            "  python main.py client --username Alice        # Connect as Alice\n"
            "  python main.py client -u Bob -p 8443         # Connect as Bob to port 8443\n"
            "\n"
            "Security Notice:\n"
            "  This software is intended for educational purposes and authorized\n"
            "  security research only. Unauthorized interception of communications\n"
            "  is illegal in most jurisdictions.\n"
        ),
    )

    subparsers = parser.add_subparsers(dest="mode", help="Operating mode")

    # ── Server subcommand ──────────────────────────────────────────────
    server_parser = subparsers.add_parser(
        "server",
        help="Launch the secure chat server",
        description="Start the Syntexchub Encrypted Chat Server.",
    )
    server_parser.add_argument(
        "--host", "-H",
        type=str,
        default="127.0.0.1",
        help="Server bind address (default: 127.0.0.1)",
    )
    server_parser.add_argument(
        "--port", "-p",
        type=int,
        default=9000,
        help="Server listen port (default: 9000)",
    )
    server_parser.add_argument(
        "--rate-limit", "-r",
        type=float,
        default=10.0,
        dest="rate_limit",
        help="Max messages per second per client (default: 10.0)",
    )

    # ── Client subcommand ──────────────────────────────────────────────
    client_parser = subparsers.add_parser(
        "client",
        help="Launch a secure chat client",
        description="Connect to the Syntexchub Encrypted Chat Server.",
    )
    client_parser.add_argument(
        "--host", "-H",
        type=str,
        default="127.0.0.1",
        help="Server address to connect to (default: 127.0.0.1)",
    )
    client_parser.add_argument(
        "--port", "-p",
        type=int,
        default=9000,
        help="Server port to connect to (default: 9000)",
    )
    client_parser.add_argument(
        "--username", "-u",
        type=str,
        default=None,
        help="Your chat username (3-20 alphanumeric characters)",
    )

    return parser


def main() -> None:
    """Parse arguments and launch the appropriate mode."""
    parser = create_parser()
    args = parser.parse_args()

    if args.mode is None:
        parser.print_help()
        print("\n\033[93m[!] Please specify a mode: 'server' or 'client'\033[0m")
        sys.exit(1)

    if args.mode == "server":
        try:
            from server.server import run_server
            run_server(
                host=args.host,
                port=args.port,
                rate_limit=args.rate_limit,
            )
        except KeyboardInterrupt:
            print("\n\033[93m[*] Server shutdown initiated by operator.\033[0m")
        except ImportError as e:
            print(f"\033[91m[ERROR] Failed to import server module: {e}\033[0m")
            print("Make sure all dependencies are installed: pip install -r requirements.txt")
            sys.exit(1)

    elif args.mode == "client":
        username = args.username
        if username is None:
            try:
                username = input("\033[36mEnter your username: \033[0m").strip()
            except (EOFError, KeyboardInterrupt):
                print("\n\033[93m[*] Client startup cancelled.\033[0m")
                sys.exit(0)

        if not username:
            print("\033[91m[ERROR] Username cannot be empty.\033[0m")
            sys.exit(1)

        try:
            from client.client import run_client
            run_client(
                host=args.host,
                port=args.port,
                username=username,
            )
        except KeyboardInterrupt:
            print("\n\033[93m[*] Client disconnected.\033[0m")
        except ImportError as e:
            print(f"\033[91m[ERROR] Failed to import client module: {e}\033[0m")
            print("Make sure all dependencies are installed: pip install -r requirements.txt")
            sys.exit(1)


if __name__ == "__main__":
    main()
