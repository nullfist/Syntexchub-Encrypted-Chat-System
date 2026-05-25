"""
Rich terminal UI for SyntexChub Secure Chat.

Provides a polished, colour-coded terminal interface with security
indicators, connection banners, user-list tables, and formatted message
output using the ``rich`` library.

All display methods are **synchronous** and safe to call from any thread
as long as the caller serialises writes (the main thread and the receive
thread should not print concurrently without external locking; in
practice ``rich.console.Console`` is thread-safe for individual calls).
"""

from __future__ import annotations

import platform
import sys
from datetime import datetime, timezone
from typing import List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

# ---------------------------------------------------------------------------
# Custom theme – keeps colour decisions in one place
# ---------------------------------------------------------------------------
_CHAT_THEME = Theme(
    {
        "info": "dim cyan",
        "warning": "bold yellow",
        "error": "bold red",
        "success": "bold green",
        "system": "bold yellow",
        "timestamp": "dim white",
        "self_user": "bold green",
        "other_user": "bold cyan",
        "e2ee_badge": "bold magenta",
        "secure_badge": "bold blue",
        "system_badge": "bold yellow",
    }
)


class ChatUI:
    """Professional Rich terminal UI for the encrypted chat client.

    Attributes:
        username: The local user's display name.
        console: The Rich ``Console`` instance used for all output.
        messages: In-memory log of all messages displayed in this session.
        online_users: Cached list of users currently connected.
        is_connected: ``True`` once the handshake + auth are complete.
        is_encrypted: ``True`` once the transport key is established.
        e2ee_users: Set of usernames with whom an E2EE session is active.
    """

    def __init__(self, username: str) -> None:
        self.username: str = username
        self.console: Console = Console(theme=_CHAT_THEME, highlight=False)
        self.messages: List[dict] = []
        self.online_users: List[str] = []
        self.is_connected: bool = False
        self.is_encrypted: bool = False
        self.e2ee_users: set = set()

    # ------------------------------------------------------------------
    # Banners & status panels
    # ------------------------------------------------------------------

    def display_banner(self) -> None:
        """Print a visually striking startup banner."""
        title_text = Text()
        title_text.append("🔒 ", style="bright_white")
        title_text.append("S", style="bold bright_red")
        title_text.append("Y", style="bold bright_yellow")
        title_text.append("N", style="bold bright_green")
        title_text.append("T", style="bold bright_cyan")
        title_text.append("E", style="bold bright_blue")
        title_text.append("X", style="bold bright_magenta")
        title_text.append("C", style="bold bright_red")
        title_text.append("H", style="bold bright_yellow")
        title_text.append("U", style="bold bright_green")
        title_text.append("B", style="bold bright_cyan")
        title_text.append("  ENCRYPTED CHAT SYSTEM", style="bold bright_white")

        body = Text()
        body.append("\n  Version  : ", style="dim")
        body.append("1.0.0\n", style="bright_white")
        body.append("  Python   : ", style="dim")
        body.append(f"{platform.python_version()}\n", style="bright_white")
        body.append("  Platform : ", style="dim")
        body.append(f"{platform.system()} {platform.release()}\n", style="bright_white")
        body.append("  Crypto   : ", style="dim")
        body.append("AES-256-GCM | X25519 ECDH\n", style="bright_green")
        body.append("  Status   : ", style="dim")
        body.append("Initialising…\n", style="bright_yellow")

        panel = Panel(
            body,
            title=title_text,
            subtitle="[dim]AES-256-GCM | X25519 ECDH | End-to-End Encryption[/dim]",
            border_style="bright_cyan",
            padding=(1, 2),
        )
        self.console.print(panel)

    def display_connection_status(
        self, host: str, port: int, session_id: str
    ) -> None:
        """Display a panel summarising the secure connection parameters."""
        status_text = Text()
        status_text.append("  ✓ SECURE CONNECTION ESTABLISHED\n\n", style="bold green")
        status_text.append("  Host            : ", style="dim")
        status_text.append(f"{host}:{port}\n", style="bright_white")
        status_text.append("  Session ID      : ", style="dim")
        status_text.append(f"{session_id}\n", style="bright_white")
        status_text.append("  Encryption      : ", style="dim")
        status_text.append("AES-256-GCM (Transport Layer)\n", style="bright_green")
        status_text.append("  Key Exchange    : ", style="dim")
        status_text.append("X25519 ECDH (Ephemeral)\n", style="bright_green")
        status_text.append("  Forward Secrecy : ", style="dim")
        status_text.append("Enabled\n", style="bright_green")

        panel = Panel(
            status_text,
            title="[bold bright_green]🔐 Connection Status[/]",
            border_style="green",
            padding=(0, 2),
        )
        self.console.print(panel)

    # ------------------------------------------------------------------
    # Message display
    # ------------------------------------------------------------------

    def display_message(
        self,
        sender: str,
        content: str,
        msg_type: str = "broadcast",
        timestamp: Optional[str] = None,
    ) -> None:
        """Format and print a single chat message with security indicators.

        Args:
            sender: Display name of the message author.
            content: The message body (plain text).
            msg_type: One of ``'broadcast'``, ``'private'``, ``'e2ee'``,
                ``'system'``.
            timestamp: ISO-8601 timestamp string; defaults to *now* (UTC).
        """
        if timestamp is None:
            timestamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        else:
            # Try to parse and reformat to just time for brevity
            try:
                dt = datetime.fromisoformat(timestamp)
                timestamp = dt.strftime("%H:%M:%S")
            except (ValueError, TypeError):
                pass  # keep as-is

        # Determine security badge
        if msg_type == "e2ee":
            badge = "[bold magenta][🔒 E2EE][/] "
            encrypted_type = "e2ee"
        elif msg_type == "system":
            badge = "[bold yellow][⚠️  SYSTEM][/] "
            encrypted_type = "none"
        else:
            badge = "[bold blue][🔐 SECURE][/] "
            encrypted_type = "transport"

        # Determine sender colour
        if sender == self.username:
            sender_style = "bold green"
        elif msg_type == "system" or sender == "SYSTEM":
            sender_style = "bold yellow"
        else:
            sender_style = "bold cyan"

        self.console.print(
            f"  [dim]{timestamp}[/] {badge}[{sender_style}]{sender}[/]: {content}"
        )

        # Persist in memory
        self.messages.append(
            {
                "timestamp": timestamp,
                "sender": sender,
                "content": content,
                "msg_type": msg_type,
                "encrypted_type": encrypted_type,
            }
        )

    # ------------------------------------------------------------------
    # User list
    # ------------------------------------------------------------------

    def display_user_list(self, users: List[str]) -> None:
        """Print a table of currently connected users with E2EE status."""
        self.online_users = list(users)

        table = Table(
            title="[bold bright_cyan]Online Users[/]",
            border_style="bright_cyan",
            show_lines=False,
            padding=(0, 2),
        )
        table.add_column("User", style="bold white", min_width=18)
        table.add_column("Status", justify="center", min_width=12)
        table.add_column("E2EE", justify="center", min_width=12)

        for user in sorted(users):
            e2ee_status = (
                "[bold green]🔒 Active[/]"
                if user in self.e2ee_users
                else "[dim]—[/]"
            )
            is_self = " (you)" if user == self.username else ""
            table.add_row(
                f"{user}{is_self}",
                "[green]🟢 Online[/]",
                e2ee_status,
            )

        self.console.print(table)

    # ------------------------------------------------------------------
    # Security, help, errors
    # ------------------------------------------------------------------

    def display_security_warning(self, message: str) -> None:
        """Display a prominent red-bordered security warning."""
        panel = Panel(
            f"[bold red]⚠️  {message}[/]",
            title="[bold red]Security Warning[/]",
            border_style="red",
            padding=(1, 2),
        )
        self.console.print(panel)

    def display_help(self) -> None:
        """Print a table of available slash commands."""
        table = Table(
            title="[bold bright_cyan]Available Commands[/]",
            border_style="bright_cyan",
            show_lines=True,
            padding=(0, 1),
        )
        table.add_column("Command", style="bold green", min_width=28)
        table.add_column("Description", style="white")

        commands = [
            ("/broadcast <msg>  or  just type", "Send a message to all users"),
            ("/pm <user> <msg>", "Private message (transport encrypted)"),
            ("/e2ee <user>", "Establish E2EE session with a user"),
            ("/epm <user> <msg>", "E2EE private message"),
            ("/users", "Show online users"),
            ("/status", "Show connection & encryption status"),
            ("/help", "Show this help table"),
            ("/quit", "Disconnect and exit"),
        ]
        for cmd, desc in commands:
            table.add_row(cmd, desc)

        self.console.print(table)

    def display_error(self, error: str) -> None:
        """Print an error message in red."""
        self.console.print(f"  [bold red]✗ Error:[/] [red]{error}[/]")

    def display_delivery_receipt(self, target: str, msg_id: str) -> None:
        """Print a subtle delivery confirmation line."""
        self.console.print(
            f"  [dim green]✓ Delivered to {target}[/] [dim](id: {msg_id})[/]"
        )

    # ------------------------------------------------------------------
    # Input
    # ------------------------------------------------------------------

    def prompt_input(self) -> str:
        """Block until the user types a line and return it.

        Uses raw ANSI escape codes for the coloured prompt so that it
        works correctly alongside the threaded receive loop (Rich's
        ``Prompt`` can interfere with concurrent console writes).
        """
        try:
            return input(f"\033[36m{self.username}\033[0m > ")
        except EOFError:
            return "/quit"
