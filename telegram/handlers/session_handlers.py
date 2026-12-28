"""
telegram/handlers/session_handlers.py - Void Application Session Management Commands.

Commands:
- /sessions                   : List active Void application sessions.
- /revoke_session <id>        : Immediately revoke a specific session.
- /revoke_all_sessions [all]  : Revoke your sessions (or all permitted sessions for OWNER/ADMIN).

NOTE: Manages Void application sessions only; Telegram Bot API cannot revoke native
Telegram login sessions.
"""

import time
from typing import Any

from telegram.middleware.auth import ACCESS_DENIED_MESSAGE
from telegram.utils.safe_telegram import safe_reply


def register_session_handlers(bot: Any, controller: Any) -> None:
    """Registers /sessions, /revoke_session, and /revoke_all_sessions handlers."""
    if not bot:
        return

    @bot.message_handler(commands=["sessions"])
    def handle_sessions(message):
        user_id = message.from_user.id
        if not controller._is_authorized(user_id, capability="status.read"):
            safe_reply(bot, message, ACCESS_DENIED_MESSAGE)
            return

        ok, sessions, msg = controller._sessions.list_sessions(user_id)
        if not ok:
            safe_reply(bot, message, msg)
            return
        if not sessions:
            safe_reply(
                bot,
                message,
                "Active Void application sessions: none.\n"
                "_Note: Native Telegram app login sessions cannot be viewed or revoked via Bot API._",
                parse_mode="Markdown",
            )
            return

        lines = ["🔐 *Active Void Application Sessions:*\n"]
        for s in sessions[:20]:
            exp = time.strftime("%Y-%m-%d %H:%M", time.localtime(s.expires_at))
            lines.append(f"• `{s.session_id}` | user `{s.user_id}` | client `{s.client_label}` | exp `{exp}`")
        lines.append("\n_Revoke one:_ `/revoke_session <id>`")
        lines.append("_Revoke all:_ `/revoke_all_sessions`")
        safe_reply(bot, message, "\n".join(lines), parse_mode="Markdown")

    @bot.message_handler(commands=["revoke_session"])
    def handle_revoke_session(message):
        user_id = message.from_user.id
        if not controller._is_authorized(user_id, capability="status.read"):
            safe_reply(bot, message, ACCESS_DENIED_MESSAGE)
            return

        parts = message.text.strip().split(maxsplit=1)
        if len(parts) < 2 or not parts[1].strip():
            safe_reply(bot, message, "Usage: `/revoke_session <session_id>`", parse_mode="Markdown")
            return

        sid = parts[1].strip()
        ok, msg = controller._sessions.revoke_session(user_id, sid, reason="telegram_command")
        safe_reply(bot, message, ("✅ " if ok else "🚫 ") + msg, parse_mode="Markdown")

    @bot.message_handler(commands=["revoke_all_sessions"])
    def handle_revoke_all_sessions(message):
        user_id = message.from_user.id
        if not controller._is_authorized(user_id, capability="status.read"):
            safe_reply(bot, message, ACCESS_DENIED_MESSAGE)
            return

        parts = message.text.strip().split()
        arg = parts[1].strip().lower() if len(parts) > 1 else ""
        if arg == "all":
            ok, _, msg = controller._sessions.revoke_all_sessions(user_id, all_users=True, reason="telegram_revoke_all")
        elif arg.isdigit():
            ok, _, msg = controller._sessions.revoke_all_sessions(user_id, target_user_id=int(arg), reason="telegram_revoke_user")
        else:
            ok, _, msg = controller._sessions.revoke_all_sessions(user_id, target_user_id=user_id, reason="telegram_revoke_self")
        safe_reply(bot, message, ("✅ " if ok else "🚫 ") + msg, parse_mode="Markdown")
