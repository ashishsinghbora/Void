"""
tests/test_telegram_rbac.py - Tests for Issue #4 (Telegram Role-Based Access Control).
"""

import sqlite3
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from telegram.bot_controller import AuthenticatedTelegramController
from telegram.database.db_manager import BotDatabaseManager
from telegram.database.models import UserRole
from telegram.handlers.callback_handlers import register_callback_handlers
from telegram.handlers.shell_handlers import register_shell_handlers
from telegram.middleware.auth import ACCESS_DENIED_MESSAGE, AuthenticationMiddleware, PERMISSION_MATRIX


def _setup_auth(tmp_path):
    db = BotDatabaseManager(db_path=str(tmp_path / "rbac.db"))
    auth = AuthenticationMiddleware(db=db, owner_ids={1}, admin_ids={2})
    auth.authenticate_user(1, username="owner")
    auth.authenticate_user(2, username="admin")
    db.get_or_create_user(3, username="operator", default_role=UserRole.OPERATOR)
    db.get_or_create_user(4, username="viewer", default_role=UserRole.VIEWER)
    return db, auth


def test_permission_matrix_across_all_roles(tmp_path):
    _, auth = _setup_auth(tmp_path)

    # All roles can view status/logs
    for uid in (1, 2, 3, 4):
        assert auth.has_permission(uid, "status.read") is True
        assert auth.has_permission(uid, "logs.read") is True

    # Unknown user denied everything
    assert auth.has_permission(999, "status.read") is False
    assert auth.has_permission(999, "shell.execute") is False

    # Viewer cannot execute shell, manage users, or shutdown
    assert auth.has_permission(4, "shell.execute") is False
    assert auth.has_permission(4, "device.control") is False
    assert auth.has_permission(4, "users.manage") is False
    assert auth.has_permission(4, "credentials.manage") is False

    # Operator can execute shell & control device, not manage users/security/creds
    assert auth.has_permission(3, "shell.execute") is True
    assert auth.has_permission(3, "device.control") is True
    assert auth.has_permission(3, "users.manage") is False
    assert auth.has_permission(3, "security.configure") is False
    assert auth.has_permission(3, "daemon.shutdown") is False
    assert auth.has_permission(3, "credentials.manage") is False

    # Admin can manage users/security/shutdown, NOT credentials
    assert auth.has_permission(2, "users.manage") is True
    assert auth.has_permission(2, "security.configure") is True
    assert auth.has_permission(2, "daemon.shutdown") is True
    assert auth.has_permission(2, "credentials.manage") is False

    # Owner has every defined capability
    for cap in PERMISSION_MATRIX:
        assert auth.has_permission(1, cap) is True


def test_fail_closed_without_owner_config(tmp_path):
    db = BotDatabaseManager(db_path=str(tmp_path / "no_owner.db"))
    auth = AuthenticationMiddleware(db=db, owner_ids=set(), admin_ids=set())
    assert auth.has_owner_configured is False
    assert auth.has_permission(1, "status.read") is False

    ctrl = AuthenticatedTelegramController(token="123456:MOCK_TOKEN", admin_ids=set(), owner_ids=set())
    assert ctrl._is_authorized(1, capability="status.read") is False


def test_privilege_escalation_blocked_and_role_changes_audited(tmp_path):
    db, auth = _setup_auth(tmp_path)

    # Viewer cannot promote self or others
    ok, msg = auth.set_user_role(4, 4, UserRole.OWNER)
    assert ok is False and msg == ACCESS_DENIED_MESSAGE

    # Operator cannot promote self
    ok, msg = auth.set_user_role(3, 3, UserRole.ADMIN)
    assert ok is False and msg == ACCESS_DENIED_MESSAGE

    # Admin cannot promote self or others to ADMIN/OWNER or demote OWNER
    ok, _ = auth.set_user_role(2, 2, UserRole.OWNER)
    assert ok is False
    ok, _ = auth.set_user_role(2, 4, UserRole.ADMIN)
    assert ok is False
    ok, _ = auth.set_user_role(2, 1, UserRole.VIEWER)
    assert ok is False

    # Admin CAN promote viewer -> operator (audited)
    ok, _ = auth.set_user_role(2, 4, UserRole.OPERATOR, reason="promoted_by_admin")
    assert ok is True
    assert auth.get_role(4) == UserRole.OPERATOR

    # Owner CAN promote user -> ADMIN (audited)
    ok, _ = auth.set_user_role(1, 3, UserRole.ADMIN, reason="promoted_by_owner")
    assert ok is True
    assert auth.get_role(3) == UserRole.ADMIN

    audit = db.get_role_audit_log(limit=10)
    assert len(audit) >= 2
    assert any(a["actor_id"] == 2 and a["target_id"] == 4 and a["new_role"] == "OPERATOR" for a in audit)
    assert any(a["actor_id"] == 1 and a["target_id"] == 3 and a["new_role"] == "ADMIN" for a in audit)


def test_legacy_user_role_migrated_to_viewer(tmp_path):
    db_file = str(tmp_path / "legacy_role.db")
    conn = sqlite3.connect(db_file)
    conn.execute(
        """
        CREATE TABLE users (
            telegram_id INTEGER PRIMARY KEY,
            username TEXT,
            first_name TEXT,
            tier TEXT NOT NULL DEFAULT 'FREE',
            role TEXT NOT NULL DEFAULT 'USER',
            created_at REAL NOT NULL,
            last_active_at REAL NOT NULL
        )
        """
    )
    now = time.time()
    conn.execute("INSERT INTO users VALUES (77, 'legacy', 'Legacy', 'FREE', 'USER', ?, ?)", (now, now))
    conn.commit()
    conn.close()

    db = BotDatabaseManager(db_path=db_file)
    user = db.get_user(77)
    assert user is not None
    assert user.role == UserRole.VIEWER


def test_handlers_enforce_rbac_and_generic_denial(tmp_path):
    db, auth = _setup_auth(tmp_path)
    ctrl = MagicMock()
    ctrl._auth = auth
    ctrl._is_authorized.side_effect = lambda uid, capability="status.read": auth.has_permission(uid, capability)

    msg_handlers = {}
    cb_handlers = []

    class FakeBot:
        def message_handler(self, commands=None, **_kwargs):
            def dec(fn):
                for c in commands or []:
                    msg_handlers[c] = fn
                return fn
            return dec

        def callback_query_handler(self, func=None, **_kwargs):
            def dec(fn):
                cb_handlers.append((func, fn))
                return fn
            return dec

        reply_to = MagicMock()
        answer_callback_query = MagicMock()
        edit_message_text = MagicMock()
        send_message = MagicMock()

    bot = FakeBot()
    register_shell_handlers(bot, ctrl)
    register_callback_handlers(bot, ctrl)

    # Viewer denied /sh with generic message
    msg_handlers["sh"](SimpleNamespace(
        text="/sh uname",
        from_user=SimpleNamespace(id=4),
        chat=SimpleNamespace(id=400),
    ))
    assert bot.reply_to.call_args[0][1] == "Access denied."

    # Operator denied sh_emergency_halt callback
    call_halt = SimpleNamespace(
        id="cb1",
        data="sh_emergency_halt",
        from_user=SimpleNamespace(id=3),
        message=SimpleNamespace(chat=SimpleNamespace(id=300), message_id=1),
    )
    for pred, fn in cb_handlers:
        if pred(call_halt):
            fn(call_halt)
            break
    assert bot.answer_callback_query.call_args[0][1] == "Access denied."
