"""
tests/test_session_management.py - Tests for Issue #6 (persistent sessions & revocation).
"""

import time
from types import SimpleNamespace
from unittest.mock import MagicMock

from telegram.database.db_manager import BotDatabaseManager
from telegram.database.models import UserRole
from telegram.handlers.session_handlers import register_session_handlers
from telegram.middleware.auth import AuthenticationMiddleware
from telegram.services.session_service import SessionService


def _setup_sessions(tmp_path):
    db = BotDatabaseManager(db_path=str(tmp_path / "sessions.db"))
    auth = AuthenticationMiddleware(db=db, owner_ids={1}, admin_ids={2})
    auth.authenticate_user(1, username="owner")
    auth.authenticate_user(2, username="admin")
    db.get_or_create_user(3, username="operator", default_role=UserRole.OPERATOR)
    svc = SessionService(db=db, auth=auth, ttl_seconds=600)
    return db, auth, svc


def test_session_lifecycle_list_revoke_and_cleanup(tmp_path):
    db, _, svc = _setup_sessions(tmp_path)
    s1 = svc.create_session(3, client_label="phone-a")
    s2 = svc.create_session(3, client_label="phone-b")
    expired = svc.create_session(3, client_label="old", ttl_seconds=-10)

    assert svc.is_session_valid(s1.session_id) is True
    assert svc.is_session_valid(expired.session_id) is False

    ok, active, _ = svc.list_sessions(3)
    assert ok is True
    ids = {s.session_id for s in active}
    assert ids == {s1.session_id, s2.session_id}

    # Expired record cleaned up
    assert db.get_session(expired.session_id) is None

    # Revoke single session immediately invalidates it
    ok, _ = svc.revoke_session(3, s1.session_id, reason="lost_device")
    assert ok is True
    assert svc.is_session_valid(s1.session_id) is False
    assert svc.touch(s1.session_id) is False
    assert svc.is_session_valid(s2.session_id) is True

    # Audit record persisted
    audit = db.get_session_audit_log()
    assert any(a["session_id"] == s1.session_id and a["action"] == "REVOKE" for a in audit)


def test_owner_sessions_protected_from_admin_revocation(tmp_path):
    db, _, svc = _setup_sessions(tmp_path)
    owner_sess = svc.create_session(1, client_label="owner-phone")
    admin_sess = svc.create_session(2, client_label="admin-phone")
    op_sess = svc.create_session(3, client_label="op-phone")

    # Admin cannot revoke owner session
    ok, _ = svc.revoke_session(2, owner_sess.session_id)
    assert ok is False
    assert svc.is_session_valid(owner_sess.session_id) is True

    # Operator cannot revoke admin session
    ok, _ = svc.revoke_session(3, admin_sess.session_id)
    assert ok is False

    # Admin revoke_all(all_users=True) skips owner sessions
    ok, count, _ = svc.revoke_all_sessions(2, all_users=True)
    assert ok is True
    assert count == 2
    assert svc.is_session_valid(owner_sess.session_id) is True
    assert svc.is_session_valid(admin_sess.session_id) is False
    assert svc.is_session_valid(op_sess.session_id) is False

    # Owner CAN revoke all including own
    ok, count, _ = svc.revoke_all_sessions(1, all_users=True)
    assert ok is True
    assert count == 1
    assert svc.is_session_valid(owner_sess.session_id) is False


def test_telegram_session_commands(tmp_path):
    _, auth, svc = _setup_sessions(tmp_path)
    s1 = svc.create_session(1, client_label="termux-main")
    s2 = svc.create_session(1, client_label="tablet")

    ctrl = MagicMock()
    ctrl._sessions = svc
    ctrl._auth = auth
    ctrl._is_authorized.side_effect = lambda uid, capability="status.read": auth.has_permission(uid, capability)

    handlers = {}

    class FakeBot:
        def message_handler(self, commands=None, **_kwargs):
            def dec(fn):
                for c in commands or []:
                    handlers[c] = fn
                return fn
            return dec

        send_message = MagicMock()

    bot = FakeBot()
    register_session_handlers(bot, ctrl)

    handlers["sessions"](SimpleNamespace(text="/sessions", from_user=SimpleNamespace(id=1), chat=SimpleNamespace(id=1), message_id=1))
    listed = bot.send_message.call_args[0][1]
    assert s1.session_id in listed and s2.session_id in listed

    handlers["revoke_session"](SimpleNamespace(text=f"/revoke_session {s1.session_id}", from_user=SimpleNamespace(id=1), chat=SimpleNamespace(id=1), message_id=2))
    assert svc.is_session_valid(s1.session_id) is False
    assert svc.is_session_valid(s2.session_id) is True

    handlers["revoke_all_sessions"](SimpleNamespace(text="/revoke_all_sessions", from_user=SimpleNamespace(id=1), chat=SimpleNamespace(id=1), message_id=3))
    assert svc.is_session_valid(s2.session_id) is False
