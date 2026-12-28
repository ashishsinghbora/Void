"""
tests/test_telegram_auth_regressions.py - Comprehensive Telegram Auth Regression Suite (Issue #7).

Runs completely offline with mocked Telegram APIs and zero real credentials.
Covers owner/admin/operator/viewer RBAC, unknown & invalid user IDs, missing owner config,
expired & revoked sessions, multi-session & concurrent operations, unauthorized commands
and callbacks, role changes, privilege escalation, and session revocation bypasses.
"""

import threading
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from telegram.bot_controller import AuthenticatedTelegramController
from telegram.database.db_manager import BotDatabaseManager
from telegram.database.models import UserRole
from telegram.handlers import register_all_handlers
from telegram.middleware.auth import ACCESS_DENIED_MESSAGE, AuthenticationMiddleware, PERMISSION_MATRIX
from telegram.services.session_service import SessionService


class MockTelegramBot:
    """Lightweight in-memory mock matching the subset of pyTelegramBotAPI used by handlers."""

    def __init__(self):
        self.command_handlers = {}
        self.callback_handlers = []
        self.replies = []
        self.answers = []
        self.edits = []
        self.sent = []

    def message_handler(self, commands=None, func=None, content_types=None):
        def decorator(fn):
            if commands:
                for cmd in commands:
                    self.command_handlers[cmd] = fn
            return fn
        return decorator

    def callback_query_handler(self, func=None):
        def decorator(fn):
            self.callback_handlers.append((func or (lambda _c: True), fn))
            return fn
        return decorator

    def pre_checkout_query_handler(self, func=None):
        return lambda fn: fn

    def reply_to(self, message, text, **_kwargs):
        self.replies.append((message.from_user.id, text))
        return SimpleNamespace(message_id=len(self.replies))

    def send_message(self, chat_id, text, **_kwargs):
        self.sent.append((chat_id, text))
        return SimpleNamespace(message_id=len(self.sent))

    def edit_message_text(self, text, chat_id, message_id, **_kwargs):
        self.edits.append((chat_id, message_id, text))
        return SimpleNamespace(message_id=message_id)

    def answer_callback_query(self, call_id, text="", show_alert=False):
        self.answers.append((call_id, text, show_alert))

    def dispatch_command(self, cmd: str, user_id: int, text: str, chat_id: int = 999):
        fn = self.command_handlers[cmd]
        msg = SimpleNamespace(
            text=text,
            from_user=SimpleNamespace(id=user_id, username=f"u{user_id}", first_name=f"User{user_id}"),
            chat=SimpleNamespace(id=chat_id, type="private", title=""),
            message_id=1,
        )
        fn(msg)

    def dispatch_callback(self, data: str, user_id: int, chat_id: int = 999):
        call = SimpleNamespace(
            id=f"cb_{data}_{user_id}",
            data=data,
            from_user=SimpleNamespace(id=user_id),
            message=SimpleNamespace(chat=SimpleNamespace(id=chat_id), message_id=42),
        )
        for pred, fn in self.callback_handlers:
            if pred(call):
                fn(call)
                return


@pytest.fixture
def auth_env(tmp_path):
    db = BotDatabaseManager(db_path=str(tmp_path / "auth_reg.db"))
    auth = AuthenticationMiddleware(db=db, owner_ids={10}, admin_ids={20})
    auth.authenticate_user(10, username="owner")
    auth.authenticate_user(20, username="admin")
    db.get_or_create_user(30, username="operator", default_role=UserRole.OPERATOR)
    db.get_or_create_user(40, username="viewer", default_role=UserRole.VIEWER)
    sessions = SessionService(db=db, auth=auth, ttl_seconds=300)

    bot = MockTelegramBot()
    ctrl = MagicMock()
    ctrl._auth = auth
    ctrl._sessions = sessions
    ctrl._admin_ids = {20}
    ctrl._owner_ids = {10}
    ctrl._is_authorized.side_effect = lambda uid, capability="status.read": auth.has_permission(uid, capability)
    ctrl.get_main_keyboard.return_value = None
    ctrl.get_plugins_keyboard.return_value = None
    ctrl.get_security_keyboard.return_value = None
    register_all_handlers(bot, ctrl)
    return db, auth, sessions, bot, ctrl


def test_valid_owner_and_admin_boundaries(auth_env):
    _, auth, _, _, _ = auth_env
    for cap in PERMISSION_MATRIX:
        assert auth.has_permission(10, cap) is True
    assert auth.has_permission(20, "users.manage") is True
    assert auth.has_permission(20, "security.configure") is True
    assert auth.has_permission(20, "daemon.shutdown") is True
    assert auth.has_permission(20, "credentials.manage") is False
    assert auth.has_permission(20, "sessions.manage_all") is False


def test_operator_and_viewer_restrictions(auth_env):
    _, auth, _, _, _ = auth_env
    assert auth.has_permission(30, "shell.execute") is True
    assert auth.has_permission(30, "script.execute") is True
    assert auth.has_permission(30, "device.control") is True
    assert auth.has_permission(30, "users.manage") is False
    assert auth.has_permission(30, "credentials.manage") is False
    assert auth.has_permission(30, "daemon.shutdown") is False

    assert auth.has_permission(40, "status.read") is True
    assert auth.has_permission(40, "logs.read") is True
    assert auth.has_permission(40, "shell.execute") is False
    assert auth.has_permission(40, "device.control") is False
    assert auth.has_permission(40, "vault.write") is False


@pytest.mark.parametrize("bad_uid", [999999, 0, -1, -100, "10", None, True, False])
def test_unknown_and_invalid_user_ids_denied(auth_env, bad_uid):
    _, auth, _, _, _ = auth_env
    assert auth.get_role(bad_uid) is None
    assert auth.has_permission(bad_uid, "status.read") is False
    assert auth.has_permission(bad_uid, "shell.execute") is False


def test_missing_owner_configuration_fails_closed(tmp_path):
    db = BotDatabaseManager(db_path=str(tmp_path / "empty_cfg.db"))
    auth = AuthenticationMiddleware(db=db, owner_ids=set(), admin_ids=set())
    with patch.dict("os.environ", {"VOID_ALLOW_AUTO_ADMIN": "1"}, clear=False):
        ctrl = AuthenticatedTelegramController(token="123456:DUMMY_TEST_TOKEN", admin_ids=set(), owner_ids=set())
        assert auth.has_permission(10, "status.read") is False
        assert ctrl._is_authorized(10, capability="status.read") is False


@pytest.mark.parametrize(
    "cmd,text,denied_uid",
    [
        ("sh", "/sh uname", 40),
        ("sh", "/sh uname", 999),
        ("run_script", "/run_script test.py", 40),
        ("settings", "/settings", 30),
        ("settings", "/settings", 40),
        ("set_role", "/set_role 40 ADMIN", 30),
        ("set_role", "/set_role 40 ADMIN", 40),
        ("ssh", "/ssh setpass NewPass123", 20),
        ("ssh", "/ssh setpass NewPass123", 30),
        ("ssh", "/ssh start", 30),
        ("download", "/download qwen-0.5b", 30),
        ("set_vault", "/set_vault -10012345", 30),
    ],
)
def test_unauthorized_commands_return_generic_denial(auth_env, cmd, text, denied_uid):
    _, _, _, bot, _ = auth_env
    bot.dispatch_command(cmd, denied_uid, text)
    assert bot.replies or bot.sent
    last_text = bot.replies[-1][1] if bot.replies else bot.sent[-1][1]
    assert last_text == ACCESS_DENIED_MESSAGE


@pytest.mark.parametrize(
    "callback_data,denied_uid",
    [
        ("sh_emergency_halt", 30),
        ("sh_emergency_halt", 40),
        ("sh_clear_buf", 30),
        ("sh_custom", 40),
        ("setting_toggle:sec", 30),
        ("plugin_install:crypto_tracker", 30),
        ("cb_torch", 40),
        ("vault_purge", 30),
        ("debug_toggle", 30),
    ],
)
def test_unauthorized_callbacks_denied(auth_env, callback_data, denied_uid):
    _, _, _, bot, _ = auth_env
    bot.dispatch_callback(callback_data, denied_uid)
    assert bot.answers
    assert bot.answers[-1][1] == ACCESS_DENIED_MESSAGE
    assert bot.answers[-1][2] is True


def test_role_change_and_privilege_escalation_blocked(auth_env):
    db, auth, _, _, _ = auth_env
    # Self-elevation blocked for viewer, operator, and admin
    assert auth.set_user_role(40, 40, UserRole.ADMIN)[0] is False
    assert auth.set_user_role(30, 30, UserRole.ADMIN)[0] is False
    assert auth.set_user_role(20, 20, UserRole.OWNER)[0] is False
    # Admin cannot grant ADMIN/OWNER or demote OWNER
    assert auth.set_user_role(20, 40, UserRole.ADMIN)[0] is False
    assert auth.set_user_role(20, 40, UserRole.OWNER)[0] is False
    assert auth.set_user_role(20, 10, UserRole.VIEWER)[0] is False
    # Owner can promote and audit is recorded
    ok, _ = auth.set_user_role(10, 40, UserRole.OPERATOR, reason="regression_test")
    assert ok is True
    assert auth.get_role(40) == UserRole.OPERATOR
    assert any(r["target_id"] == 40 and r["new_role"] == "OPERATOR" for r in db.get_role_audit_log())


def test_expired_revoked_and_multiple_sessions(auth_env):
    _, _, sessions, _, _ = auth_env
    s_owner_1 = sessions.create_session(10, client_label="phone")
    s_owner_2 = sessions.create_session(10, client_label="laptop")
    s_exp = sessions.create_session(10, client_label="expired", ttl_seconds=-5)
    s_admin = sessions.create_session(20, client_label="admin-tab")

    assert sessions.is_session_valid(s_exp.session_id) is False
    assert sessions.is_session_valid(s_owner_1.session_id) is True
    assert sessions.is_session_valid(s_owner_2.session_id) is True

    # Admin cannot revoke owner session
    assert sessions.revoke_session(20, s_owner_1.session_id)[0] is False
    assert sessions.is_session_valid(s_owner_1.session_id) is True

    # Owner revokes one session; other stays active
    assert sessions.revoke_session(10, s_owner_1.session_id)[0] is True
    assert sessions.is_session_valid(s_owner_1.session_id) is False
    assert sessions.is_session_valid(s_owner_2.session_id) is True

    # Admin revoke_all cannot touch owner's remaining session
    ok, _, _ = sessions.revoke_all_sessions(20, all_users=True)
    assert ok is True
    assert sessions.is_session_valid(s_admin.session_id) is False
    assert sessions.is_session_valid(s_owner_2.session_id) is True


def test_concurrent_auth_and_session_operations(auth_env):
    _, auth, sessions, _, _ = auth_env
    errors = []

    def worker(idx: int):
        try:
            sess = sessions.create_session(30, client_label=f"worker-{idx}")
            assert sessions.is_session_valid(sess.session_id) is True
            assert auth.has_permission(30, "shell.execute") is True
            assert auth.has_permission(30, "credentials.manage") is False
            assert sessions.touch(sess.session_id) is True
            assert sessions.revoke_session(30, sess.session_id)[0] is True
            assert sessions.is_session_valid(sess.session_id) is False
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
