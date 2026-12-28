"""
tests/test_command_confirmation.py - Tests for Issue #3 (destructive command confirmation).
"""

import sys
import time
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from core.command_executor import SecureCommandExecutor
from security.confirmation import (
    ConfirmationManager,
    ConfirmationPolicy,
    ConfirmationRequiredError,
    ConfirmationRule,
    global_confirmation_manager,
)
from telegram.handlers.shell_handlers import register_shell_handlers


@pytest.mark.parametrize(
    "argv",
    [
        ["rm", "-rf", "/tmp/something"],
        ["rm", "-r", "dir"],
        ["rm", "--force", "file"],
        ["rm", "/"],
        ["mkfs.ext4", "/dev/sda1"],
        ["dd", "if=/dev/zero", "of=/dev/sda"],
        ["chmod", "-R", "777", "/tmp/x"],
        ["pkg", "uninstall", "openssh"],
        ["kill", "-9", "1234"],
        ["find", ".", "-delete"],
        ["reboot"],
        ["python3", "-c", "print('arbitrary code')"],
        ["bash", "script.sh"],
        ["env", "rm", "file"],
    ],
)
def test_dangerous_and_interpreter_commands_detected(argv):
    policy = ConfirmationPolicy()
    verdict = policy.evaluate(argv)
    assert verdict is not None, f"Expected confirmation requirement for {argv}"


def test_normal_commands_do_not_require_confirmation():
    policy = ConfirmationPolicy()
    for argv in (["echo", "hello"], ["uname", "-a"], ["ls", "-la"], ["uptime"]):
        assert policy.evaluate(argv) is None

    res = SecureCommandExecutor.run_bounded(
        ["echo", "NO_CONFIRM_NEEDED"],
        require_confirmation=True,
        confirmation_user_id=1,
        confirmation_session_id="s1",
    )
    assert res["returncode"] == 0
    assert res["stdout"] == "NO_CONFIRM_NEEDED"


def test_token_binding_single_use_expiry_and_tamper_protection():
    mgr = ConfirmationManager(policy=ConfirmationPolicy(token_ttl_seconds=0.2))
    argv = ["rm", "-rf", "/tmp/demo"]

    with pytest.raises(ConfirmationRequiredError) as exc_info:
        SecureCommandExecutor.run_bounded(
            argv,
            require_confirmation=True,
            confirmation_user_id=10,
            confirmation_session_id="sess_a",
            confirmation_manager=mgr,
        )
    token = exc_info.value.token

    # Wrong user rejected
    assert mgr.consume(token, user_id=20, session_id="sess_a", argv=argv) is None
    # Wrong session rejected
    assert mgr.consume(token, user_id=10, session_id="sess_b", argv=argv) is None
    # Modified command rejected
    assert mgr.consume(token, user_id=10, session_id="sess_a", argv=["rm", "-rf", "/"]) is None

    # Valid consumption succeeds once
    approved = mgr.consume(token, user_id=10, session_id="sess_a", argv=argv)
    assert approved == argv
    # Reuse rejected
    assert mgr.consume(token, user_id=10, session_id="sess_a", argv=argv) is None

    # Expiry rejected
    with pytest.raises(ConfirmationRequiredError) as exc2:
        mgr.enforce(argv, user_id=10, session_id="sess_a")
    time.sleep(0.25)
    assert mgr.consume(exc2.value.token, user_id=10, session_id="sess_a", argv=argv) is None


def test_executor_enforces_confirmation_token_server_side():
    mgr = ConfirmationManager(policy=ConfirmationPolicy(token_ttl_seconds=30.0))
    cmd = [sys.executable, "-c", "print('APPROVED_PY')"]

    with pytest.raises(ConfirmationRequiredError) as exc_info:
        SecureCommandExecutor.run_bounded(
            cmd,
            require_confirmation=True,
            confirmation_user_id=1,
            confirmation_session_id="s1",
            confirmation_manager=mgr,
        )
    token = exc_info.value.token

    # Approved run succeeds
    res = SecureCommandExecutor.run_bounded(
        cmd,
        require_confirmation=True,
        confirmation_user_id=1,
        confirmation_session_id="s1",
        confirmation_token=token,
        confirmation_manager=mgr,
    )
    assert res["stdout"] == "APPROVED_PY"

    # Reusing the same token is rejected server-side
    with pytest.raises(PermissionError):
        SecureCommandExecutor.run_bounded(
            cmd,
            require_confirmation=True,
            confirmation_user_id=1,
            confirmation_session_id="s1",
            confirmation_token=token,
            confirmation_manager=mgr,
        )


def test_custom_configurable_rule():
    rule = ConfirmationRule(
        name="block_custom_tool",
        reason="Custom dangerous operation.",
        matcher=lambda argv: argv[0] == "dangerous-cli",
    )
    policy = ConfirmationPolicy(rules=[rule], confirm_interpreters=False)
    assert policy.evaluate(["dangerous-cli", "--wipe"]) is not None
    assert policy.evaluate(["python3", "-c", "print(1)"]) is None


def test_telegram_confirmation_flow_and_other_user_bypass_blocked():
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

        reply_to = MagicMock(return_value=SimpleNamespace(message_id=10))
        edit_message_text = MagicMock()
        answer_callback_query = MagicMock()
        send_message = MagicMock()

    bot = FakeBot()
    ctrl = MagicMock()
    ctrl._is_authorized.return_value = True
    register_shell_handlers(bot, ctrl)

    # Trigger dangerous command requiring confirmation
    msg_handlers["sh"](SimpleNamespace(
        text="/sh rm -rf /tmp/nonexistent_void_test_dir",
        from_user=SimpleNamespace(id=101),
        chat=SimpleNamespace(id=501),
    ))
    markup = bot.edit_message_text.call_args.kwargs.get("reply_markup")
    confirm_data = markup.keyboard[0][0].callback_data
    assert confirm_data.startswith("sh_confirm:")

    # Another Telegram user tries to approve it -> rejected!
    hijack_call = SimpleNamespace(
        id="c1",
        data=confirm_data,
        from_user=SimpleNamespace(id=999),
        message=SimpleNamespace(chat=SimpleNamespace(id=501), message_id=10),
    )
    cb_handlers[0][1](hijack_call)
    assert "unauthorized" in bot.answer_callback_query.call_args[0][1].lower()

    # Original user cancels cleanly
    cancel_data = confirm_data.replace("sh_confirm:", "sh_cancel:")
    cancel_call = SimpleNamespace(
        id="c2",
        data=cancel_data,
        from_user=SimpleNamespace(id=101),
        message=SimpleNamespace(chat=SimpleNamespace(id=501), message_id=10),
    )
    cb_handlers[0][1](cancel_call)
    assert "Cancelled" in bot.answer_callback_query.call_args[0][1]
