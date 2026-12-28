"""
tests/test_command_execution_security.py - Security & boundary tests for Issues #1 and #2.

Validates centralized shell-free execution, injection defenses, real-time bounded
output streaming, timeout termination, POSIX process-group cleanup, environment
sanitization, working-directory restrictions, secret-redacted audit logging,
Telegram /sh dispatch, and agent execute_bash tool routing.
"""

import logging
import os
import sys
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from core.command_executor import SecureCommandExecutor
from modules.terminal_service import TerminalService
from security.sanitizer import SecurityValidationError
from telegram.handlers.shell_handlers import register_shell_handlers
from tools.registry import global_tool_registry


# ---------------------------------------------------------------------------
# Issue #1: Injection defenses & strict arg-vector parsing
# ---------------------------------------------------------------------------


def test_parse_valid_commands():
    assert SecureCommandExecutor.parse_command_string("echo hello world") == ["echo", "hello", "world"]
    assert SecureCommandExecutor.parse_command_string("echo 'a; b | c'") == ["echo", "a; b | c"]
    assert SecureCommandExecutor.parse_command_string('echo "hello world"') == ["echo", "hello world"]


@pytest.mark.parametrize(
    "payload",
    [
        "echo hi; id",
        "echo hi && whoami",
        "echo hi || id",
        "ls | grep py",
        "echo hi > /tmp/pwn",
        "echo hi >> /tmp/pwn",
        "cat < /etc/passwd",
        "sleep 1 &",
        "echo $(id)",
        'echo "$(id)"',
        "echo `id`",
        'echo "`id`"',
        "echo hi\nid",
        "echo hi\rid",
        "echo 'unterminated",
        'echo "unterminated',
        "echo hi\x00id",
        "",
        "   ",
    ],
)
def test_parse_rejects_injection_and_malformed_inputs(payload):
    with pytest.raises(SecurityValidationError):
        SecureCommandExecutor.parse_command_string(payload)


def test_single_quoted_command_substitution_is_never_executed():
    res = SecureCommandExecutor.run_command_string("echo '$(echo PWNED)'")
    assert res["returncode"] == 0
    assert res["stdout"] == "$(echo PWNED)"


def test_terminal_service_never_uses_bash_c():
    svc = TerminalService()
    for bad in ("echo hi; echo pwn", "echo $(id)", "ls | cat", "echo ok\necho bad"):
        res = svc.execute_bash(bad)
        assert res["success"] is False
        assert "security validation" in res["error"].lower()


def test_terminal_service_valid_command_and_missing_executable():
    svc = TerminalService()
    ok = svc.execute_bash([sys.executable, "-c", "print('OK_EXEC')"])
    assert ok["success"] is True
    assert ok["returncode"] == 0
    assert ok["stdout"] == "OK_EXEC"

    missing = svc.execute_bash(["__void_nonexistent_binary_xyz__"])
    assert missing["success"] is False
    assert missing["returncode"] == 127


# ---------------------------------------------------------------------------
# Issue #2: Bounded streaming, timeouts, child cleanup, env & cwd controls
# ---------------------------------------------------------------------------


def test_run_bounded_normal_and_nonzero():
    ok = SecureCommandExecutor.run_bounded([sys.executable, "-c", "print('hello')"], timeout=5)
    assert ok["returncode"] == 0
    assert ok["stdout"] == "hello"
    assert ok["timed_out"] is False
    assert ok["truncated"] is False

    nz = SecureCommandExecutor.run_bounded(
        [sys.executable, "-c", "import sys; sys.stderr.write('boom\\n'); sys.exit(42)"],
        timeout=5,
    )
    assert nz["returncode"] == 42
    assert nz["stderr"] == "boom"


def test_run_bounded_timeout_kills_infinite_process():
    start = time.monotonic()
    res = SecureCommandExecutor.run_bounded(
        [sys.executable, "-c", "import time\nwhile True: time.sleep(0.1)"],
        timeout=1,
    )
    elapsed = time.monotonic() - start
    assert res["timed_out"] is True
    assert res["returncode"] == -1
    assert elapsed < 4.0


def test_run_bounded_timeout_cleans_up_child_process(tmp_path):
    pid_file = tmp_path / "child.pid"
    script = (
        "import subprocess, sys, time\n"
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(60)\n"
    )
    res = SecureCommandExecutor.run_bounded([sys.executable, "-c", script], timeout=1)
    assert res["timed_out"] is True
    assert pid_file.exists()
    child_pid = int(pid_file.read_text().strip())

    # Allow kernel brief window to reap killed process group member
    alive = True
    for _ in range(20):
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            alive = False
            break
        time.sleep(0.1)
    assert alive is False, f"Orphaned child process {child_pid} survived timeout cleanup!"


def test_run_bounded_caps_excessive_stdout_and_stderr():
    limit = 4096
    out_res = SecureCommandExecutor.run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.write('A' * 200000)"],
        timeout=10,
        max_output_bytes=limit,
    )
    assert out_res["returncode"] == 0
    assert out_res["stdout_truncated"] is True
    assert out_res["truncated"] is True
    assert len(out_res["stdout"].encode("utf-8")) <= limit

    err_res = SecureCommandExecutor.run_bounded(
        [sys.executable, "-c", "import sys; sys.stderr.write('E' * 200000)"],
        timeout=10,
        max_output_bytes=limit,
    )
    assert err_res["returncode"] == 0
    assert err_res["stderr_truncated"] is True
    assert err_res["truncated"] is True
    assert len(err_res["stderr"].encode("utf-8")) <= limit


def test_run_bounded_sanitizes_env_and_enforces_cwd(tmp_path):
    allowed = tmp_path / "allowed"
    denied = tmp_path / "denied"
    allowed.mkdir()
    denied.mkdir()

    with patch.dict(
        os.environ,
        {"TELEGRAM_TOKEN": "123456:SECRET_SHOULD_NOT_LEAK_XYZ", "MY_API_KEY": "sk-secret-999"},
        clear=False,
    ):
        res = SecureCommandExecutor.run_bounded(
            [
                sys.executable,
                "-c",
                "import os; print(os.environ.get('TELEGRAM_TOKEN','MISSING'), os.environ.get('MY_API_KEY','MISSING'))",
            ],
            timeout=5,
            cwd=str(allowed),
            allowed_cwds=[str(allowed)],
        )
        assert res["stdout"] == "MISSING MISSING"

    with pytest.raises(SecurityValidationError):
        SecureCommandExecutor.run_bounded(
            [sys.executable, "-c", "print('x')"],
            cwd=str(denied),
            allowed_cwds=[str(allowed)],
        )


def test_audit_log_redacts_secrets(caplog):
    fake_tok = "123456789:ABCDEFGHijklmnopQRSTUVWxyz"
    with caplog.at_level(logging.INFO, logger="VoidAdvancedCore.Executor"):
        SecureCommandExecutor.run_bounded(
            [sys.executable, "-c", f"x = '{fake_tok}'; print('done')"],
            timeout=5,
            source="test_audit",
        )
    logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "cmd_audit=" in logs
    assert fake_tok not in logs
    assert "[REDACTED]" in logs


def test_telegram_sh_handler_blocks_injection_and_runs_valid_cmd():
    handlers = {}

    class FakeBot:
        def message_handler(self, commands=None, **_kwargs):
            def decorator(fn):
                for c in commands or []:
                    handlers[c] = fn
                return fn
            return decorator

        def callback_query_handler(self, **_kwargs):
            return lambda fn: fn

        reply_to = MagicMock(return_value=SimpleNamespace(message_id=99))
        edit_message_text = MagicMock()
        send_message = MagicMock()

    bot = FakeBot()
    controller = MagicMock()
    controller._is_authorized.return_value = True
    register_shell_handlers(bot, controller)

    msg = SimpleNamespace(
        text="/sh echo injected; id",
        from_user=SimpleNamespace(id=101),
        chat=SimpleNamespace(id=202),
    )
    handlers["sh"](msg)
    edited_text = bot.edit_message_text.call_args[0][0]
    assert "Rejected" in edited_text

    bot.edit_message_text.reset_mock()
    ok_msg = SimpleNamespace(
        text="/sh echo SAFE_TG_OK",
        from_user=SimpleNamespace(id=101),
        chat=SimpleNamespace(id=202),
    )
    handlers["sh"](ok_msg)
    ok_text = bot.edit_message_text.call_args[0][0]
    assert "SAFE_TG_OK" in ok_text


def test_agent_execute_bash_tool_uses_centralized_policy():
    blocked = global_tool_registry.execute("execute_bash", command="echo ok && id")
    assert blocked.success is False
    assert "security validation" in (blocked.error or "").lower()

    allowed = global_tool_registry.execute("execute_bash", command="echo TOOL_SAFE_OK")
    assert allowed.success is True
    assert "TOOL_SAFE_OK" in str(allowed.output)
