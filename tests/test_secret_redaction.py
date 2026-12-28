"""
tests/test_secret_redaction.py - Regression tests for Issue #5 (centralized secret redaction).
"""

import logging
from unittest.mock import MagicMock

import pytest

from security.redaction import (
    SecretRedactionFilter,
    SecretRedactionFormatter,
    format_safe_exception,
    install_global_redaction_filter,
    redact_obj,
)
from security.sanitizer import InputSanitizer, REDACTED_PLACEHOLDER
from storage.repository import ExecutionLogRepository
from storage.sqlite_db import SQLiteDatabase
from telegram.utils.safe_telegram import safe_edit_message_text, safe_send_message


@pytest.mark.parametrize(
    "raw,secret_substring",
    [
        ("Bot URL https://api.telegram.org/bot123456789:ABCDEFghijklmnopQRSTuvwxyz/getMe", "ABCDEFghijklmnopQRSTuvwxyz"),
        ("password=SuperSecretPassword99", "SuperSecretPassword99"),
        ("passwd: MyPassValue!123", "MyPassValue!123"),
        ('{"api_key": "sk-proj-1234567890abcdef"}', "sk-proj-1234567890abcdef"),
        ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig", "eyJhbGciOiJIUzI1NiJ9.payload.sig"),
        ("Authorization: Basic dXNlcjpwYXNzMTIz", "dXNlcjpwYXNzMTIz"),
        ("https://admin:s3cr3tpass@example.com/resource", "s3cr3tpass"),
        ("https://example.com/dl?access_token=tok_abc123&file=model.bin", "tok_abc123"),
        ("https://example.com/dl?api_key=my_secret_key_val", "my_secret_key_val"),
        ("GitHub token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456", "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"),
        ("Google key AIzaSyD-1234567890abcdef123456", "AIzaSyD-1234567890abcdef123456"),
        ("Your login otp: 739104", "739104"),
    ],
)
def test_redact_secrets_covers_common_formats(raw, secret_substring):
    redacted = InputSanitizer.redact_secrets(raw)
    assert secret_substring not in redacted
    assert REDACTED_PLACEHOLDER in redacted


def test_normal_error_messages_remain_debuggable():
    msg = "FileNotFoundError: /home/user/model.gguf does not exist (exit code 2)"
    assert InputSanitizer.redact_secrets(msg) == msg


def test_logging_filter_redacts_messages_args_and_exceptions(caplog):
    test_logger = logging.getLogger("void.test.redaction")
    filt = SecretRedactionFilter()
    test_logger.addFilter(filt)
    try:
        token = "123456789:ZZZZZZyyyyyyXXXXXXwwwwww"
        with caplog.at_level(logging.ERROR, logger="void.test.redaction"):
            test_logger.error("Failed request with token=%s", token)
            try:
                raise RuntimeError(f"Auth header Authorization: Bearer {token}")
            except RuntimeError:
                test_logger.exception("Unhandled error")

        combined = "\n".join(
            f"{r.getMessage()} {r.exc_text or ''}" for r in caplog.records
        )
        assert token not in combined
        assert REDACTED_PLACEHOLDER in combined
        assert "Failed request" in combined
        assert "RuntimeError" in combined
    finally:
        test_logger.removeFilter(filt)


def test_install_global_redaction_filter_is_idempotent():
    custom_logger = logging.getLogger("void.test.idempotent")
    f1 = install_global_redaction_filter(custom_logger)
    f2 = install_global_redaction_filter(custom_logger)
    assert f1 is f2
    assert sum(1 for f in custom_logger.filters if isinstance(f, SecretRedactionFilter)) == 1


def test_formatter_redacts_output():
    fmt = SecretRedactionFormatter("%(levelname)s: %(message)s")
    record = logging.LogRecord(
        "test", logging.INFO, __file__, 1,
        "password=%s", ("UltraSecret!1",), None,
    )
    rendered = fmt.format(record)
    assert "UltraSecret!1" not in rendered
    assert "password=" in rendered
    assert REDACTED_PLACEHOLDER in rendered


def test_format_safe_exception_and_redact_obj():
    exc = ValueError("Bad URL https://u:pw99@host.local?token=abc999")
    safe = format_safe_exception(exc)
    assert "pw99" not in safe
    assert "abc999" not in safe
    assert "ValueError:" in safe

    data = {
        "user": "alice",
        "password": "hidden",
        "nested": {"headers": {"Authorization": "Bearer secret-jwt"}, "url": "https://x.io?api_key=k123"},
    }
    clean = redact_obj(data)
    assert clean["user"] == "alice"
    assert clean["password"] == REDACTED_PLACEHOLDER
    assert clean["nested"]["headers"]["Authorization"] == REDACTED_PLACEHOLDER
    assert "k123" not in clean["nested"]["url"]


def test_safe_telegram_redacts_outgoing_and_error_text(caplog):
    bot = MagicMock()
    secret = "sk-proj-SECRETVALUE123456"
    safe_send_message(bot, 123, f"Error calling API with api_key={secret}")
    sent_text = bot.send_message.call_args[0][1]
    assert secret not in sent_text
    assert REDACTED_PLACEHOLDER in sent_text

    bot.edit_message_text.reset_mock()
    safe_edit_message_text(bot, f"Token 123456789:ABCDEFghijklmnopQRSTuvwxyz failed", 123, 456)
    edited_text = bot.edit_message_text.call_args[0][0]
    assert "ABCDEFghijklmnopQRSTuvwxyz" not in edited_text

    bot.send_message.side_effect = RuntimeError(f"Bad request token={secret}")
    with caplog.at_level(logging.ERROR, logger="VoidTelegram.SafeMessenger"):
        safe_send_message(bot, 123, "hello")
    assert secret not in caplog.text


def test_execution_log_repository_redacts_secrets(tmp_path):
    db = SQLiteDatabase(db_path=str(tmp_path / "exec.db"))
    repo = ExecutionLogRepository(db=db)
    secret = "123456789:ABCDEFghijklmnopQRSTuvwxyz"
    repo.log_step(
        session_id="s1",
        step=1,
        tool_name="execute_bash",
        tool_input={"command": f"curl https://a.b?token={secret}", "password": "pw1"},
        observation=f"Authorization: Bearer {secret}",
        status="COMPLETED",
        duration_ms=10.0,
    )
    rows = repo.get_recent_logs(limit=1)
    assert secret not in rows[0]["tool_input"]
    assert "pw1" not in rows[0]["tool_input"]
    assert secret not in rows[0]["observation"]
    db.close()
