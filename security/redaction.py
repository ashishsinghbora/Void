"""
security/redaction.py - Centralized Secret Redaction for Logging, Exceptions, and Diagnostics.

Reuses InputSanitizer.redact_secrets() and provides:
- SecretRedactionFilter: logging.Filter sanitizing messages, format args, and tracebacks.
- SecretRedactionFormatter: logging.Formatter wrapper ensuring redacted output.
- install_global_redaction_filter(): idempotent attachment to root logger & handlers.
- format_safe_exception(): redacted exception summary for logs and Telegram responses.
- redact_obj(): recursive redaction for structured dicts/lists/audit records.
"""

import logging
import traceback
from typing import Any, Optional

from security.sanitizer import InputSanitizer, REDACTED_PLACEHOLDER

_SENSITIVE_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "auth_header",
    "cookie",
    "private_key",
    "vault_pass",
    "otp",
    "credential",
)


def redact_text(text: Any) -> str:
    """Redacts secrets from any scalar or string value while preserving debuggability."""
    return InputSanitizer.redact_secrets(text if isinstance(text, str) else str(text))


def redact_obj(obj: Any, _depth: int = 0) -> Any:
    """Recursively redacts secret keys and values in dicts, lists, tuples, and strings."""
    if _depth > 8:
        return "[TRUNCATED]"
    if isinstance(obj, str):
        return InputSanitizer.redact_secrets(obj)
    if isinstance(obj, dict):
        sanitized = {}
        for k, v in obj.items():
            key_str = str(k)
            if any(sub in key_str.lower() for sub in _SENSITIVE_KEY_SUBSTRINGS):
                sanitized[k] = REDACTED_PLACEHOLDER
            else:
                sanitized[k] = redact_obj(v, _depth + 1)
        return sanitized
    if isinstance(obj, list):
        return [redact_obj(item, _depth + 1) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(item, _depth + 1) for item in obj)
    return obj


def format_safe_exception(exc: BaseException, include_traceback: bool = False) -> str:
    """Formats an exception message (and optional traceback) with secrets redacted."""
    base = f"{type(exc).__name__}: {exc}"
    if include_traceback:
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        return InputSanitizer.redact_secrets(tb)
    return InputSanitizer.redact_secrets(base)


class SecretRedactionFilter(logging.Filter):
    """Logging filter that scrubs credentials from record messages, args, and exception text."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            redacted = InputSanitizer.redact_secrets(rendered)
            record.msg = redacted
            record.args = None
        except Exception:
            try:
                record.msg = InputSanitizer.redact_secrets(str(record.msg))
                record.args = None
            except Exception:
                pass

        if record.exc_info and isinstance(record.exc_info, tuple) and len(record.exc_info) == 3:
            exc_type, exc_val, exc_tb = record.exc_info
            if exc_type is not None:
                tb_str = "".join(traceback.format_exception(exc_type, exc_val, exc_tb))
                record.exc_text = InputSanitizer.redact_secrets(tb_str).rstrip("\n")
                record.exc_info = None
        elif record.exc_text:
            record.exc_text = InputSanitizer.redact_secrets(record.exc_text)

        return True


class SecretRedactionFormatter(logging.Formatter):
    """Formatter wrapper guaranteeing formatted log lines contain no unredacted secrets."""

    def format(self, record: logging.LogRecord) -> str:
        formatted = super().format(record)
        return InputSanitizer.redact_secrets(formatted)


def install_global_redaction_filter(target_logger: Optional[logging.Logger] = None) -> SecretRedactionFilter:
    """Idempotently attaches SecretRedactionFilter to the logger and its handlers."""
    log = target_logger or logging.getLogger()
    existing = next((f for f in log.filters if isinstance(f, SecretRedactionFilter)), None)
    if existing is None:
        existing = SecretRedactionFilter()
        log.addFilter(existing)

    for handler in log.handlers:
        if not any(isinstance(f, SecretRedactionFilter) for f in handler.filters):
            handler.addFilter(existing)

    return existing
