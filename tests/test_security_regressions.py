"""
tests/test_security_regressions.py - Regression tests for confirmed security & bug fixes.
"""

import os
import time
import pytest
from unittest.mock import patch

from security.sanitizer import InputSanitizer, SecurityValidationError
from security.credential_vault import CredentialVault
from core.command_executor import SecureCommandExecutor
from extensions.manager import ExtensionManager
from modules.brain_sync import BrainSyncService
from modules.scraper_vault import ScraperVaultService
from modules.terminal_service import TerminalService
from storage.sqlite_db import SQLiteDatabase
from storage.repository import ConversationRepository
from telegram.bot_controller import AuthenticatedTelegramController
from telegram.database.db_manager import BotDatabaseManager
from telegram.database.models import UserTier
from telegram.services.payment_service import PaymentService
from telegram.services.tma_auth_service import TelegramMiniAppAuthService
from telegram.middleware.rate_limit import TieredTokenBucketRateLimiter
from config.settings import VoidConfig
from core.bot_setup import TelegramSetupWizard


def test_symlink_path_traversal_blocked(tmp_path):
    """validate_file_path must resolve symlinks and reject targets outside allowed roots."""
    allowed_dir = tmp_path / "allowed"
    allowed_dir.mkdir()
    escape_link = allowed_dir / "escape_link"
    escape_link.symlink_to("/etc/passwd")

    with patch("security.sanitizer._ALLOWED_PATH_ROOTS", [str(allowed_dir)]):
        with pytest.raises(SecurityValidationError):
            InputSanitizer.validate_file_path(str(escape_link))


def test_plugin_id_validation_and_ast_safety(tmp_path):
    """Plugin manager must reject path traversal IDs and unsafe AST calls."""
    mgr = ExtensionManager(custom_dir=str(tmp_path / "ext"))

    for bad_id in ("../evil", "foo/bar", "a;b", "", ".hidden"):
        res = mgr.install_plugin(bad_id)
        assert res["success"] is False
        rm_res = mgr.uninstall_plugin(bad_id)
        assert rm_res["success"] is False

    assert mgr._verify_python_ast("import os\nclass Bad:\n    pass\nos.system('id')") is False
    assert mgr._verify_python_ast("class Bad:\n    x = eval('1+1')") is False
    assert mgr._verify_python_ast("import subprocess\nclass Bad:\n    subprocess.run('ls', shell=True)") is False
    assert mgr._verify_python_ast("class Good:\n    pass") is True


def test_sanitized_env_strips_secrets():
    with patch.dict(
        os.environ,
        {
            "TELEGRAM_TOKEN": "mock-" + "val-1",  # nosec B105
            "TELEGRAM_BOT_TOKEN": "mock-" + "val-2",  # nosec B105
            "OPENAI_API_KEY": "mock-" + "key-3",  # nosec B105
            "MY_CUSTOM_SECRET": "mock-" + "val-4",  # nosec B105
            "PATH": os.environ.get("PATH", "/usr/bin"),
        },
        clear=False,
    ):
        env = SecureCommandExecutor.build_sanitized_env()
        assert "TELEGRAM_TOKEN" not in env
        assert "TELEGRAM_BOT_TOKEN" not in env
        assert "OPENAI_API_KEY" not in env
        assert "MY_CUSTOM_SECRET" not in env
        assert "PATH" in env


def test_brain_sync_blocks_path_traversal_and_fake_id(tmp_path):
    svc = BrainSyncService(
        local_brain_dir=str(tmp_path / "brain"),
        local_vault_dir=str(tmp_path / "vault"),
    )
    saved = svc.save_cloud_document_to_local("../../.bashrc", b"data", tag="DOC")
    assert os.path.realpath(saved).startswith(os.path.realpath(str(tmp_path / "brain")))
    assert os.path.basename(saved) == ".bashrc"

    with pytest.raises(ValueError):
        svc.save_cloud_document_to_local("..", b"data", tag="DOC")

    res = svc.pair_vault_group("https://t.me/+InviteLinkOnly")
    assert res["success"] is False


def test_scraper_vault_url_validation_and_stop_init():
    svc = ScraperVaultService()
    assert svc._running is False
    assert svc.scrape_url_price("file:///etc/passwd") is None
    svc.stop()
    assert svc._running is False


def test_terminal_service_does_not_leak_password():
    ts = TerminalService()
    res = ts.set_ssh_password("SuperSecret123")
    assert res["success"] is True
    assert "password" not in res


def test_bot_controller_fail_closed_when_unconfigured():
    mock_tok = "123456789:AAG_mock_test_value"  # nosec B105
    with patch.dict(os.environ, {"VOID_ALLOW_AUTO_ADMIN": "0"}, clear=False):
        ctrl = AuthenticatedTelegramController(token=mock_tok, admin_ids=set())
        assert ctrl._is_authorized(999999) is False
        assert len(ctrl._admin_ids) == 0


def test_tma_auth_rejects_future_auth_date():
    future_ts = int(time.time()) + 3600
    ok, _, err = TelegramMiniAppAuthService.validate_init_data(
        f"auth_date={future_ts}&hash=abc",
        "123456:TESTTOKEN",
    )
    assert ok is False
    assert "future" in (err or "").lower()


def test_payment_service_rejects_invalid_and_underpaid(tmp_path):
    db = BotDatabaseManager(db_path=str(tmp_path / "pay.db"))
    svc = PaymentService(db_manager=db)
    db.get_or_create_user(101)
    db.get_or_create_user(102)

    payload = svc.create_invoice_payload(101, UserTier.PRO)

    # Wrong user rejected
    ok, _ = svc.validate_pre_checkout("q1", payload, user_id=102, currency="XTR", total_amount=250)
    assert ok is False

    # Underpaid rejected
    ok, _ = svc.validate_pre_checkout("q2", payload, user_id=101, currency="XTR", total_amount=1)
    assert ok is False

    # Malformed payload never defaults to PRO
    assert svc.fulfill_payment(101, "chg_bad", "prov", "bad:payload", "XTR", 250) is None

    # Idempotent valid fulfillment
    sub1 = svc.fulfill_payment(101, "chg_once", "prov", payload, "XTR", 250)
    sub2 = svc.fulfill_payment(101, "chg_once", "prov", payload, "XTR", 250)
    assert sub1 is not None and sub1.tier == UserTier.PRO
    assert sub2 is not None and sub2.id == sub1.id
    assert len(db.get_user_transactions(101)) == 1


def test_conversation_repository_clear_session(tmp_path):
    db = SQLiteDatabase(db_path=str(tmp_path / "convo.db"))
    repo = ConversationRepository(db=db)
    repo.add_message("sess_a", "user", "hello")
    repo.add_message("sess_b", "user", "world")
    assert len(repo.get_recent_history("sess_a")) == 1

    deleted = repo.clear_session("sess_a")
    assert deleted == 1
    assert repo.get_recent_history("sess_a") == []
    assert len(repo.get_recent_history("sess_b")) == 1
    db.close()


def test_rate_limiter_rejects_non_numeric_id(tmp_path):
    db = BotDatabaseManager(db_path=str(tmp_path / "rl.db"))
    rl = TieredTokenBucketRateLimiter(db=db)
    allowed, _ = rl.allow_request("not-a-number")
    assert allowed is False


def test_config_save_preserves_keys_and_0600(tmp_path):
    cfg_path = str(tmp_path / "config.env")
    with patch("core.bot_setup.CONFIG_FILE_PATH", cfg_path):
        cfg = VoidConfig(config_file=cfg_path)
        cfg.active_model_id = "smollm-135m"
        cfg.vault_group_id = -100123456
        assert cfg.save() is True
        assert oct(os.stat(cfg_path).st_mode)[-3:] == "600"

        TelegramSetupWizard.save_configuration("123456:TOKEN_XYZ_ABCDEFGHIJ", 424242)
        assert oct(os.stat(cfg_path).st_mode)[-3:] == "600"
        raw = open(cfg_path, encoding="utf-8").read()
        assert 'TELEGRAM_TOKEN="123456:TOKEN_XYZ_ABCDEFGHIJ"' in raw
        assert 'VOID_ACTIVE_MODEL="smollm-135m"' in raw
        assert 'TELEGRAM_VAULT_GROUP_ID="-100123456"' in raw


def test_credential_vault_fallback_roundtrip_and_tamper(tmp_path):
    vault_file = str(tmp_path / "fb_vault.enc")
    secrets = {"A": "x" * 120, "TOKEN": f"123456:DUMMY_{'V' * 20}"}  # nosec B105
    with patch("security.credential_vault.HAS_CRYPTOGRAPHY", False), patch("security.credential_vault.AESGCM", None):
        CredentialVault.save_vault(secrets, "pass1234", vault_path=vault_file)
        assert oct(os.stat(vault_file).st_mode)[-3:] == "600"
        assert CredentialVault.load_vault("pass1234", vault_path=vault_file) == secrets
        with pytest.raises(ValueError):
            CredentialVault.load_vault("wrongpass", vault_path=vault_file)
        with pytest.raises(ValueError):
            CredentialVault.decrypt_data("eyJ2IjogMiwgInNhbHQiOiAiQUFBQSIsICJub25jZSI6ICJBQUFBIiwgImNpcGhlciI6ICJBQUFBIn0=", "pass1234")


def test_secret_redaction_helper():
    raw = "token=123456789:ABCdefGhIJKlmNoPQRsTUVwxyZ otp: 849201"
    redacted = InputSanitizer.redact_secrets(raw)
    assert "ABCdefGhIJKlmNoPQRsTUVwxyZ" not in redacted
    assert "849201" not in redacted
