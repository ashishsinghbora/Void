"""
tests/test_model_integrity.py - Integrity verification tests for Issue #8.
"""

import hashlib
import logging
import os
from unittest.mock import MagicMock, patch

from core.model_manager import MODEL_CATALOG, ModelManager


def _mock_stream(data: bytes):
    resp = MagicMock()
    resp.headers = {"content-length": str(len(data))}
    resp.iter_content.return_value = [data[:16], data[16:]]
    return resp


def test_verified_catalog_entries_have_sources():
    verified = [mid for mid, m in MODEL_CATALOG.items() if m.get("sha256")]
    assert set(verified) >= {"qwen-0.5b", "llama-3.2-1b", "smollm2-1.7b", "qwen2.5-1.5b"}
    for mid in verified:
        assert len(MODEL_CATALOG[mid]["sha256"]) == 64
        assert MODEL_CATALOG[mid]["checksum_source"]
        assert MODEL_CATALOG[mid]["integrity_status"] == "verified"

    for mid in ("smollm-135m", "needle-compact"):
        assert MODEL_CATALOG[mid]["sha256"] is None
        assert MODEL_CATALOG[mid]["integrity_status"] == "unverified"


def test_unverified_model_rejected_by_default(tmp_path):
    mm = ModelManager(models_dir=str(tmp_path))
    with patch("requests.get") as mock_get:
        res = mm.download_model("smollm-135m")
    assert res["success"] is False
    assert res["integrity_verified"] is False
    mock_get.assert_not_called()


def test_corrupted_download_rejected_and_preserves_existing_model(tmp_path, caplog):
    mm = ModelManager(models_dir=str(tmp_path))
    target = tmp_path / MODEL_CATALOG["qwen-0.5b"]["filename"]
    target.write_bytes(b"KNOWN_GOOD_MODEL")

    bad_payload = b"CORRUPTED_TAMPERED_BYTES" * 10
    with caplog.at_level(logging.ERROR, logger="VoidAdvancedCore.ModelManager"):
        with patch("requests.get", return_value=_mock_stream(bad_payload)):
            res = mm.download_model("qwen-0.5b")

    assert res["success"] is False
    assert res["integrity_verified"] is False
    assert "mismatch" in res["error"].lower()
    # Existing working model MUST remain intact
    assert target.read_bytes() == b"KNOWN_GOOD_MODEL"
    # No leftover temp files
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []
    assert "verification FAILED" in caplog.text


def test_streaming_verification_and_atomic_replacement(tmp_path):
    mm = ModelManager(models_dir=str(tmp_path))
    payload = b"VALID_WEIGHTS_" * 5000
    expected = hashlib.sha256(payload).hexdigest()

    with patch("requests.get", return_value=_mock_stream(payload)):
        res = mm.download_model("smollm-135m", expected_sha256=expected)

    assert res["success"] is True
    assert res["integrity_verified"] is True
    assert res["sha256"] == expected

    verify = mm.verify_model_integrity("smollm-135m", expected_sha256=expected)
    assert verify["verified"] is True
    assert verify["status"] == "verified"

    bad_verify = mm.verify_model_integrity("smollm-135m", expected_sha256="0" * 64)
    assert bad_verify["verified"] is False
    assert bad_verify["status"] == "mismatch"


def test_allow_unverified_explicit_flag_marks_result(tmp_path):
    mm = ModelManager(models_dir=str(tmp_path))
    payload = b"UNVERIFIED_BYTES" * 4
    with patch("requests.get", return_value=_mock_stream(payload)):
        res = mm.download_model("smollm-135m", allow_unverified=True)
    assert res["success"] is True
    assert res["integrity_verified"] is False
    assert res["checksum_source"] is None
