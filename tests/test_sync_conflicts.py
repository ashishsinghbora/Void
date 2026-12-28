"""
tests/test_sync_conflicts.py - Deterministic Brain/Vault conflict resolution tests (Issue #14).
"""

import json
import os
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from modules.brain_sync import BrainSyncService
from modules.sync_conflicts import (
    ConflictStrategy,
    atomic_write_bytes,
    resolve_sync_conflict,
)
from telegram.services.cloud_vault import CloudVaultService


def _make_svc(tmp_path, strategy=ConflictStrategy.PRESERVE_BOTH):
    return BrainSyncService(
        local_brain_dir=str(tmp_path / "brain"),
        local_vault_dir=str(tmp_path / "vault"),
        conflict_strategy=strategy,
    )


def test_local_only_and_remote_only_changes(tmp_path):
    svc = _make_svc(tmp_path)
    p = svc.save_cloud_document_to_local("note.txt", b"base", remote_revision="r1")
    assert open(p, "rb").read() == b"base"

    # Remote-only change updates cleanly
    p2 = svc.save_cloud_document_to_local("note.txt", b"remote_v2", remote_revision="r2")
    assert p2 == p
    assert open(p, "rb").read() == b"remote_v2"

    # Local-only change with same remote hash keeps local without conflict
    with open(p, "wb") as f:
        f.write(b"local_v3")
    dec = resolve_sync_conflict(
        local_sha256="aaa",
        remote_sha256="base",
        base_sha256="base",
    )
    assert dec.action == "keep_local"
    assert dec.conflict_detected is False


def test_simultaneous_modification_preserves_both_by_default(tmp_path):
    svc = _make_svc(tmp_path)
    orig = svc.save_cloud_document_to_local("shared.md", b"v1")
    with open(orig, "wb") as f:
        f.write(b"local_edit")

    saved = svc.save_cloud_document_to_local("shared.md", b"remote_edit", remote_revision="rev-2")
    assert saved != orig
    assert open(orig, "rb").read() == b"local_edit"
    assert open(saved, "rb").read() == b"remote_edit"
    assert ".conflict-" in os.path.basename(saved)
    assert len(svc.get_pending_conflicts()) == 1


def test_equal_timestamps_with_different_content_resolves_deterministically():
    dec = resolve_sync_conflict(
        local_sha256="111",
        remote_sha256="222",
        base_sha256="000",
        local_mtime=1000.0,
        remote_mtime=1000.0,
        strategy=ConflictStrategy.KEEP_NEWEST,
    )
    assert dec.action == "preserve_both"
    assert dec.conflict_detected is True


def test_identical_content_is_noop(tmp_path):
    svc = _make_svc(tmp_path)
    p1 = svc.save_cloud_document_to_local("same.txt", b"identical")
    p2 = svc.save_cloud_document_to_local("same.txt", b"identical")
    assert p1 == p2
    assert svc.get_pending_conflicts() == []


def test_missing_remote_metadata_and_ask_user_strategy(tmp_path):
    svc = _make_svc(tmp_path, strategy=ConflictStrategy.ASK_USER)
    p = svc.save_cloud_document_to_local("doc.txt", b"local_data")
    p2 = svc.save_cloud_document_to_local("doc.txt", b"remote_data")
    assert p2 == p
    assert open(p, "rb").read() == b"local_data"
    conflicts = svc.get_pending_conflicts()
    assert len(conflicts) == 1
    assert conflicts[0]["resolution"] == "pending_user"


def test_keep_local_and_keep_remote_strategies(tmp_path):
    svc_local = _make_svc(tmp_path / "l", strategy=ConflictStrategy.KEEP_LOCAL)
    pl = svc_local.save_cloud_document_to_local("k.txt", b"one")
    svc_local.save_cloud_document_to_local("k.txt", b"two")
    assert open(pl, "rb").read() == b"one"

    svc_remote = _make_svc(tmp_path / "r", strategy=ConflictStrategy.KEEP_REMOTE)
    pr = svc_remote.save_cloud_document_to_local("k.txt", b"one")
    svc_remote.save_cloud_document_to_local("k.txt", b"two")
    assert open(pr, "rb").read() == b"two"


def test_duplicate_filenames_never_overwrite(tmp_path):
    svc = _make_svc(tmp_path)
    p1 = svc.save_cloud_document_to_local("dup.txt", b"alpha")
    p2 = svc.save_cloud_document_to_local("dup.txt", b"beta")
    p3 = svc.save_cloud_document_to_local("dup.txt", b"gamma")
    assert len({p1, p2, p3}) == 3
    assert open(p1, "rb").read() == b"alpha"
    assert open(p2, "rb").read() == b"beta"
    assert open(p3, "rb").read() == b"gamma"


def test_interrupted_atomic_write_leaves_original_intact(tmp_path):
    target = tmp_path / "important.txt"
    atomic_write_bytes(str(target), b"GOOD_STATE")

    with patch("os.replace", side_effect=OSError("simulated power loss")):
        try:
            atomic_write_bytes(str(target), b"PARTIAL_STATE")
        except OSError:
            pass

    assert target.read_bytes() == b"GOOD_STATE"
    assert [p.name for p in tmp_path.iterdir() if ".tmp." in p.name] == []


def test_concurrent_sync_operations_preserve_all_versions(tmp_path):
    svc = _make_svc(tmp_path)
    paths = []
    lock = threading.Lock()
    errors = []

    def worker(idx: int):
        try:
            p = svc.save_cloud_document_to_local("race.txt", f"payload-{idx}".encode())
            with lock:
                paths.append(p)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert len(set(paths)) == 6
    contents = {open(p, "rb").read() for p in paths}
    assert contents == {f"payload-{i}".encode() for i in range(6)}

    # Index remains valid JSON v2
    idx_data = json.loads(open(os.path.join(svc.brain_dir, "sync_index.json")).read())
    assert idx_data["version"] == 2


def test_cloud_vault_download_preserves_both_on_conflict(tmp_path):
    bot = MagicMock()
    bot.get_file.return_value = SimpleNamespace(file_path="docs/file.txt")
    bot.download_file.return_value = b"remote_vault_bytes"

    dest = tmp_path / "file.txt"
    dest.write_bytes(b"local_existing_bytes")

    cv = CloudVaultService(db=MagicMock(), bot=bot)
    out = cv.download_vault_file("f1", str(dest))
    assert out is not None
    assert out != str(dest)
    assert dest.read_bytes() == b"local_existing_bytes"
    assert open(out, "rb").read() == b"remote_vault_bytes"
