"""
modules/sync_conflicts.py - Deterministic 3-Way Conflict Detection & Atomic File Persistence.

Provides shared helpers for bidirectional Brain/Vault synchronization:
- ConflictStrategy: KEEP_LOCAL, KEEP_REMOTE, KEEP_NEWEST, PRESERVE_BOTH (default), ASK_USER
- SyncRecord: stable object_id, local_sha256, remote_revision/sha256, base_sha256, version, mtime
- atomic_write_bytes(): crash-safe write + flush + fsync + os.replace()
- atomic_write_json(): crash-safe JSON persistence (0600)
- detect_and_resolve_conflict(): deterministic 3-way reconciliation without relying solely on clocks
"""

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Dict, Optional, Tuple


class ConflictStrategy(str, Enum):
    KEEP_LOCAL = "KEEP_LOCAL"
    KEEP_REMOTE = "KEEP_REMOTE"
    KEEP_NEWEST = "KEEP_NEWEST"
    PRESERVE_BOTH = "PRESERVE_BOTH"
    ASK_USER = "ASK_USER"


@dataclass
class SyncRecord:
    """Metadata envelope representing a synchronized Brain/Vault artifact."""

    object_id: str
    relative_path: str
    local_sha256: str = ""
    remote_sha256: str = ""
    base_sha256: str = ""
    remote_revision: str = ""
    version: int = 1
    local_mtime: float = 0.0
    remote_mtime: float = 0.0
    updated_at: float = 0.0
    conflict_state: str = "clean"  # clean | pending_user | preserved_copy

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], fallback_path: str = "") -> "SyncRecord":
        rel = str(data.get("relative_path") or fallback_path)
        return cls(
            object_id=str(data.get("object_id") or compute_object_id(rel)),
            relative_path=rel,
            local_sha256=str(data.get("local_sha256") or ""),
            remote_sha256=str(data.get("remote_sha256") or ""),
            base_sha256=str(data.get("base_sha256") or ""),
            remote_revision=str(data.get("remote_revision") or ""),
            version=int(data.get("version") or 1),
            local_mtime=float(data.get("local_mtime") or 0.0),
            remote_mtime=float(data.get("remote_mtime") or 0.0),
            updated_at=float(data.get("updated_at") or time.time()),
            conflict_state=str(data.get("conflict_state") or "clean"),
        )


def compute_bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_object_id(relative_path: str) -> str:
    norm = relative_path.replace("\\", "/").lstrip("/")
    return f"obj_{hashlib.sha256(norm.encode('utf-8')).hexdigest()[:16]}"


def atomic_write_bytes(target_path: str, content: bytes, mode: int = 0o600) -> str:
    """Atomically writes bytes to `target_path` using temp file + fsync + os.replace()."""
    abs_path = os.path.abspath(target_path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{abs_path}.tmp.{os.getpid()}.{time.monotonic_ns()}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, abs_path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise
    return abs_path


def atomic_write_json(target_path: str, payload: Any, mode: int = 0o600) -> str:
    raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
    return atomic_write_bytes(target_path, raw, mode=mode)


def make_conflict_path(target_path: str, content_hash: str) -> str:
    """Generates a deterministic non-colliding sibling path for preserved conflict copies."""
    directory, filename = os.path.split(target_path)
    stem, ext = os.path.splitext(filename)
    short_hash = (content_hash or "unknown")[:8]
    candidate = os.path.join(directory, f"{stem}.conflict-{short_hash}{ext}")
    counter = 1
    while os.path.exists(candidate):
        candidate = os.path.join(directory, f"{stem}.conflict-{short_hash}-{counter}{ext}")
        counter += 1
    return candidate


@dataclass(frozen=True)
class ConflictDecision:
    action: str  # noop | apply_remote | keep_local | preserve_both | ask_user
    conflict_detected: bool
    reason: str
    winner: Optional[str] = None  # local | remote | both | pending


def resolve_sync_conflict(
    local_sha256: str,
    remote_sha256: str,
    base_sha256: str = "",
    local_mtime: float = 0.0,
    remote_mtime: float = 0.0,
    local_version: int = 0,
    remote_version: int = 0,
    strategy: ConflictStrategy = ConflictStrategy.PRESERVE_BOTH,
) -> ConflictDecision:
    """
    Deterministic 3-way reconciliation between local, remote, and last-synced base state.
    - Identical content -> noop (never creates spurious conflicts).
    - Only remote changed -> apply_remote.
    - Only local changed -> keep_local.
    - Missing base metadata with differing local & remote -> conflict!
    - Both modified differently -> resolved strictly by `strategy` with deterministic tie-breaking.
    """
    if not local_sha256 and remote_sha256:
        return ConflictDecision("apply_remote", False, "new_remote_file", winner="remote")
    if local_sha256 and not remote_sha256:
        return ConflictDecision("keep_local", False, "local_only", winner="local")
    if local_sha256 == remote_sha256:
        return ConflictDecision("noop", False, "identical_content", winner="both")

    if base_sha256:
        local_changed = local_sha256 != base_sha256
        remote_changed = remote_sha256 != base_sha256
        if remote_changed and not local_changed:
            return ConflictDecision("apply_remote", False, "remote_only_change", winner="remote")
        if local_changed and not remote_changed:
            return ConflictDecision("keep_local", False, "local_only_change", winner="local")

    # True conflict: both diverged or base metadata missing
    if strategy == ConflictStrategy.KEEP_LOCAL:
        return ConflictDecision("keep_local", True, "strategy_keep_local", winner="local")
    if strategy == ConflictStrategy.KEEP_REMOTE:
        return ConflictDecision("apply_remote", True, "strategy_keep_remote", winner="remote")
    if strategy == ConflictStrategy.ASK_USER:
        return ConflictDecision("ask_user", True, "awaiting_user_resolution", winner="pending")
    if strategy == ConflictStrategy.KEEP_NEWEST:
        # Compare versions first if strictly different, then timestamps; equal ties fall back deterministically to preserve_both
        if remote_version and local_version and remote_version != local_version:
            if remote_version > local_version:
                return ConflictDecision("apply_remote", True, "newer_remote_version", winner="remote")
            return ConflictDecision("keep_local", True, "newer_local_version", winner="local")
        if remote_mtime and local_mtime and abs(remote_mtime - local_mtime) > 1e-6:
            if remote_mtime > local_mtime:
                return ConflictDecision("apply_remote", True, "newer_remote_mtime", winner="remote")
            return ConflictDecision("keep_local", True, "newer_local_mtime", winner="local")
        # Equal/missing timestamps -> deterministic safe default: preserve both!
        return ConflictDecision("preserve_both", True, "timestamp_tie_preserved_both", winner="both")

    return ConflictDecision("preserve_both", True, "default_preserve_both", winner="both")
