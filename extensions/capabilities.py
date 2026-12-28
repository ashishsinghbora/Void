"""
extensions/capabilities.py - Framework-Level Capability Permission Store for Extensions.

Supported capabilities:
- filesystem.read
- filesystem.write
- network
- shell.execute
- telegram.send
- android.camera
- android.microphone
- android.location
- storage.vault

SECURITY BOUNDARY NOTE:
Void currently imports Python extensions directly into the main process.
AST inspection and capability checks are a **framework-level permission boundary**,
NOT an operating-system sandbox. A malicious Python extension running in-process
could bypass framework checks via direct OS/stdlib APIs. Therefore, untrusted or
unknown extensions remain disabled until explicitly granted and trusted by the user.
"""

import json
import logging
import os
import threading
import time
from typing import Dict, FrozenSet, List, Optional, Sequence, Set

logger = logging.getLogger("VoidExtensions.Capabilities")

SUPPORTED_CAPABILITIES: FrozenSet[str] = frozenset({
    "filesystem.read",
    "filesystem.write",
    "network",
    "shell.execute",
    "telegram.send",
    "android.camera",
    "android.microphone",
    "android.location",
    "storage.vault",
})


class CapabilityDeniedError(PermissionError):
    """Raised when an extension attempts to run without a required granted capability."""


class CapabilityPermissionStore:
    """Persistent, default-deny capability grant/revocation store with audit history."""

    def __init__(self, store_path: str):
        self.store_path = os.path.abspath(store_path)
        self._lock = threading.Lock()
        self._grants: Dict[str, Set[str]] = {}
        self._trusted: Set[str] = set()
        self._audit: List[Dict[str, object]] = []
        self._load()

    def _load(self) -> None:
        if not os.path.exists(self.store_path):
            return
        try:
            with open(self.store_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            grants = raw.get("grants", {})
            self._grants = {
                str(k): {c for c in v if c in SUPPORTED_CAPABILITIES}
                for k, v in grants.items()
                if isinstance(v, list)
            }
            self._trusted = {str(x) for x in raw.get("trusted", [])}
            self._audit = list(raw.get("audit", []))[-200:]
        except Exception as exc:
            logger.warning("Failed to load extension permission store: %s", exc)

    def _save_locked(self) -> None:
        os.makedirs(os.path.dirname(self.store_path), exist_ok=True)
        payload = {
            "grants": {k: sorted(v) for k, v in sorted(self._grants.items())},
            "trusted": sorted(self._trusted),
            "audit": self._audit[-200:],
        }
        tmp_path = f"{self.store_path}.tmp.{os.getpid()}"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self.store_path)

    def _record_audit_locked(self, extension_id: str, action: str, capabilities: Sequence[str], actor: str = "system") -> None:
        entry = {
            "timestamp": time.time(),
            "extension_id": extension_id,
            "action": action,
            "capabilities": sorted(set(capabilities)),
            "actor": actor,
        }
        self._audit.append(entry)
        if len(self._audit) > 200:
            self._audit = self._audit[-200:]
        logger.info("ext_perm_audit=%s", json.dumps(entry, sort_keys=True))

    @staticmethod
    def validate_capabilities(capabilities: Sequence[str]) -> Set[str]:
        invalid = [c for c in capabilities if c not in SUPPORTED_CAPABILITIES]
        if invalid:
            raise ValueError(f"Unsupported extension capability(ies): {invalid}")
        return set(capabilities)

    def is_trusted(self, extension_id: str) -> bool:
        with self._lock:
            return extension_id in self._trusted

    def set_trusted(self, extension_id: str, trusted: bool, actor: str = "user") -> None:
        with self._lock:
            if trusted:
                self._trusted.add(extension_id)
                self._record_audit_locked(extension_id, "TRUST", [], actor=actor)
            else:
                self._trusted.discard(extension_id)
                self._record_audit_locked(extension_id, "UNTRUST", [], actor=actor)
            self._save_locked()

    def grant(self, extension_id: str, capabilities: Sequence[str], actor: str = "user") -> Set[str]:
        validated = self.validate_capabilities(capabilities)
        with self._lock:
            current = self._grants.setdefault(extension_id, set())
            current.update(validated)
            self._trusted.add(extension_id)
            self._record_audit_locked(extension_id, "GRANT", sorted(validated), actor=actor)
            self._save_locked()
            return set(current)

    def revoke(self, extension_id: str, capabilities: Optional[Sequence[str]] = None, actor: str = "user") -> Set[str]:
        with self._lock:
            if capabilities is None:
                removed = sorted(self._grants.pop(extension_id, set()))
                self._trusted.discard(extension_id)
                self._record_audit_locked(extension_id, "REVOKE_ALL", removed, actor=actor)
                self._save_locked()
                return set()
            validated = self.validate_capabilities(capabilities)
            current = self._grants.get(extension_id, set())
            current.difference_update(validated)
            self._record_audit_locked(extension_id, "REVOKE", sorted(validated), actor=actor)
            self._save_locked()
            return set(current)

    def get_granted(self, extension_id: str) -> FrozenSet[str]:
        with self._lock:
            return frozenset(self._grants.get(extension_id, set()))

    def check_capabilities(
        self,
        extension_id: str,
        required: Sequence[str],
        actor: str = "runtime",
    ) -> bool:
        """Default-deny check verifying all required capabilities are explicitly granted."""
        req = set(required)
        if not req:
            return True
        if not req.issubset(SUPPORTED_CAPABILITIES):
            return False
        with self._lock:
            granted = self._grants.get(extension_id, set())
            missing = sorted(req - granted)
            if missing:
                self._record_audit_locked(extension_id, "DENY", missing, actor=actor)
                self._save_locked()
                return False
            return True

    def get_audit_log(self, limit: int = 50) -> List[Dict[str, object]]:
        with self._lock:
            return list(self._audit[-limit:])
