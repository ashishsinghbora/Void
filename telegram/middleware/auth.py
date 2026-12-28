"""
telegram/middleware/auth.py - Centralized Role-Based Access Control (RBAC) & Feature Gating.

Roles (descending authority):
- OWNER    : Highest authority (configured via VOID_OWNER_ID / OWNER_TELEGRAM_ID or primary admin fallback).
- ADMIN    : Manage users (OPERATOR/VIEWER), security settings, daemon shutdown, shell, models, extensions.
- OPERATOR : Execute shell/scripts, control device, write vault, plus all VIEWER permissions.
- VIEWER   : Read-only status, logs, device telemetry, and vault browsing.

Security defaults:
- Fail-closed when no owner/admin configuration exists.
- Generic denial messages (`ACCESS_DENIED_MESSAGE`).
- Prevents self-elevation and unauthorized cross-role privilege escalation.
- Audits every role modification in SQLite `role_audit_log`.
"""

import logging
import os
from typing import Dict, FrozenSet, Optional, Set, Tuple

from telegram.database.db_manager import BotDatabaseManager, global_bot_db
from telegram.database.models import ROLE_RANK, User, UserRole, UserTier

logger = logging.getLogger("VoidTelegram.Auth")

ACCESS_DENIED_MESSAGE = "Access denied."

_ALL_ROLES: FrozenSet[UserRole] = frozenset({
    UserRole.OWNER,
    UserRole.ADMIN,
    UserRole.OPERATOR,
    UserRole.VIEWER,
})
_OPS_AND_UP: FrozenSet[UserRole] = frozenset({
    UserRole.OWNER,
    UserRole.ADMIN,
    UserRole.OPERATOR,
})
_ADMIN_AND_UP: FrozenSet[UserRole] = frozenset({
    UserRole.OWNER,
    UserRole.ADMIN,
})
_OWNER_ONLY: FrozenSet[UserRole] = frozenset({UserRole.OWNER})

PERMISSION_MATRIX: Dict[str, FrozenSet[UserRole]] = {
    "status.read": _ALL_ROLES,
    "logs.read": _ALL_ROLES,
    "device.read": _ALL_ROLES,
    "vault.read": _ALL_ROLES,
    "shell.execute": _OPS_AND_UP,
    "script.execute": _OPS_AND_UP,
    "device.control": _OPS_AND_UP,
    "vault.write": _OPS_AND_UP,
    "users.manage": _ADMIN_AND_UP,
    "security.configure": _ADMIN_AND_UP,
    "daemon.shutdown": _ADMIN_AND_UP,
    "models.manage": _ADMIN_AND_UP,
    "extensions.manage": _ADMIN_AND_UP,
    "credentials.manage": _OWNER_ONLY,
    "sessions.manage_all": _OWNER_ONLY,
}


def _parse_id_csv(raw: str) -> Set[int]:
    ids: Set[int] = set()
    for part in str(raw or "").strip().split(","):
        clean = part.strip()
        if clean.isdigit():
            val = int(clean)
            if val > 0:
                ids.add(val)
    return ids


class AuthenticationMiddleware:
    """Centralized RBAC authentication, authorization, and role-audit manager."""

    def __init__(
        self,
        db: BotDatabaseManager = global_bot_db,
        admin_ids: Optional[Set[int]] = None,
        owner_ids: Optional[Set[int]] = None,
    ):
        self.db = db
        self._admin_ids: Set[int] = set(admin_ids) if admin_ids is not None else self._load_admin_ids()
        if owner_ids is not None:
            self._owner_ids: Set[int] = set(owner_ids)
        else:
            env_owners = self._load_owner_ids()
            self._owner_ids = env_owners if env_owners else set(self._admin_ids)

    @staticmethod
    def _load_owner_ids() -> Set[int]:
        raw = os.environ.get("VOID_OWNER_ID", "") or os.environ.get("OWNER_TELEGRAM_ID", "")
        return _parse_id_csv(raw)

    @staticmethod
    def _load_admin_ids() -> Set[int]:
        raw = os.environ.get("ADMIN_TELEGRAM_ID", "") or os.environ.get("TELEGRAM_ADMIN_IDS", "")
        return _parse_id_csv(raw)

    @property
    def has_owner_configured(self) -> bool:
        """Returns True iff at least one valid owner identity is configured."""
        return bool(self._owner_ids)

    @property
    def owner_ids(self) -> Set[int]:
        return set(self._owner_ids)

    @property
    def admin_ids(self) -> Set[int]:
        return set(self._admin_ids)

    def get_role(self, telegram_id: Any) -> Optional[UserRole]:
        """Resolves effective RBAC role for a Telegram user ID (fail-closed)."""
        if not isinstance(telegram_id, int) or isinstance(telegram_id, bool) or telegram_id <= 0:
            return None
        if not self._owner_ids and not self._admin_ids:
            return None

        if telegram_id in self._owner_ids:
            return UserRole.OWNER
        if telegram_id in self._admin_ids:
            return UserRole.ADMIN

        user = self.db.get_user(telegram_id)
        if user is None:
            return None
        return user.role

    def is_owner(self, telegram_id: Any) -> bool:
        return self.get_role(telegram_id) == UserRole.OWNER

    def is_admin(self, telegram_id: Any) -> bool:
        role = self.get_role(telegram_id)
        return role in (UserRole.OWNER, UserRole.ADMIN)

    def has_permission(self, telegram_id: Any, capability: str) -> bool:
        """
        Server-side RBAC check against the centralized PERMISSION_MATRIX.
        Fails closed when owner configuration is missing, user is unknown,
        or capability is undefined.
        """
        if not self.has_owner_configured:
            logger.error("Authorization denied (fail-closed): owner identity is not configured.")
            return False

        allowed_roles = PERMISSION_MATRIX.get(capability)
        if not allowed_roles:
            logger.warning("Authorization denied for unknown capability: %r", capability)
            return False

        role = self.get_role(telegram_id)
        if role is None:
            return False
        return role in allowed_roles

    def authenticate_user(
        self,
        telegram_id: int,
        username: Optional[str] = None,
        first_name: Optional[str] = None,
    ) -> Optional[User]:
        """Authenticates an existing or configured user; returns None for unconfigured state."""
        if not isinstance(telegram_id, int) or isinstance(telegram_id, bool) or telegram_id <= 0:
            return None
        if not self.has_owner_configured:
            return None

        if telegram_id in self._owner_ids:
            desired = UserRole.OWNER
        elif telegram_id in self._admin_ids:
            desired = UserRole.ADMIN
        else:
            existing = self.db.get_user(telegram_id)
            if existing is None:
                return None
            return self.db.get_or_create_user(telegram_id, username, first_name, default_role=existing.role)

        user = self.db.get_or_create_user(telegram_id, username, first_name, default_role=desired)
        if user.role != desired:
            self.db.update_user_role(telegram_id, desired, actor_id=telegram_id, reason="configured_authority_sync")
            user.role = desired
        if user.tier != UserTier.ENTERPRISE:
            self.db.update_user_tier(telegram_id, UserTier.ENTERPRISE)
            user.tier = UserTier.ENTERPRISE
        return user

    def set_user_role(
        self,
        actor_id: int,
        target_id: int,
        new_role: UserRole,
        reason: str = "",
        username: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """
        Changes a target user's RBAC role with strict privilege escalation checks and auditing.
        Returns (allowed, message).
        """
        if not self.has_permission(actor_id, "users.manage"):
            return False, ACCESS_DENIED_MESSAGE

        if not isinstance(target_id, int) or isinstance(target_id, bool) or target_id <= 0:
            return False, "Invalid target user ID."

        try:
            desired_role = UserRole.from_value(new_role.value if isinstance(new_role, UserRole) else str(new_role))
        except ValueError:
            return False, "Invalid role. Allowed: OWNER, ADMIN, OPERATOR, VIEWER."

        actor_role = self.get_role(actor_id)
        assert actor_role is not None

        existing_user = self.db.get_user(target_id)
        current_role = self.get_role(target_id)

        # Prevent self-elevation
        if actor_id == target_id and ROLE_RANK[desired_role] > ROLE_RANK[actor_role]:
            return False, ACCESS_DENIED_MESSAGE

        # Prevent modifying configured OWNER accounts by non-owners
        if current_role == UserRole.OWNER and actor_role != UserRole.OWNER:
            return False, ACCESS_DENIED_MESSAGE

        # Only OWNER can assign OWNER or ADMIN roles or demote an ADMIN
        if actor_role == UserRole.ADMIN:
            if desired_role in (UserRole.OWNER, UserRole.ADMIN):
                return False, ACCESS_DENIED_MESSAGE
            if current_role in (UserRole.OWNER, UserRole.ADMIN):
                return False, ACCESS_DENIED_MESSAGE

        if existing_user is None:
            self.db.get_or_create_user(target_id, username=username, default_role=desired_role)
            self.db.update_user_role(target_id, desired_role, actor_id=actor_id, reason=reason or "role_assigned")
        else:
            self.db.update_user_role(target_id, desired_role, actor_id=actor_id, reason=reason or "role_updated")

        logger.info(
            "rbac_audit actor=%s target=%s old_role=%s new_role=%s reason=%s",
            actor_id,
            target_id,
            current_role.value if current_role else "NONE",
            desired_role.value,
            reason[:100],
        )
        return True, f"Updated user {target_id} role to {desired_role.value}."

    def is_feature_permitted(self, telegram_id: int, feature: str) -> bool:
        """
        Subscription feature gating matrix (independent of RBAC command permissions):
        - "basic": VIEWER+, FREE+
        - "multi_device": PRO, ENTERPRISE, ADMIN/OWNER
        - "local_models": PRO, ENTERPRISE, ADMIN/OWNER
        - "cloud_bridge": PRO, ENTERPRISE, ADMIN/OWNER
        - "enterprise_cluster": ENTERPRISE, ADMIN/OWNER
        """
        if self.is_admin(telegram_id):
            return True

        user = self.db.get_user(telegram_id)
        if not user:
            return feature == "basic"

        tier = user.tier
        if feature == "basic":
            return True
        if feature in ("multi_device", "local_models", "cloud_bridge"):
            return tier in (UserTier.PRO, UserTier.ENTERPRISE)
        if feature == "enterprise_cluster":
            return tier == UserTier.ENTERPRISE
        return False

    has_feature_access = is_feature_permitted
