"""
telegram/services/session_service.py - Persistent Void Application Session Management.

Manages Void application sessions stored in SQLite (`user_sessions`) synchronized with
the in-memory `SessionTimeoutManager`.

IMPORTANT:
These are Void application sessions only. Telegram's Bot API does not provide the ability
to inspect or revoke a user's native Telegram application login sessions.
"""

import logging
import secrets
import time
from typing import List, Optional, Tuple

from security.rate_limiter import SessionTimeoutManager
from telegram.database.db_manager import BotDatabaseManager, global_bot_db
from telegram.database.models import UserRole, UserSession
from telegram.middleware.auth import ACCESS_DENIED_MESSAGE, AuthenticationMiddleware

logger = logging.getLogger("VoidTelegram.Sessions")

DEFAULT_SESSION_TTL_SECONDS = 900


class SessionService:
    """Persistent, RBAC-aware Void application session lifecycle & revocation manager."""

    def __init__(
        self,
        db: BotDatabaseManager = global_bot_db,
        auth: Optional[AuthenticationMiddleware] = None,
        timeout_manager: Optional[SessionTimeoutManager] = None,
        ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    ):
        self.db = db
        self.auth = auth
        self.timeout_manager = timeout_manager or SessionTimeoutManager(timeout_seconds=ttl_seconds)
        self.ttl_seconds = ttl_seconds

    def create_session(
        self,
        user_id: int,
        client_label: str = "telegram",
        ttl_seconds: Optional[int] = None,
    ) -> UserSession:
        """Creates a new persistent Void application session with an unpredictable ID."""
        now = time.time()
        ttl = int(ttl_seconds if ttl_seconds is not None else self.ttl_seconds)
        session = UserSession(
            session_id=f"sess_{secrets.token_urlsafe(12)}",
            user_id=int(user_id),
            created_at=now,
            last_activity=now,
            expires_at=now + ttl,
            client_label=str(client_label)[:64],
        )
        self.db.create_session(session)
        self.timeout_manager.touch_session(session.session_id)
        return session

    def is_session_valid(self, session_id: str, now: Optional[float] = None) -> bool:
        """Returns True iff session exists, is not revoked, and has not expired."""
        if not session_id:
            return False
        session = self.db.get_session(session_id)
        if session is None:
            return False
        ts = time.time() if now is None else now
        if not session.is_active(ts):
            self.timeout_manager.invalidate_session(session_id)
            return False
        return True

    def touch(self, session_id: str) -> bool:
        """Refreshes last_activity for an active session; returns False if revoked/expired."""
        if not self.is_session_valid(session_id):
            return False
        updated = self.db.touch_session(session_id)
        if updated:
            self.timeout_manager.touch_session(session_id)
        return updated

    def list_sessions(
        self,
        actor_id: int,
        target_user_id: Optional[int] = None,
    ) -> Tuple[bool, List[UserSession], str]:
        """Lists active sessions permitted for actor_id (self, or all for OWNER/ADMIN)."""
        self.db.cleanup_expired_sessions()
        if self.auth is not None and not self.auth.has_permission(actor_id, "status.read"):
            return False, [], ACCESS_DENIED_MESSAGE

        is_admin = self.auth.is_admin(actor_id) if self.auth else False
        if target_user_id is None:
            sessions = (
                self.db.list_active_sessions()
                if is_admin
                else self.db.list_active_sessions(user_id=actor_id)
            )
            return True, sessions, "OK"

        if target_user_id != actor_id and not is_admin:
            return False, [], ACCESS_DENIED_MESSAGE

        return True, self.db.list_active_sessions(user_id=target_user_id), "OK"

    def revoke_session(
        self,
        actor_id: int,
        session_id: str,
        reason: str = "user_revoked",
    ) -> Tuple[bool, str]:
        """
        Revokes a single Void application session immediately.
        Protects OWNER sessions from revocation by non-owners.
        """
        session = self.db.get_session(session_id)
        if session is None:
            return False, "Session not found."

        actor_role = self.auth.get_role(actor_id) if self.auth else None
        if self.auth is not None and actor_role is None:
            return False, ACCESS_DENIED_MESSAGE

        if session.user_id != actor_id:
            if actor_role not in (UserRole.OWNER, UserRole.ADMIN):
                return False, ACCESS_DENIED_MESSAGE
            target_role = self.auth.get_role(session.user_id) if self.auth else None
            if target_role == UserRole.OWNER and actor_role != UserRole.OWNER:
                return False, ACCESS_DENIED_MESSAGE

        ok = self.db.revoke_session(session_id, actor_id=actor_id, reason=reason)
        if not ok:
            return False, "Session is already revoked."

        self.timeout_manager.invalidate_session(session_id)
        logger.info("session_audit action=REVOKE actor=%s target_user=%s session_id=%s", actor_id, session.user_id, session_id)
        return True, f"Revoked Void application session `{session_id}`."

    def revoke_all_sessions(
        self,
        actor_id: int,
        target_user_id: Optional[int] = None,
        all_users: bool = False,
        reason: str = "revoke_all",
    ) -> Tuple[bool, int, str]:
        """
        Revokes multiple Void application sessions immediately.
        - Default: revokes all active sessions belonging to actor_id.
        - `all_users=True`: OWNER revokes all sessions across all users; ADMIN can revoke non-owner sessions.
        """
        actor_role = self.auth.get_role(actor_id) if self.auth else None
        if self.auth is not None and actor_role is None:
            return False, 0, ACCESS_DENIED_MESSAGE

        if all_users:
            if actor_role == UserRole.OWNER:
                active = self.db.list_active_sessions()
                count = self.db.revoke_all_sessions(user_id=None, actor_id=actor_id, reason=reason)
                for s in active:
                    self.timeout_manager.invalidate_session(s.session_id)
                return True, count, f"Revoked {count} Void application session(s)."
            if actor_role == UserRole.ADMIN:
                owner_ids = list(self.auth.owner_ids) if self.auth else []
                active = [s for s in self.db.list_active_sessions() if s.user_id not in owner_ids]
                count = self.db.revoke_all_sessions(
                    user_id=None,
                    actor_id=actor_id,
                    reason=reason,
                    exclude_user_ids=owner_ids,
                )
                for s in active:
                    self.timeout_manager.invalidate_session(s.session_id)
                return True, count, f"Revoked {count} non-owner Void application session(s)."
            return False, 0, ACCESS_DENIED_MESSAGE

        uid = actor_id if target_user_id is None else int(target_user_id)
        if uid != actor_id:
            if actor_role not in (UserRole.OWNER, UserRole.ADMIN):
                return False, 0, ACCESS_DENIED_MESSAGE
            target_role = self.auth.get_role(uid) if self.auth else None
            if target_role == UserRole.OWNER and actor_role != UserRole.OWNER:
                return False, 0, ACCESS_DENIED_MESSAGE

        active = self.db.list_active_sessions(user_id=uid)
        count = self.db.revoke_all_sessions(user_id=uid, actor_id=actor_id, reason=reason)
        for s in active:
            self.timeout_manager.invalidate_session(s.session_id)
        logger.info("session_audit action=REVOKE_ALL actor=%s target_user=%s count=%d", actor_id, uid, count)
        return True, count, f"Revoked {count} Void application session(s)."

    def cleanup_expired(self) -> int:
        """Removes expired session records from SQLite."""
        return self.db.cleanup_expired_sessions()
