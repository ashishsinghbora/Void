"""
security/confirmation.py - Server-Side Destructive Command Confirmation Policy.

Detects high-risk and destructive operations before subprocess execution and
requires a short-lived, unpredictable, single-use confirmation token bound to:
- authenticated user_id
- session_id
- SHA-256 digest of the exact canonical argument vector

Security note:
Arbitrary scripts and interpreters (python, bash, sh, node, perl, etc.) can
perform destructive operations that keyword/pattern detection cannot reliably
inspect. When `confirm_interpreters=True` (the secure default), executing
interpreters or indirect launchers (`env`, `xargs`, `find -exec`) also requires
explicit confirmation.
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from security.sanitizer import InputSanitizer

logger = logging.getLogger("VoidSecurity.Confirmation")

_INTERPRETERS = frozenset({
    "sh", "bash", "zsh", "dash", "ash", "ksh", "fish",
    "python", "python3", "perl", "ruby", "node", "nodejs", "php", "lua", "awk",
})

_INDIRECT_LAUNCHERS = frozenset({"env", "xargs", "nohup", "timeout", "exec", "sudo", "su", "doas"})

_ALWAYS_DANGEROUS_EXES = frozenset({
    "mkfs", "dd", "fdisk", "sfdisk", "parted", "wipefs", "shred", "truncate",
    "shutdown", "reboot", "poweroff", "halt", "killall", "pkill", "iptables",
    "ip6tables", "nft", "mount", "umount", "crontab", "format",
})


@dataclass(frozen=True)
class ConfirmationRule:
    """Declarative rule identifying commands that require explicit confirmation."""

    name: str
    reason: str
    matcher: Callable[[List[str]], bool]


class ConfirmationRequiredError(PermissionError):
    """Raised inside the execution layer when explicit confirmation is required."""

    def __init__(self, command_preview: str, reason: str, token: str, expires_at: float):
        self.command_preview = command_preview
        self.reason = reason
        self.token = token
        self.expires_at = expires_at
        super().__init__(f"Confirmation required: {reason}")


def _exe_name(argv: Sequence[str]) -> str:
    return os.path.basename(argv[0]).lower() if argv else ""


def _match_destructive_rm(argv: List[str]) -> bool:
    if _exe_name(argv) != "rm":
        return False
    args = argv[1:]
    flags = [a for a in args if a.startswith("-")]
    has_recursive = any(a == "--recursive" or (a.startswith("-") and not a.startswith("--") and ("r" in a or "R" in a)) for a in flags)
    has_force = any(a == "--force" or (a.startswith("-") and not a.startswith("--") and "f" in a) for a in flags)
    targets = [a for a in args if not a.startswith("-")]
    critical_target = any(t in ("/", "/*", "~", "~/", "$HOME", "..", ".") for t in targets)
    return has_recursive or has_force or critical_target or len(targets) > 3


def _match_recursive_perm_change(argv: List[str]) -> bool:
    exe = _exe_name(argv)
    if exe not in ("chmod", "chown", "chgrp"):
        return False
    return any(a in ("-R", "--recursive") or (a.startswith("-") and not a.startswith("--") and "R" in a) for a in argv[1:])


def _match_package_removal(argv: List[str]) -> bool:
    exe = _exe_name(argv)
    lower = [a.lower() for a in argv[1:]]
    if exe in ("pkg", "apt", "apt-get", "dpkg", "yum", "dnf", "pacman", "pip", "pip3"):
        return any(a in ("remove", "purge", "uninstall", "autoremove", "-r", "--remove") for a in lower)
    return False


def _match_kill_signal(argv: List[str]) -> bool:
    exe = _exe_name(argv)
    if exe == "kill":
        return any(a in ("-9", "-KILL", "-SIGKILL") for a in argv[1:])
    return False


def _match_find_destructive(argv: List[str]) -> bool:
    if _exe_name(argv) != "find":
        return False
    return any(a in ("-delete", "-exec", "-execdir", "-ok", "-okdir") for a in argv[1:])


def _match_mkfs_variant(argv: List[str]) -> bool:
    exe = _exe_name(argv)
    return exe in _ALWAYS_DANGEROUS_EXES or exe.startswith("mkfs.")


def _default_rules() -> List[ConfirmationRule]:
    return [
        ConfirmationRule(
            name="destructive_rm",
            reason="Potentially destructive file deletion (recursive, forced, or broad target).",
            matcher=_match_destructive_rm,
        ),
        ConfirmationRule(
            name="disk_or_system_disruption",
            reason="High-risk filesystem, disk, power, firewall, or process-termination command.",
            matcher=_match_mkfs_variant,
        ),
        ConfirmationRule(
            name="recursive_permissions",
            reason="Recursive ownership or permission modification.",
            matcher=_match_recursive_perm_change,
        ),
        ConfirmationRule(
            name="package_removal",
            reason="Package removal or uninstall operation.",
            matcher=_match_package_removal,
        ),
        ConfirmationRule(
            name="force_kill",
            reason="Forceful SIGKILL process termination.",
            matcher=_match_kill_signal,
        ),
        ConfirmationRule(
            name="find_destructive_action",
            reason="find command invoking -delete or -exec action.",
            matcher=_match_find_destructive,
        ),
    ]


@dataclass
class ConfirmationPolicy:
    """Configurable destructive-command detection policy."""

    rules: List[ConfirmationRule] = field(default_factory=_default_rules)
    confirm_interpreters: bool = True
    token_ttl_seconds: float = 120.0
    max_pending_tokens: int = 128

    def evaluate(self, argv: Sequence[str]) -> Optional[Tuple[str, str]]:
        """
        Inspects an argument vector.
        Returns (rule_name, reason) if confirmation is required, else None.
        """
        clean = [str(a) for a in argv]
        if not clean:
            return None

        for rule in self.rules:
            try:
                if rule.matcher(clean):
                    return rule.name, rule.reason
            except Exception as exc:
                logger.warning("Confirmation rule '%s' error (failing safe): %s", rule.name, exc)
                return rule.name, f"Policy evaluation fallback: {rule.reason}"

        if self.confirm_interpreters:
            exe = _exe_name(clean)
            if exe in _INTERPRETERS:
                return (
                    "interpreter_execution",
                    f"Executing arbitrary code via interpreter '{exe}' cannot be statically verified as non-destructive.",
                )
            if exe in _INDIRECT_LAUNCHERS:
                return (
                    "indirect_launcher",
                    f"Executing command via launcher '{exe}' may obscure destructive operations.",
                )

        return None


@dataclass
class _PendingConfirmation:
    token: str
    user_id: int
    session_id: str
    argv: List[str]
    command_digest: str
    rule_name: str
    reason: str
    expires_mono: float
    expires_at: float
    consumed: bool = False


class ConfirmationManager:
    """Thread-safe single-use confirmation token store bound to user, session, and exact command."""

    def __init__(self, policy: Optional[ConfirmationPolicy] = None):
        self.policy = policy or ConfirmationPolicy()
        self._pending: Dict[str, _PendingConfirmation] = {}
        self._lock = threading.Lock()

    @staticmethod
    def compute_command_digest(argv: Sequence[str]) -> str:
        canonical = json.dumps([str(a) for a in argv], separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _prune_locked(self, now_mono: float) -> None:
        expired = [k for k, v in self._pending.items() if v.consumed or v.expires_mono <= now_mono]
        for k in expired:
            self._pending.pop(k, None)

    def create_challenge(
        self,
        argv: Sequence[str],
        user_id: int,
        session_id: str,
        rule_name: str,
        reason: str,
    ) -> _PendingConfirmation:
        """Creates a short-lived, single-use confirmation challenge."""
        now_mono = time.monotonic()
        now_wall = time.time()
        ttl = max(0.05, float(self.policy.token_ttl_seconds))
        token = secrets.token_urlsafe(18)
        argv_list = [str(a) for a in argv]
        record = _PendingConfirmation(
            token=token,
            user_id=int(user_id),
            session_id=str(session_id),
            argv=argv_list,
            command_digest=self.compute_command_digest(argv_list),
            rule_name=rule_name,
            reason=reason,
            expires_mono=now_mono + ttl,
            expires_at=now_wall + ttl,
        )
        with self._lock:
            self._prune_locked(now_mono)
            if len(self._pending) >= self.policy.max_pending_tokens:
                oldest = min(self._pending, key=lambda k: self._pending[k].expires_mono)
                self._pending.pop(oldest, None)
            self._pending[token] = record
        logger.info(
            "confirmation_challenge user=%s session=%s rule=%s expires_in=%.0fs",
            user_id,
            InputSanitizer.redact_secrets(session_id),
            rule_name,
            ttl,
        )
        return record

    def consume(
        self,
        token: str,
        user_id: int,
        session_id: str,
        argv: Optional[Sequence[str]] = None,
    ) -> Optional[List[str]]:
        """
        Atomically verifies and consumes a single-use confirmation token.
        Returns the approved argv if valid, else None.
        If `argv` is supplied, its canonical digest must match exactly.
        """
        if not token or not isinstance(token, str):
            return None
        now_mono = time.monotonic()
        with self._lock:
            self._prune_locked(now_mono)
            record = self._pending.get(token)
            if record is None or record.consumed:
                return None
            if record.expires_mono <= now_mono:
                self._pending.pop(token, None)
                return None
            if record.user_id != int(user_id):
                logger.warning("confirmation_denied reason=user_mismatch expected=%s actual=%s", record.user_id, user_id)
                return None
            if not hmac.compare_digest(record.session_id, str(session_id)):
                logger.warning("confirmation_denied reason=session_mismatch user=%s", user_id)
                return None
            if argv is not None:
                incoming_digest = self.compute_command_digest(argv)
                if not hmac.compare_digest(record.command_digest, incoming_digest):
                    logger.warning("confirmation_denied reason=command_modified user=%s", user_id)
                    return None
            record.consumed = True
            self._pending.pop(token, None)
            logger.info("confirmation_consumed user=%s rule=%s", user_id, record.rule_name)
            return list(record.argv)

    def cancel(self, token: str, user_id: int, session_id: str) -> bool:
        """Cancels a pending confirmation belonging to the given user and session."""
        with self._lock:
            record = self._pending.get(token)
            if record is None:
                return False
            if record.user_id != int(user_id) or not hmac.compare_digest(record.session_id, str(session_id)):
                return False
            self._pending.pop(token, None)
            return True

    def enforce(
        self,
        argv: Sequence[str],
        user_id: int,
        session_id: str,
        confirmation_token: Optional[str] = None,
    ) -> None:
        """
        Server-side gate invoked by SecureCommandExecutor before spawning a process.
        Raises ConfirmationRequiredError if confirmation is required and not validly approved.
        """
        verdict = self.policy.evaluate(argv)
        if verdict is None:
            return
        rule_name, reason = verdict
        if confirmation_token:
            approved = self.consume(confirmation_token, user_id=user_id, session_id=session_id, argv=argv)
            if approved is not None:
                return
            # Invalid/reused/expired/tampered token: deny and issue no silent bypass
            raise PermissionError("Invalid, expired, reused, or mismatched confirmation token.")
        challenge = self.create_challenge(argv, user_id=user_id, session_id=session_id, rule_name=rule_name, reason=reason)
        preview = InputSanitizer.redact_secrets(" ".join(str(a) for a in argv))[:200]
        raise ConfirmationRequiredError(
            command_preview=preview,
            reason=reason,
            token=challenge.token,
            expires_at=challenge.expires_at,
        )


global_confirmation_manager = ConfirmationManager()
