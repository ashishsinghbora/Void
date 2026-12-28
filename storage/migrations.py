"""
storage/migrations.py - Versioned, Atomic, Concurrent-Safe SQLite Migration Engine.

Shared migration runner for both Void SQLite databases:
- storage/sqlite_db.py (~/.void_agent.db)
- telegram/database/db_manager.py (~/.void/telegram_ecosystem.db)

Key properties:
- Sequential strictly increasing integer versions (v1 -> v2 -> v3 ...).
- Dedicated `schema_migrations` history table plus synchronized `PRAGMA user_version`.
- Atomic per-migration transactions using `BEGIN IMMEDIATE` (avoiding `executescript()`
  so SQLite DDL/DML rollback remains truly atomic).
- Safe online backups using `sqlite3.Connection.backup()` prior to upgrading an
  existing populated database.
- Retry on lock contention for concurrent multi-process / multi-thread startup safety.
- Secret-redacted migration logs.
"""

import hashlib
import logging
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Callable, List, Optional, Sequence

from security.sanitizer import InputSanitizer

logger = logging.getLogger("VoidStorage.Migrations")


class MigrationError(RuntimeError):
    """Raised when a schema migration fails or migration definitions are invalid."""


@dataclass(frozen=True)
class Migration:
    """Represents one sequential, idempotent-safe SQLite schema migration."""

    version: int
    name: str
    up: Callable[[sqlite3.Connection], None]
    description: str = ""

    @property
    def checksum(self) -> str:
        payload = f"{self.version}:{self.name}:{self.description}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()[:16]


def execute_statements(conn: sqlite3.Connection, statements: Sequence[str]) -> None:
    """
    Executes SQL statements individually inside the caller's active transaction.
    Unlike `executescript()`, this preserves atomic rollback on failure.
    """
    for stmt in statements:
        clean = stmt.strip()
        if clean:
            conn.execute(clean)


def table_has_column(conn: sqlite3.Connection, table_name: str, column_name: str) -> bool:
    """Returns True if `table_name` already has `column_name`."""
    cur = conn.execute(f"PRAGMA table_info({table_name})")
    return any(row[1] == column_name for row in cur.fetchall())


class MigrationRunner:
    """Applies sequential SQLite migrations atomically with locking and backup support."""

    _process_locks_guard = threading.Lock()
    _process_locks: dict[str, threading.Lock] = {}

    def __init__(
        self,
        db_path: str,
        migrations: Sequence[Migration],
        create_backup: bool = True,
        lock_retries: int = 10,
        retry_delay: float = 0.05,
    ):
        self.db_path = db_path
        self.migrations = self._validate_migrations(migrations)
        self.create_backup = create_backup
        self.lock_retries = lock_retries
        self.retry_delay = retry_delay

    @staticmethod
    def _validate_migrations(migrations: Sequence[Migration]) -> List[Migration]:
        ordered = sorted(migrations, key=lambda m: m.version)
        seen = set()
        for m in ordered:
            if not isinstance(m.version, int) or m.version <= 0:
                raise MigrationError(f"Migration version must be a positive integer, got {m.version!r}")
            if m.version in seen:
                raise MigrationError(f"Duplicate migration version: v{m.version}")
            if not m.name or not m.name.strip():
                raise MigrationError(f"Migration v{m.version} must have a non-empty name")
            seen.add(m.version)
        return ordered

    @classmethod
    def _get_lock_for_path(cls, db_path: str) -> threading.Lock:
        key = os.path.realpath(db_path) if db_path != ":memory:" else ":memory:"
        with cls._process_locks_guard:
            lock = cls._process_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                cls._process_locks[key] = lock
            return lock

    @staticmethod
    def _ensure_tracking_table(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                checksum TEXT NOT NULL,
                applied_at REAL NOT NULL
            )
            """
        )

    @staticmethod
    def get_current_version(conn: sqlite3.Connection) -> int:
        """Returns the highest applied schema version (0 if none applied yet)."""
        MigrationRunner._ensure_tracking_table(conn)
        row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
        table_ver = int(row[0]) if row and row[0] is not None else 0
        pragma_row = conn.execute("PRAGMA user_version").fetchone()
        pragma_ver = int(pragma_row[0]) if pragma_row and pragma_row[0] is not None else 0
        return max(table_ver, pragma_ver)

    def _has_existing_user_tables(self, conn: sqlite3.Connection) -> bool:
        row = conn.execute(
            """
            SELECT COUNT(*) FROM sqlite_master
            WHERE type = 'table'
              AND name NOT LIKE 'sqlite_%'
              AND name != 'schema_migrations'
            """
        ).fetchone()
        return bool(row and row[0] > 0)

    def _backup_database(self, conn: sqlite3.Connection, current_version: int) -> Optional[str]:
        if not self.create_backup or self.db_path == ":memory:":
            return None
        if not os.path.exists(self.db_path) or os.path.getsize(self.db_path) == 0:
            return None
        backup_path = f"{self.db_path}.bak.v{current_version}"
        try:
            src_conn = conn
            dst_conn = sqlite3.connect(backup_path)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
            try:
                os.chmod(backup_path, 0o600)
            except OSError:
                pass
            logger.info("Created pre-migration SQLite backup at %s", InputSanitizer.redact_secrets(backup_path))
            return backup_path
        except Exception as exc:
            logger.warning("Pre-migration backup failed for %s: %s", self.db_path, InputSanitizer.redact_secrets(str(exc)))
            return None

    def _begin_immediate_with_retry(self, conn: sqlite3.Connection) -> None:
        last_err: Optional[Exception] = None
        for attempt in range(self.lock_retries):
            try:
                conn.execute("BEGIN IMMEDIATE")
                return
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                    raise
                last_err = exc
                time.sleep(self.retry_delay * (attempt + 1))
        raise MigrationError(f"Could not acquire migration write lock: {last_err}")

    def apply(self, conn: sqlite3.Connection) -> List[int]:
        """
        Applies all pending migrations sequentially. Returns list of newly applied versions.
        Uses explicit transactions (isolation_level=None style via manual BEGIN/COMMIT/ROLLBACK
        safely compatible with any sqlite3 connection configuration).
        """
        lock = self._get_lock_for_path(self.db_path)
        applied_now: List[int] = []

        with lock:
            # Ensure autocommit state before manual transaction control
            if conn.in_transaction:
                conn.commit()
            prev_isolation = conn.isolation_level
            conn.isolation_level = None
            try:
                self._ensure_tracking_table(conn)
                current_version = self.get_current_version(conn)
                pending = [m for m in self.migrations if m.version > current_version]
                if not pending:
                    return []

                if self._has_existing_user_tables(conn):
                    self._backup_database(conn, current_version)

                for migration in pending:
                    self._begin_immediate_with_retry(conn)
                    try:
                        # Re-check inside exclusive write lock for multi-process safety
                        row = conn.execute(
                            "SELECT 1 FROM schema_migrations WHERE version = ?",
                            (migration.version,),
                        ).fetchone()
                        if row is not None:
                            conn.execute("COMMIT")
                            continue

                        logger.info(
                            "Applying SQLite migration v%d (%s) on %s",
                            migration.version,
                            migration.name,
                            InputSanitizer.redact_secrets(os.path.basename(self.db_path)),
                        )
                        migration.up(conn)
                        conn.execute(
                            """
                            INSERT INTO schema_migrations (version, name, checksum, applied_at)
                            VALUES (?, ?, ?, ?)
                            """,
                            (migration.version, migration.name, migration.checksum, time.time()),
                        )
                        conn.execute(f"PRAGMA user_version = {int(migration.version)}")
                        conn.execute("COMMIT")
                        applied_now.append(migration.version)
                    except Exception as exc:
                        try:
                            conn.execute("ROLLBACK")
                        except sqlite3.Error:
                            pass
                        safe_err = InputSanitizer.redact_secrets(str(exc))
                        logger.error(
                            "Migration v%d (%s) failed and was rolled back: %s",
                            migration.version,
                            migration.name,
                            safe_err,
                        )
                        raise MigrationError(
                            f"Migration v{migration.version} ({migration.name}) failed: {safe_err}"
                        ) from exc
            finally:
                conn.isolation_level = prev_isolation

        return applied_now
