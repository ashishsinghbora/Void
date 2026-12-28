"""
tests/test_sqlite_migrations.py - Tests for Issue #13 (versioned SQLite migrations).
"""

import logging
import os
import sqlite3
import threading
import time

import pytest

from storage.migrations import Migration, MigrationError, MigrationRunner, execute_statements
from storage.sqlite_db import AGENT_DB_MIGRATIONS, SQLiteDatabase
from telegram.database.db_manager import BOT_DB_MIGRATIONS, BotDatabaseManager


def test_fresh_agent_and_bot_databases_migrate_to_latest(tmp_path):
    agent_db = SQLiteDatabase(db_path=str(tmp_path / "agent.db"))
    assert agent_db.get_schema_version() == AGENT_DB_MIGRATIONS[-1].version
    conn = agent_db.get_connection()
    assert conn.execute("PRAGMA user_version").fetchone()[0] == AGENT_DB_MIGRATIONS[-1].version
    rows = conn.execute("SELECT version, name FROM schema_migrations ORDER BY version").fetchall()
    assert [r[0] for r in rows] == [m.version for m in AGENT_DB_MIGRATIONS]
    agent_db.close()

    bot_db = BotDatabaseManager(db_path=str(tmp_path / "bot.db"))
    assert bot_db.get_schema_version() == BOT_DB_MIGRATIONS[-1].version
    bconn = bot_db._get_connection()
    assert bconn.execute("PRAGMA user_version").fetchone()[0] == BOT_DB_MIGRATIONS[-1].version
    brows = bconn.execute("SELECT version, name FROM schema_migrations ORDER BY version").fetchall()
    assert [r[0] for r in brows] == [m.version for m in BOT_DB_MIGRATIONS]


def test_legacy_agent_db_upgrade_preserves_records_and_backs_up(tmp_path):
    db_file = str(tmp_path / "legacy_agent.db")
    conn = sqlite3.connect(db_file)
    conn.execute(
        """
        CREATE TABLE conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            reasoning TEXT,
            confidence REAL,
            timestamp REAL NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO conversations (session_id, role, content, timestamp) VALUES (?, ?, ?, ?)",
        ("s_legacy", "user", "keep my history", time.time()),
    )
    conn.commit()
    conn.close()

    db = SQLiteDatabase(db_path=db_file)
    assert db.get_schema_version() == AGENT_DB_MIGRATIONS[-1].version
    rows = db.execute_query("SELECT content FROM conversations WHERE session_id = ?", ("s_legacy",))
    assert len(rows) == 1
    assert rows[0]["content"] == "keep my history"
    assert os.path.exists(f"{db_file}.bak.v0")
    db.close()


def test_legacy_bot_db_upgrade_preserves_records(tmp_path):
    db_file = str(tmp_path / "legacy_bot.db")
    conn = sqlite3.connect(db_file)
    conn.execute(
        """
        CREATE TABLE users (
            telegram_id INTEGER PRIMARY KEY,
            username TEXT,
            first_name TEXT,
            tier TEXT NOT NULL DEFAULT 'FREE',
            role TEXT NOT NULL DEFAULT 'USER',
            created_at REAL NOT NULL,
            last_active_at REAL NOT NULL
        )
        """
    )
    now = time.time()
    conn.execute(
        "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?)",
        (42, "alice", "Alice", "PRO", "ADMIN", now, now),
    )
    conn.commit()
    conn.close()

    bot_db = BotDatabaseManager(db_path=db_file)
    assert bot_db.get_schema_version() == BOT_DB_MIGRATIONS[-1].version
    user = bot_db.get_user(42)
    assert user is not None
    assert user.username == "alice"
    assert user.tier.value == "PRO"
    assert os.path.exists(f"{db_file}.bak.v0")


def test_repeat_migration_is_idempotent(tmp_path):
    db_file = str(tmp_path / "idem.db")
    db1 = SQLiteDatabase(db_path=db_file)
    conn = db1.get_connection()
    runner = MigrationRunner(db_file, AGENT_DB_MIGRATIONS)
    assert runner.apply(conn) == []
    db1.close()

    db2 = SQLiteDatabase(db_path=db_file)
    assert db2.get_schema_version() == AGENT_DB_MIGRATIONS[-1].version
    db2.close()


def test_failed_migration_rolls_back_and_preserves_data(tmp_path, caplog):
    db_file = str(tmp_path / "fail.db")
    conn = sqlite3.connect(db_file)
    secret = "123456789:ABCDEFghijklmnopQRSTuvwxyz"

    m1 = Migration(
        version=1,
        name="create_items",
        up=lambda c: execute_statements(
            c,
            [
                "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)",
                "INSERT INTO items VALUES (1, 'preserved')",
            ],
        ),
    )
    m2_bad = Migration(
        version=2,
        name="broken_step",
        up=lambda c: (
            c.execute("INSERT INTO items VALUES (2, 'should_rollback')"),
            (_ for _ in ()).throw(RuntimeError(f"boom token={secret}")),
        ),
    )

    MigrationRunner(db_file, [m1]).apply(conn)
    assert MigrationRunner.get_current_version(conn) == 1

    with caplog.at_level(logging.ERROR, logger="VoidStorage.Migrations"):
        with pytest.raises(MigrationError):
            MigrationRunner(db_file, [m1, m2_bad]).apply(conn)

    assert MigrationRunner.get_current_version(conn) == 1
    rows = conn.execute("SELECT id, val FROM items ORDER BY id").fetchall()
    assert rows == [(1, "preserved")]
    assert os.path.exists(f"{db_file}.bak.v1")
    assert secret not in caplog.text
    conn.close()


def test_concurrent_migration_startup_safety(tmp_path):
    db_file = str(tmp_path / "concurrent.db")
    errors = []

    def worker():
        try:
            db = BotDatabaseManager(db_path=db_file)
            assert db.get_schema_version() == BOT_DB_MIGRATIONS[-1].version
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    check_db = BotDatabaseManager(db_path=db_file)
    count = check_db._get_connection().execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0]
    assert count == len(BOT_DB_MIGRATIONS)


def test_duplicate_version_rejected():
    m = Migration(version=1, name="dup", up=lambda c: None)
    with pytest.raises(MigrationError):
        MigrationRunner(":memory:", [m, m])
