"""SQLite connection management + embedded-SQL migration runner.

Uses the stdlib `sqlite3` module (synchronous) rather than aiosqlite: a
single process-wide connection guarded by a threading.Lock, with every call
dispatched through `asyncio.to_thread` so it never blocks the event loop.
This mirrors golang-api's choice of `db.SetMaxOpenConns(1)` (SQLite allows
exactly one writer at a time, so serializing access here is equivalent and
avoids "database is locked" errors) while keeping the dependency surface to
the standard library, which is simpler to reason about than aiosqlite's own
connection-per-task pooling for a project this size. See README.md's
"Deviations" section.
"""

from __future__ import annotations

import asyncio
import sqlite3
import threading
from pathlib import Path


class Database:
    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "shop.db"
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._apply_pragmas()
        self._migrate()

    def _apply_pragmas(self) -> None:
        cur = self._conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA synchronous=NORMAL")
        self._conn.commit()

    def _migrate(self) -> None:
        cur = self._conn.cursor()
        cur.execute(
            """CREATE TABLE IF NOT EXISTS schema_migrations (
                version TEXT PRIMARY KEY,
                applied_at TEXT NOT NULL DEFAULT (datetime('now'))
            )"""
        )
        self._conn.commit()

        migrations_dir = Path(__file__).parent / "migrations"
        names = sorted(p.name for p in migrations_dir.glob("*.sql"))

        for name in names:
            row = cur.execute(
                "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", (name,)
            ).fetchone()
            if row[0] > 0:
                continue

            sql_text = (migrations_dir / name).read_text()
            try:
                self._conn.executescript(sql_text)
                cur.execute("INSERT INTO schema_migrations (version) VALUES (?)", (name,))
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        """Synchronous execute+commit for write statements. Call via
        run_sync/to_thread from async code."""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(sql, params)
            self._conn.commit()
            return cur

    def execute_returning_one(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        """Executes a single write with a RETURNING clause and commits,
        fetching the returned row first (sqlite3 can't commit while the
        statement still has unread rows)."""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(sql, params)
            row = cur.fetchone()
            self._conn.commit()
            return row

    def query_one(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(sql, params)
            return cur.fetchone()

    def query_all(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(sql, params)
            return cur.fetchall()

    def executemany_script(self, statements: list[tuple[str, tuple]]) -> None:
        """Runs several statements in a single transaction (used for the
        refresh-rotation: create new token + revoke old, atomically)."""
        with self._lock:
            cur = self._conn.cursor()
            try:
                for sql, params in statements:
                    cur.execute(sql, params)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def ping(self) -> bool:
        try:
            with self._lock:
                self._conn.execute("SELECT 1")
            return True
        except Exception:
            return False

    def close(self) -> None:
        with self._lock:
            self._conn.close()


async def run_sync(fn, *args):
    return await asyncio.to_thread(fn, *args)
