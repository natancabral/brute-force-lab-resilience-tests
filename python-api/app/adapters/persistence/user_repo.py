from __future__ import annotations

from datetime import datetime
from typing import Optional

from app.adapters.persistence.db import Database, run_sync
from app.application.ports.out_ports import UserRepository
from app.domain.models import Role, User


def _row_to_user(row) -> User:
    locked_until = datetime.fromisoformat(row["locked_until"]) if row["locked_until"] else None
    return User(
        id=row["id"],
        email=row["email"],
        password_hash=row["password_hash"],
        role=Role(row["role"]),
        failed_attempts=row["failed_attempts"],
        locked_until=locked_until,
        created_at=datetime.fromisoformat(row["created_at"]),
    )


class SqliteUserRepository(UserRepository):
    def __init__(self, db: Database):
        self._db = db

    async def create(self, user: User) -> None:
        await run_sync(
            self._db.execute,
            """INSERT INTO users (id, email, password_hash, role, failed_attempts, locked_until, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                user.id,
                user.email,
                user.password_hash,
                user.role.value,
                user.failed_attempts,
                user.locked_until.isoformat() if user.locked_until else None,
                user.created_at.isoformat(),
            ),
        )

    async def find_by_email(self, email: str) -> Optional[User]:
        row = await run_sync(self._db.query_one, "SELECT * FROM users WHERE email = ?", (email.lower(),))
        return _row_to_user(row) if row else None

    async def find_by_id(self, user_id: str) -> Optional[User]:
        row = await run_sync(self._db.query_one, "SELECT * FROM users WHERE id = ?", (user_id,))
        return _row_to_user(row) if row else None

    async def exists_by_email(self, email: str) -> bool:
        row = await run_sync(self._db.query_one, "SELECT 1 FROM users WHERE email = ?", (email.lower(),))
        return row is not None

    async def increment_failed_attempts(self, user_id: str) -> int:
        row = await run_sync(
            self._db.execute_returning_one,
            "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ? RETURNING failed_attempts",
            (user_id,),
        )
        return int(row["failed_attempts"])

    async def set_locked_until(self, user_id: str, until: datetime) -> None:
        await run_sync(
            self._db.execute, "UPDATE users SET locked_until = ? WHERE id = ?", (until.isoformat(), user_id)
        )

    async def update(self, user: User) -> None:
        await run_sync(
            self._db.execute,
            """UPDATE users SET password_hash = ?, role = ?, failed_attempts = ?, locked_until = ?
               WHERE id = ?""",
            (
                user.password_hash,
                user.role.value,
                user.failed_attempts,
                user.locked_until.isoformat() if user.locked_until else None,
                user.id,
            ),
        )
