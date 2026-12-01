from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from app.adapters.persistence.db import Database, run_sync
from app.application.ports.out_ports import JtiDenylistRepository, TokenRepository
from app.domain.models import RefreshToken


def _row_to_token(row) -> RefreshToken:
    return RefreshToken(
        id=row["id"],
        user_id=row["user_id"],
        token_hash=row["token_hash"],
        family_id=row["family_id"],
        expires_at=datetime.fromisoformat(row["expires_at"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        revoked_at=datetime.fromisoformat(row["revoked_at"]) if row["revoked_at"] else None,
        replaced_by=row["replaced_by"],
    )


class SqliteTokenRepository(TokenRepository, JtiDenylistRepository):
    """Combines refresh-token storage and the JWT jti denylist in one
    adapter, since both are small auxiliary auth tables backed by the same
    SQLite connection - matching golang-api's single TokenRepository, which
    also exposes IsJTIDenylisted/DenylistJTI alongside the refresh-token
    methods."""

    def __init__(self, db: Database):
        self._db = db

    async def create(self, token: RefreshToken) -> None:
        await run_sync(
            self._db.execute,
            """INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                token.id,
                token.user_id,
                token.token_hash,
                token.family_id,
                token.expires_at.isoformat(),
                token.created_at.isoformat(),
            ),
        )

    async def find_by_hash(self, token_hash: str) -> Optional[RefreshToken]:
        row = await run_sync(
            self._db.query_one, "SELECT * FROM refresh_tokens WHERE token_hash = ?", (token_hash,)
        )
        return _row_to_token(row) if row else None

    async def revoke_if_active(self, token_id: str, replaced_by: Optional[str]) -> bool:
        cur = await run_sync(
            self._db.execute,
            "UPDATE refresh_tokens SET revoked_at = ?, replaced_by = ? WHERE id = ? AND revoked_at IS NULL",
            (datetime.now(timezone.utc).isoformat(), replaced_by, token_id),
        )
        return cur.rowcount == 1

    async def revoke_all_for_user(self, user_id: str) -> None:
        await run_sync(
            self._db.execute,
            "UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (datetime.now(timezone.utc).isoformat(), user_id),
        )

    async def revoke_family(self, family_id: str) -> None:
        await run_sync(
            self._db.execute,
            "UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL",
            (datetime.now(timezone.utc).isoformat(), family_id),
        )

    async def denylist(self, jti: str, expires_at: datetime) -> None:
        await run_sync(
            self._db.execute,
            "INSERT OR REPLACE INTO jti_denylist (jti, expires_at) VALUES (?, ?)",
            (jti, expires_at.isoformat()),
        )

    async def is_denylisted(self, jti: str) -> bool:
        row = await run_sync(self._db.query_one, "SELECT 1 FROM jti_denylist WHERE jti = ?", (jti,))
        return row is not None
