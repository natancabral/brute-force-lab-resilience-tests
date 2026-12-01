use std::sync::Arc;

use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension};

use super::{db_err, fmt_time, parse_time, Db};
use crate::application::port::outbound::TokenRepository;
use crate::domain::{DomainResult, RefreshToken};

pub struct SqliteTokenRepository {
    db: Arc<Db>,
}

impl SqliteTokenRepository {
    pub fn new(db: Arc<Db>) -> Self {
        SqliteTokenRepository { db }
    }
}

impl TokenRepository for SqliteTokenRepository {
    fn create(&self, t: &RefreshToken) -> DomainResult<()> {
        self.db
            .conn()
            .execute(
                "INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, revoked_at, replaced_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    t.id,
                    t.user_id,
                    t.token_hash,
                    t.family_id,
                    fmt_time(t.expires_at),
                    t.revoked_at.map(fmt_time),
                    t.replaced_by,
                    fmt_time(t.created_at)
                ],
            )
            .map(|_| ())
            .map_err(db_err)
    }

    fn find_by_hash(&self, hash: &str) -> DomainResult<Option<RefreshToken>> {
        self.db
            .conn()
            .query_row(
                "SELECT id, user_id, token_hash, family_id, expires_at, revoked_at, replaced_by, created_at
                 FROM refresh_tokens WHERE token_hash = ?1",
                [hash],
                |r| {
                    let expires_at: String = r.get(4)?;
                    let revoked_at: Option<String> = r.get(5)?;
                    let created_at: String = r.get(7)?;
                    Ok(RefreshToken {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        token_hash: r.get(2)?,
                        family_id: r.get(3)?,
                        expires_at: parse_time(&expires_at),
                        revoked_at: revoked_at.as_deref().map(parse_time),
                        replaced_by: r.get(6)?,
                        created_at: parse_time(&created_at),
                    })
                },
            )
            .optional()
            .map_err(db_err)
    }

    fn revoke_if_active(&self, id: &str, replaced_by: &str) -> DomainResult<bool> {
        let n = self
            .db
            .conn()
            .execute(
                "UPDATE refresh_tokens SET revoked_at = ?1, replaced_by = ?2 WHERE id = ?3 AND revoked_at IS NULL",
                params![fmt_time(Utc::now()), replaced_by, id],
            )
            .map_err(db_err)?;
        Ok(n == 1)
    }

    fn revoke_family(&self, family_id: &str) -> DomainResult<()> {
        self.db
            .conn()
            .execute(
                "UPDATE refresh_tokens SET revoked_at = ?1 WHERE family_id = ?2 AND revoked_at IS NULL",
                params![fmt_time(Utc::now()), family_id],
            )
            .map(|_| ())
            .map_err(db_err)
    }

    fn revoke_all_for_user(&self, user_id: &str) -> DomainResult<()> {
        self.db
            .conn()
            .execute(
                "UPDATE refresh_tokens SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL",
                params![fmt_time(Utc::now()), user_id],
            )
            .map(|_| ())
            .map_err(db_err)
    }

    fn denylist_jti(&self, jti: &str, expires_at: DateTime<Utc>) -> DomainResult<()> {
        self.db
            .conn()
            .execute(
                "INSERT OR REPLACE INTO jti_denylist (jti, expires_at) VALUES (?1, ?2)",
                params![jti, fmt_time(expires_at)],
            )
            .map(|_| ())
            .map_err(db_err)
    }

    fn is_jti_denylisted(&self, jti: &str) -> DomainResult<bool> {
        self.db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM jti_denylist WHERE jti = ?1 AND expires_at > ?2",
                params![jti, fmt_time(Utc::now())],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .map_err(db_err)
    }
}
