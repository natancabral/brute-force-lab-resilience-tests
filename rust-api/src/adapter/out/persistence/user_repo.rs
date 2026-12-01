use std::sync::Arc;

use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension, Row};

use super::{db_err, fmt_time, is_unique_violation, parse_time, Db};
use crate::application::port::outbound::UserRepository;
use crate::domain::{DomainError, DomainResult, Role, User};

const COLUMNS: &str = "id, email, password_hash, role, failed_attempts, locked_until, created_at";

pub struct SqliteUserRepository {
    db: Arc<Db>,
}

impl SqliteUserRepository {
    pub fn new(db: Arc<Db>) -> Self {
        SqliteUserRepository { db }
    }

    fn find_one(&self, where_clause: &str, arg: &str) -> DomainResult<Option<User>> {
        let sql = format!("SELECT {COLUMNS} FROM users WHERE {where_clause} = ?1");
        self.db.conn().query_row(&sql, [arg], map_user).optional().map_err(db_err)
    }
}

fn map_user(r: &Row<'_>) -> rusqlite::Result<User> {
    let role: String = r.get(3)?;
    let locked_until: Option<String> = r.get(5)?;
    let created_at: String = r.get(6)?;
    Ok(User {
        id: r.get(0)?,
        email: r.get(1)?,
        password_hash: r.get(2)?,
        role: Role::parse(&role),
        failed_attempts: r.get(4)?,
        locked_until: locked_until.as_deref().map(parse_time),
        created_at: parse_time(&created_at),
    })
}

impl UserRepository for SqliteUserRepository {
    fn find_by_email(&self, email: &str) -> DomainResult<Option<User>> {
        self.find_one("email", &email.to_lowercase())
    }

    fn find_by_id(&self, id: &str) -> DomainResult<Option<User>> {
        self.find_one("id", id)
    }

    fn create(&self, u: &User) -> DomainResult<()> {
        self.db
            .conn()
            .execute(
                "INSERT INTO users (id, email, password_hash, role, failed_attempts, locked_until, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    u.id,
                    u.email.to_lowercase(),
                    u.password_hash,
                    u.role.as_str(),
                    u.failed_attempts,
                    u.locked_until.map(fmt_time),
                    fmt_time(u.created_at)
                ],
            )
            .map(|_| ())
            .map_err(|e| if is_unique_violation(&e) { DomainError::EmailTaken } else { db_err(e) })
    }

    fn exists_by_email(&self, email: &str) -> DomainResult<bool> {
        self.db
            .conn()
            .query_row("SELECT COUNT(*) FROM users WHERE email = ?1", [email.to_lowercase()], |r| r.get::<_, i64>(0))
            .map(|n| n > 0)
            .map_err(db_err)
    }

    fn increment_failed_attempts(&self, id: &str) -> DomainResult<i64> {
        self.db
            .conn()
            .query_row(
                "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ?1 RETURNING failed_attempts",
                [id],
                |r| r.get(0),
            )
            .map_err(db_err)
    }

    fn set_locked_until(&self, id: &str, until: DateTime<Utc>) -> DomainResult<()> {
        self.db
            .conn()
            .execute("UPDATE users SET locked_until = ?1 WHERE id = ?2", params![fmt_time(until), id])
            .map(|_| ())
            .map_err(db_err)
    }

    fn reset_failures(&self, id: &str) -> DomainResult<()> {
        self.db
            .conn()
            .execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?1", [id])
            .map(|_| ())
            .map_err(db_err)
    }
}
