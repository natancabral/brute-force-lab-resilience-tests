//! SQLite implementations of the repository ports (rusqlite, bundled
//! SQLite). One connection behind a mutex: SQLite has a single writer, so
//! serializing here avoids "database is locked" instead of retrying.

mod audit_repo;
mod db;
mod product_repo;
mod token_repo;
mod user_repo;

pub use audit_repo::SqliteAuditRepository;
pub use db::Db;
pub use product_repo::SqliteProductRepository;
pub use token_repo::SqliteTokenRepository;
pub use user_repo::SqliteUserRepository;

use chrono::{DateTime, SecondsFormat, Utc};

use crate::domain::DomainError;

/// Fixed-width UTC timestamps, so text comparison in SQL orders correctly.
pub(crate) fn fmt_time(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub(crate) fn parse_time(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).map(|t| t.with_timezone(&Utc)).unwrap_or_default()
}

pub(crate) fn db_err(e: rusqlite::Error) -> DomainError {
    DomainError::Internal(format!("sqlite: {e}"))
}

pub(crate) fn is_unique_violation(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(f, _)
            if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                || f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
    )
}
