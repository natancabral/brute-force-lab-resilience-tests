use std::sync::Arc;

use rusqlite::params;

use super::{db_err, fmt_time, Db};
use crate::application::port::outbound::AuditRepository;
use crate::domain::{AuditEvent, DomainResult};

pub struct SqliteAuditRepository {
    db: Arc<Db>,
}

impl SqliteAuditRepository {
    pub fn new(db: Arc<Db>) -> Self {
        SqliteAuditRepository { db }
    }
}

impl AuditRepository for SqliteAuditRepository {
    fn insert(&self, e: &AuditEvent) -> DomainResult<()> {
        self.db
            .conn()
            .execute(
                "INSERT INTO audit_events (id, type, actor, ip, details, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![e.id, e.kind, e.actor, e.ip, e.details, fmt_time(e.created_at)],
            )
            .map(|_| ())
            .map_err(db_err)
    }
}
