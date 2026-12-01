use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{params, Connection};

use super::db_err;
use crate::domain::DomainResult;

const MIGRATIONS: &[(&str, &str)] =
    &[("0001_init.sql", include_str!("../../../../migrations/0001_init.sql"))];

pub struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    /// Opens (creating if absent) `<data_dir>/shop.db`, applies the pragmas
    /// from docs/CONTRACT.md and runs the embedded migrations.
    pub fn open(data_dir: &Path) -> Result<Db, String> {
        std::fs::create_dir_all(data_dir).map_err(|e| format!("create data dir: {e}"))?;
        let conn = Connection::open(data_dir.join("shop.db")).map_err(|e| format!("open sqlite: {e}"))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA busy_timeout=5000;
             PRAGMA foreign_keys=ON;
             PRAGMA synchronous=NORMAL;",
        )
        .map_err(|e| format!("pragmas: {e}"))?;
        migrate(&conn).map_err(|e| format!("migrate: {e}"))?;
        Ok(Db { conn: Mutex::new(conn) })
    }

    pub fn conn(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock leaves the connection usable.
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn ping(&self) -> DomainResult<()> {
        self.conn().query_row("SELECT 1", [], |_| Ok(())).map_err(db_err)
    }
}

fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
        )",
    )?;
    for (name, sql) in MIGRATIONS {
        let applied: i64 =
            conn.query_row("SELECT COUNT(*) FROM schema_migrations WHERE version = ?1", [name], |r| r.get(0))?;
        if applied > 0 {
            continue;
        }
        conn.execute_batch("BEGIN")?;
        let res = conn
            .execute_batch(sql)
            .and_then(|_| conn.execute("INSERT INTO schema_migrations (version) VALUES (?1)", params![name]));
        match res {
            Ok(_) => conn.execute_batch("COMMIT")?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e);
            }
        }
    }
    Ok(())
}
