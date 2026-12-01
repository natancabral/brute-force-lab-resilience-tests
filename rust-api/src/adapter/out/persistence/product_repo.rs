use std::sync::Arc;

use rusqlite::{params, OptionalExtension, Row};

use super::{db_err, fmt_time, is_unique_violation, parse_time, Db};
use crate::application::port::outbound::ProductRepository;
use crate::domain::{DomainError, DomainResult, Product};

const COLUMNS: &str =
    "id, sku, name, description, price_cents, stock, active, owner_id, created_at, updated_at, version";

pub struct SqliteProductRepository {
    db: Arc<Db>,
}

impl SqliteProductRepository {
    pub fn new(db: Arc<Db>) -> Self {
        SqliteProductRepository { db }
    }
}

fn map_product(r: &Row<'_>) -> rusqlite::Result<Product> {
    let created_at: String = r.get(8)?;
    let updated_at: String = r.get(9)?;
    Ok(Product {
        id: r.get(0)?,
        sku: r.get(1)?,
        name: r.get(2)?,
        description: r.get(3)?,
        price_cents: r.get(4)?,
        stock: r.get(5)?,
        active: r.get::<_, i64>(6)? != 0,
        owner_id: r.get(7)?,
        created_at: parse_time(&created_at),
        updated_at: parse_time(&updated_at),
        version: r.get(10)?,
    })
}

fn sku_err(e: rusqlite::Error) -> DomainError {
    if is_unique_violation(&e) {
        DomainError::SkuTaken
    } else {
        db_err(e)
    }
}

impl ProductRepository for SqliteProductRepository {
    fn find_by_id(&self, id: &str) -> DomainResult<Option<Product>> {
        let sql = format!("SELECT {COLUMNS} FROM products WHERE id = ?1");
        self.db.conn().query_row(&sql, [id], map_product).optional().map_err(db_err)
    }

    fn create(&self, p: &Product) -> DomainResult<()> {
        let sql = format!("INSERT INTO products ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)");
        self.db
            .conn()
            .execute(
                &sql,
                params![
                    p.id,
                    p.sku,
                    p.name,
                    p.description,
                    p.price_cents,
                    p.stock,
                    p.active as i64,
                    p.owner_id,
                    fmt_time(p.created_at),
                    fmt_time(p.updated_at),
                    p.version
                ],
            )
            .map(|_| ())
            .map_err(sku_err)
    }

    fn update(&self, p: &Product, expected_version: i64) -> DomainResult<()> {
        let conn = self.db.conn();
        let n = conn
            .execute(
                "UPDATE products SET sku = ?1, name = ?2, description = ?3, price_cents = ?4, stock = ?5,
                 active = ?6, updated_at = ?7, version = ?8 WHERE id = ?9 AND version = ?10",
                params![
                    p.sku,
                    p.name,
                    p.description,
                    p.price_cents,
                    p.stock,
                    p.active as i64,
                    fmt_time(p.updated_at),
                    p.version,
                    p.id,
                    expected_version
                ],
            )
            .map_err(sku_err)?;
        if n == 1 {
            return Ok(());
        }
        let exists: i64 = conn
            .query_row("SELECT COUNT(*) FROM products WHERE id = ?1", [&p.id], |r| r.get(0))
            .map_err(db_err)?;
        Err(if exists > 0 { DomainError::VersionConflict } else { DomainError::ProductNotFound })
    }

    fn delete(&self, id: &str) -> DomainResult<()> {
        let n = self.db.conn().execute("DELETE FROM products WHERE id = ?1", [id]).map_err(db_err)?;
        if n == 0 {
            return Err(DomainError::ProductNotFound);
        }
        Ok(())
    }

    fn search(&self, q: &str, page: i64, size: i64) -> DomainResult<(Vec<Product>, i64)> {
        let conn = self.db.conn();
        let offset = page * size;
        let q = q.trim();
        let (total, items) = if q.is_empty() {
            let total: i64 = conn.query_row("SELECT COUNT(*) FROM products", [], |r| r.get(0)).map_err(db_err)?;
            let sql = format!("SELECT {COLUMNS} FROM products ORDER BY created_at DESC LIMIT ?1 OFFSET ?2");
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            let items = stmt
                .query_map(params![size, offset], map_product)
                .map_err(db_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(db_err)?;
            (total, items)
        } else {
            // Escape LIKE wildcards so the search term matches literally.
            let escaped = q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
            let like = format!("%{escaped}%");
            let filter = "name LIKE ?1 ESCAPE '\\' OR sku LIKE ?1 ESCAPE '\\'";
            let total: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM products WHERE {filter}"), [&like], |r| r.get(0))
                .map_err(db_err)?;
            let sql = format!(
                "SELECT {COLUMNS} FROM products WHERE {filter} ORDER BY created_at DESC LIMIT ?2 OFFSET ?3"
            );
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            let items = stmt
                .query_map(params![like, size, offset], map_product)
                .map_err(db_err)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(db_err)?;
            (total, items)
        };
        Ok((items, total))
    }

    fn exists_by_sku(&self, sku: &str) -> DomainResult<bool> {
        self.db
            .conn()
            .query_row("SELECT COUNT(*) FROM products WHERE sku = ?1", [sku], |r| r.get::<_, i64>(0))
            .map(|n| n > 0)
            .map_err(db_err)
    }
}
