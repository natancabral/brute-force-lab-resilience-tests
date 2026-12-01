from __future__ import annotations

from datetime import datetime
from typing import Optional

from app.adapters.persistence.db import Database, run_sync
from app.application.ports.out_ports import ProductRepository
from app.domain.models import Product


def _row_to_product(row) -> Product:
    return Product(
        id=row["id"],
        sku=row["sku"],
        name=row["name"],
        description=row["description"],
        price_cents=row["price_cents"],
        stock=row["stock"],
        active=bool(row["active"]),
        owner_id=row["owner_id"],
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
        version=row["version"],
    )


class SqliteProductRepository(ProductRepository):
    def __init__(self, db: Database):
        self._db = db

    async def create(self, product: Product) -> None:
        await run_sync(
            self._db.execute,
            """INSERT INTO products (id, sku, name, description, price_cents, stock, active,
                                      owner_id, created_at, updated_at, version)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                product.id,
                product.sku,
                product.name,
                product.description,
                product.price_cents,
                product.stock,
                1 if product.active else 0,
                product.owner_id,
                product.created_at.isoformat(),
                product.updated_at.isoformat(),
                product.version,
            ),
        )

    async def find_by_id(self, product_id: str) -> Optional[Product]:
        row = await run_sync(self._db.query_one, "SELECT * FROM products WHERE id = ?", (product_id,))
        return _row_to_product(row) if row else None

    async def exists_by_sku(self, sku: str) -> bool:
        row = await run_sync(self._db.query_one, "SELECT 1 FROM products WHERE sku = ?", (sku,))
        return row is not None

    async def update(self, product: Product, expected_version: int) -> bool:
        cur = await run_sync(
            self._db.execute,
            """UPDATE products SET sku = ?, name = ?, description = ?, price_cents = ?, stock = ?,
                                     active = ?, updated_at = ?, version = ?
               WHERE id = ? AND version = ?""",
            (
                product.sku,
                product.name,
                product.description,
                product.price_cents,
                product.stock,
                1 if product.active else 0,
                product.updated_at.isoformat(),
                product.version,
                product.id,
                expected_version,
            ),
        )
        return cur.rowcount > 0

    async def delete(self, product_id: str) -> None:
        await run_sync(self._db.execute, "DELETE FROM products WHERE id = ?", (product_id,))

    async def search(self, q: str, page: int, size: int) -> tuple[list[Product], int]:
        offset = page * size
        if q:
            like = f"%{q}%"
            rows = await run_sync(
                self._db.query_all,
                """SELECT * FROM products WHERE name LIKE ? OR sku LIKE ?
                   ORDER BY created_at DESC LIMIT ? OFFSET ?""",
                (like, like, size, offset),
            )
            total_row = await run_sync(
                self._db.query_one,
                "SELECT COUNT(*) AS c FROM products WHERE name LIKE ? OR sku LIKE ?",
                (like, like),
            )
        else:
            rows = await run_sync(
                self._db.query_all,
                "SELECT * FROM products ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (size, offset),
            )
            total_row = await run_sync(self._db.query_one, "SELECT COUNT(*) AS c FROM products")

        items = [_row_to_product(r) for r in rows]
        total = total_row["c"] if total_row else 0
        return items, total
