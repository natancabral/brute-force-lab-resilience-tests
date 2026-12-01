package persistence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang-api/internal/domain"
)

type ProductRepository struct {
	db *sql.DB
}

func NewProductRepository(db *sql.DB) *ProductRepository {
	return &ProductRepository{db: db}
}

func (r *ProductRepository) FindByID(ctx context.Context, id string) (*domain.Product, error) {
	row := r.db.QueryRowContext(ctx, `SELECT id, sku, name, description, price_cents, stock, active, owner_id, created_at, updated_at, version FROM products WHERE id = ?`, id)
	return scanProduct(row)
}

func scanProduct(row *sql.Row) (*domain.Product, error) {
	var p domain.Product
	var active int
	var createdAt, updatedAt string

	err := row.Scan(&p.ID, &p.SKU, &p.Name, &p.Description, &p.PriceCents, &p.Stock, &active, &p.OwnerID, &createdAt, &updatedAt, &p.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrProductNotFound
	}
	if err != nil {
		return nil, err
	}
	p.Active = active != 0
	p.CreatedAt, _ = time.Parse(timeLayout, createdAt)
	p.UpdatedAt, _ = time.Parse(timeLayout, updatedAt)
	return &p, nil
}

func (r *ProductRepository) Create(ctx context.Context, p *domain.Product) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO products (id, sku, name, description, price_cents, stock, active, owner_id, created_at, updated_at, version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.SKU, p.Name, p.Description, p.PriceCents, p.Stock, boolToInt(p.Active), p.OwnerID,
		p.CreatedAt.Format(timeLayout), p.UpdatedAt.Format(timeLayout), p.Version)
	return err
}

// Update performs an optimistic-lock update: the WHERE clause requires the
// row's current version to equal p.Version (the version prior to this
// change); the caller is expected to have already incremented p.Version
// and p.UpdatedAt before calling.
func (r *ProductRepository) Update(ctx context.Context, p *domain.Product) error {
	prevVersion := p.Version - 1
	res, err := r.db.ExecContext(ctx, `UPDATE products SET sku = ?, name = ?, description = ?, price_cents = ?, stock = ?, active = ?, updated_at = ?, version = ?
		WHERE id = ? AND version = ?`,
		p.SKU, p.Name, p.Description, p.PriceCents, p.Stock, boolToInt(p.Active), p.UpdatedAt.Format(timeLayout), p.Version,
		p.ID, prevVersion)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		// Either the product doesn't exist, or the version didn't match.
		existing, ferr := r.FindByID(ctx, p.ID)
		if ferr != nil {
			return ferr
		}
		if existing.Version != prevVersion {
			return domain.ErrVersionConflict
		}
		return domain.ErrProductNotFound
	}
	return nil
}

func (r *ProductRepository) Delete(ctx context.Context, id string) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM products WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrProductNotFound
	}
	return nil
}

func (r *ProductRepository) Search(ctx context.Context, q string, page, size int) ([]domain.Product, int64, error) {
	if size <= 0 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	if page < 0 {
		page = 0
	}
	offset := page * size

	var (
		rows *sql.Rows
		err  error
		total int64
	)

	if strings.TrimSpace(q) == "" {
		if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM products`).Scan(&total); err != nil {
			return nil, 0, err
		}
		rows, err = r.db.QueryContext(ctx, `SELECT id, sku, name, description, price_cents, stock, active, owner_id, created_at, updated_at, version
			FROM products ORDER BY created_at DESC LIMIT ? OFFSET ?`, size, offset)
	} else {
		like := "%" + q + "%"
		if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM products WHERE name LIKE ? OR sku LIKE ?`, like, like).Scan(&total); err != nil {
			return nil, 0, err
		}
		rows, err = r.db.QueryContext(ctx, `SELECT id, sku, name, description, price_cents, stock, active, owner_id, created_at, updated_at, version
			FROM products WHERE name LIKE ? OR sku LIKE ? ORDER BY created_at DESC LIMIT ? OFFSET ?`, like, like, size, offset)
	}
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var items []domain.Product
	for rows.Next() {
		var p domain.Product
		var active int
		var createdAt, updatedAt string
		if err := rows.Scan(&p.ID, &p.SKU, &p.Name, &p.Description, &p.PriceCents, &p.Stock, &active, &p.OwnerID, &createdAt, &updatedAt, &p.Version); err != nil {
			return nil, 0, err
		}
		p.Active = active != 0
		p.CreatedAt, _ = time.Parse(timeLayout, createdAt)
		p.UpdatedAt, _ = time.Parse(timeLayout, updatedAt)
		items = append(items, p)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func (r *ProductRepository) ExistsBySKU(ctx context.Context, sku string) (bool, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM products WHERE sku = ?`, sku).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

var _ = fmt.Sprintf
