package persistence

import (
	"context"
	"database/sql"

	"golang-api/internal/domain"
)

// AuditRepository implements events.Sink, persisting AuditEvent rows.
type AuditRepository struct {
	db *sql.DB
}

func NewAuditRepository(db *sql.DB) *AuditRepository {
	return &AuditRepository{db: db}
}

func (r *AuditRepository) Insert(ctx context.Context, e *domain.AuditEvent) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO audit_events (id, type, actor, ip, details, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		e.ID, e.Type, e.Actor, e.IP, e.Details, e.CreatedAt.Format(timeLayout))
	return err
}
