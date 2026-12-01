package persistence

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"golang-api/internal/domain"
)

type TokenRepository struct {
	db *sql.DB
}

func NewTokenRepository(db *sql.DB) *TokenRepository {
	return &TokenRepository{db: db}
}

func (r *TokenRepository) Create(ctx context.Context, t *domain.RefreshToken) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, revoked_at, replaced_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.UserID, t.TokenHash, t.FamilyID, t.ExpiresAt.Format(timeLayout), nullableTime(t.RevokedAt), nullableStr(t.ReplacedBy), t.CreatedAt.Format(timeLayout))
	return err
}

func (r *TokenRepository) FindByHash(ctx context.Context, hash string) (*domain.RefreshToken, error) {
	row := r.db.QueryRowContext(ctx, `SELECT id, user_id, token_hash, family_id, expires_at, revoked_at, replaced_by, created_at FROM refresh_tokens WHERE token_hash = ?`, hash)

	var t domain.RefreshToken
	var expiresAt, createdAt string
	var revokedAt, replacedBy sql.NullString

	err := row.Scan(&t.ID, &t.UserID, &t.TokenHash, &t.FamilyID, &expiresAt, &revokedAt, &replacedBy, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrInvalidToken
	}
	if err != nil {
		return nil, err
	}
	t.ExpiresAt, _ = time.Parse(timeLayout, expiresAt)
	t.CreatedAt, _ = time.Parse(timeLayout, createdAt)
	if revokedAt.Valid {
		rt, err := time.Parse(timeLayout, revokedAt.String)
		if err == nil {
			t.RevokedAt = &rt
		}
	}
	if replacedBy.Valid {
		v := replacedBy.String
		t.ReplacedBy = &v
	}
	return &t, nil
}

func (r *TokenRepository) RevokeIfActive(ctx context.Context, id string, replacedBy *string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at = ?, replaced_by = ? WHERE id = ? AND revoked_at IS NULL`,
		time.Now().Format(timeLayout), nullableStr(replacedBy), id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func (r *TokenRepository) RevokeAllForUser(ctx context.Context, userID string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
		time.Now().Format(timeLayout), userID)
	return err
}

func (r *TokenRepository) RevokeFamily(ctx context.Context, familyID string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`,
		time.Now().Format(timeLayout), familyID)
	return err
}

func (r *TokenRepository) DenylistJTI(ctx context.Context, jti string, expiresAt time.Time) error {
	_, err := r.db.ExecContext(ctx, `INSERT OR REPLACE INTO jti_denylist (jti, expires_at) VALUES (?, ?)`, jti, expiresAt.Format(timeLayout))
	return err
}

func (r *TokenRepository) IsJTIDenylisted(ctx context.Context, jti string) (bool, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM jti_denylist WHERE jti = ? AND expires_at > ?`, jti, time.Now().Format(timeLayout)).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func nullableStr(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}
