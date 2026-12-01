package persistence

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"golang-api/internal/domain"
)

type UserRepository struct {
	db *sql.DB
}

func NewUserRepository(db *sql.DB) *UserRepository {
	return &UserRepository{db: db}
}

const timeLayout = time.RFC3339Nano

func (r *UserRepository) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	email = strings.ToLower(email)
	row := r.db.QueryRowContext(ctx, `SELECT id, email, password_hash, role, failed_attempts, locked_until, created_at FROM users WHERE email = ?`, email)
	return scanUser(row)
}

func (r *UserRepository) FindByID(ctx context.Context, id string) (*domain.User, error) {
	row := r.db.QueryRowContext(ctx, `SELECT id, email, password_hash, role, failed_attempts, locked_until, created_at FROM users WHERE id = ?`, id)
	return scanUser(row)
}

func scanUser(row *sql.Row) (*domain.User, error) {
	var u domain.User
	var role string
	var lockedUntil sql.NullString
	var createdAt string

	err := row.Scan(&u.ID, &u.Email, &u.PasswordHash, &role, &u.FailedAttempts, &lockedUntil, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrUserNotFound
	}
	if err != nil {
		return nil, err
	}
	u.Role = domain.Role(role)
	u.CreatedAt, _ = time.Parse(timeLayout, createdAt)
	if lockedUntil.Valid {
		t, err := time.Parse(timeLayout, lockedUntil.String)
		if err == nil {
			u.LockedUntil = &t
		}
	}
	return &u, nil
}

func (r *UserRepository) Create(ctx context.Context, u *domain.User) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO users (id, email, password_hash, role, failed_attempts, locked_until, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		u.ID, strings.ToLower(u.Email), u.PasswordHash, string(u.Role), u.FailedAttempts, nullableTime(u.LockedUntil), u.CreatedAt.Format(timeLayout))
	return err
}

func (r *UserRepository) Update(ctx context.Context, u *domain.User) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET password_hash = ?, role = ?, failed_attempts = ?, locked_until = ? WHERE id = ?`,
		u.PasswordHash, string(u.Role), u.FailedAttempts, nullableTime(u.LockedUntil), u.ID)
	return err
}

func (r *UserRepository) IncrementFailedAttempts(ctx context.Context, id string) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = ? RETURNING failed_attempts`, id).Scan(&n)
	return n, err
}

func (r *UserRepository) SetLockedUntil(ctx context.Context, id string, until time.Time) error {
	_, err := r.db.ExecContext(ctx, `UPDATE users SET locked_until = ? WHERE id = ?`, until.Format(timeLayout), id)
	return err
}

func (r *UserRepository) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	var count int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE email = ?`, strings.ToLower(email)).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func nullableTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.Format(timeLayout)
}
