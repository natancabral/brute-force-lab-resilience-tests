package domain

import "time"

// RefreshToken mirrors the `refresh_tokens` table. The plaintext token value
// is never stored — only its SHA-256 hash.
type RefreshToken struct {
	ID          string
	UserID      string
	TokenHash   string
	FamilyID    string
	ExpiresAt   time.Time
	RevokedAt   *time.Time
	ReplacedBy  *string
	CreatedAt   time.Time
}

// IsActive reports whether the token is neither expired nor revoked.
func (t *RefreshToken) IsActive(now time.Time) bool {
	return t.RevokedAt == nil && t.ExpiresAt.After(now)
}
