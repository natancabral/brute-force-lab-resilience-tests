package domain

import "time"

// Role is the RBAC role assigned to a user.
type Role string

const (
	RoleAdmin Role = "ADMIN"
	RoleUser  Role = "USER"
)

// User mirrors the `users` table defined in docs-and-reports/CONTRACT.md.
type User struct {
	ID             string
	Email          string // stored lower-cased; uniqueness is case-insensitive
	PasswordHash   string
	Role           Role
	FailedAttempts int
	LockedUntil    *time.Time
	CreatedAt      time.Time
}

// IsLocked reports whether the account is currently locked, given "now".
func (u *User) IsLocked(now time.Time) bool {
	return u.LockedUntil != nil && u.LockedUntil.After(now)
}
