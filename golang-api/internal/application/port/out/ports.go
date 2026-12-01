// Package out declares the "driven" ports: interfaces implemented by
// adapters in internal/adapter/out/*. Services in application/service only
// depend on these interfaces, never on concrete adapters, so adapters stay
// swappable and mockable in tests.
package out

import (
	"context"
	"time"

	"golang-api/internal/domain"
)

// UserRepository persists and retrieves User aggregates.
type UserRepository interface {
	FindByEmail(ctx context.Context, email string) (*domain.User, error)
	FindByID(ctx context.Context, id string) (*domain.User, error)
	Create(ctx context.Context, u *domain.User) error
	Update(ctx context.Context, u *domain.User) error
	ExistsByEmail(ctx context.Context, email string) (bool, error)
	// IncrementFailedAttempts adds one failure in a single conditional write
	// and returns the new count, so concurrent wrong-password attempts can't
	// read the same value and lose increments.
	IncrementFailedAttempts(ctx context.Context, id string) (int, error)
	// SetLockedUntil writes only the lock deadline, leaving the (atomically
	// maintained) failure counter untouched.
	SetLockedUntil(ctx context.Context, id string, until time.Time) error
}

// ProductRepository persists and retrieves Product aggregates.
type ProductRepository interface {
	FindByID(ctx context.Context, id string) (*domain.Product, error)
	Create(ctx context.Context, p *domain.Product) error
	// Update performs an optimistic-lock update: it only succeeds if the
	// stored version matches p.Version (pre-increment), and bumps Version.
	Update(ctx context.Context, p *domain.Product) error
	Delete(ctx context.Context, id string) error
	Search(ctx context.Context, q string, page, size int) ([]domain.Product, int64, error)
	ExistsBySKU(ctx context.Context, sku string) (bool, error)
}

// TokenRepository persists refresh-token records and the access-token jti
// denylist.
type TokenRepository interface {
	Create(ctx context.Context, t *domain.RefreshToken) error
	FindByHash(ctx context.Context, hash string) (*domain.RefreshToken, error)
	// RevokeIfActive revokes the token only if it is still active, in one
	// conditional write. It returns false when another request already
	// revoked/rotated it, which the caller must treat as reuse.
	RevokeIfActive(ctx context.Context, id string, replacedBy *string) (bool, error)
	RevokeFamily(ctx context.Context, familyID string) error
	RevokeAllForUser(ctx context.Context, userID string) error

	DenylistJTI(ctx context.Context, jti string, expiresAt time.Time) error
	IsJTIDenylisted(ctx context.Context, jti string) (bool, error)
}

// PasswordHasher hashes and verifies passwords (Argon2id).
type PasswordHasher interface {
	Hash(password string) (string, error)
	// Verify performs a constant-time comparison. Implementations must
	// internally still spend comparable time when no hash is supplied
	// (dummy-hash path), handled by the caller using DummyHash.
	Verify(password, encodedHash string) bool
	// DummyHash returns a fixed, valid-looking encoded hash used to defeat
	// user-enumeration timing attacks when the user does not exist.
	DummyHash() string
}

// Claims carries the validated contents of an access token.
type Claims struct {
	Subject string
	Role    string
	JTI     string
	IssuedAt time.Time
	Expiry   time.Time
}

// TokenIssuer issues and validates EdDSA-signed access tokens.
type TokenIssuer interface {
	IssueAccessToken(userID string, role domain.Role) (token string, jti string, expiresAt time.Time, err error)
	ValidateAccessToken(token string) (*Claims, error)
}

// EventPublisher publishes domain events onto the async bus. Publish must
// never block the caller; a full queue is dropped and logged.
type EventPublisher interface {
	Publish(evt domain.Event)
}

// Clock abstracts current time for testability.
type Clock interface {
	Now() time.Time
}

// RateLimiter is a token-bucket limiter keyed by an arbitrary string (IP,
// IP+route, IP+email, user id, ...).
type RateLimiter interface {
	// Allow consumes one token from the bucket identified by key, with the
	// given per-key capacity/refill rate. Returns whether the request is
	// allowed and, if not, how long to wait before retrying.
	Allow(key string, ratePerMin int, burst int) (allowed bool, retryAfter time.Duration)
}
