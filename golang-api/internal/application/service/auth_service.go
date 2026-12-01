// Package service implements the application/port/in use cases, depending
// only on application/port/out interfaces (hexagonal architecture).
package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"
	"unicode/utf8"

	in "golang-api/internal/application/port/in"
	"golang-api/internal/application/port/out"
	"golang-api/internal/domain"
)

const (
	maxFailuresBeforeLock = 5
	baseLockDuration       = 15 * time.Minute
	maxLockDuration        = 2 * time.Hour

	minPasswordLen = 12
	maxPasswordLen = 128
)

type AuthService struct {
	users    out.UserRepository
	tokens   out.TokenRepository
	hasher   out.PasswordHasher
	issuer   out.TokenIssuer
	events   out.EventPublisher
	clock    out.Clock
	refreshTTL time.Duration
}

func NewAuthService(users out.UserRepository, tokens out.TokenRepository, hasher out.PasswordHasher,
	issuer out.TokenIssuer, events out.EventPublisher, clock out.Clock, refreshTTL time.Duration) *AuthService {
	return &AuthService{
		users: users, tokens: tokens, hasher: hasher, issuer: issuer,
		events: events, clock: clock, refreshTTL: refreshTTL,
	}
}

var _ in.AuthUseCase = (*AuthService)(nil)

// validatePassword enforces the shared policy from docs-and-reports/CONTRACT.md: 12 to
// 128 characters (Unicode code points), no composition rules (NIST SP
// 800-63B).
func validatePassword(pw string) error {
	n := utf8.RuneCountInString(pw)
	if n < minPasswordLen || n > maxPasswordLen {
		return domain.ErrValidation
	}
	return nil
}

func validateEmail(email string) error {
	email = strings.TrimSpace(email)
	if email == "" || !strings.Contains(email, "@") || len(email) > 254 {
		return domain.ErrValidation
	}
	return nil
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	// RFC4122-ish formatting isn't required by the contract (TEXT UUID);
	// a random hex string with dashes is sufficient and avoids an extra
	// dependency.
	s := hex.EncodeToString(b)
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

func (s *AuthService) Register(ctx context.Context, in_ in.RegisterInput) (*in.RegisterOutput, error) {
	if err := validateEmail(in_.Email); err != nil {
		return nil, err
	}
	if err := validatePassword(in_.Password); err != nil {
		return nil, err
	}

	exists, err := s.users.ExistsByEmail(ctx, in_.Email)
	if err != nil {
		return nil, err
	}
	if exists {
		// Still hash the password before returning, to keep response timing
		// similar to the success path (anti user-enumeration).
		_, _ = s.hasher.Hash(in_.Password)
		return nil, domain.ErrEmailTaken
	}

	hash, err := s.hasher.Hash(in_.Password)
	if err != nil {
		return nil, err
	}

	u := &domain.User{
		ID:           newID(),
		Email:        strings.ToLower(in_.Email),
		PasswordHash: hash,
		Role:         domain.RoleUser,
		CreatedAt:    s.clock.Now(),
	}
	if err := s.users.Create(ctx, u); err != nil {
		return nil, err
	}

	s.events.Publish(domain.Event{
		Type:  domain.EventUserRegistered,
		Actor: u.ID,
		Details: map[string]any{"email": u.Email},
	})

	return &in.RegisterOutput{ID: u.ID, Email: u.Email, Role: u.Role}, nil
}

func (s *AuthService) Login(ctx context.Context, input in.LoginInput) (*in.TokenPairOutput, error) {
	now := s.clock.Now()

	user, err := s.users.FindByEmail(ctx, input.Email)
	if err != nil {
		// User doesn't exist: run the dummy hash comparison so response
		// timing matches the "wrong password" path, then return the same
		// generic error.
		s.hasher.Verify(input.Password, s.hasher.DummyHash())
		s.events.Publish(domain.Event{
			Type: domain.EventLoginFailed, Actor: "anonymous", IP: input.IP,
			Details: map[string]any{"email": input.Email, "reason": "no_such_user"},
		})
		return nil, domain.ErrInvalidCredentials
	}

	if user.IsLocked(now) {
		s.events.Publish(domain.Event{
			Type: domain.EventLoginFailed, Actor: user.ID, IP: input.IP,
			Details: map[string]any{"reason": "locked"},
		})
		return nil, &in.LockedError{RetryAfterSeconds: int64(user.LockedUntil.Sub(now).Seconds()) + 1}
	}

	if !s.hasher.Verify(input.Password, user.PasswordHash) {
		failed, err := s.users.IncrementFailedAttempts(ctx, user.ID)
		if err != nil {
			return nil, err
		}
		// Only the request whose increment lands exactly on a multiple of
		// the threshold applies the lock, so parallel failures lock once.
		if failed >= maxFailuresBeforeLock && failed%maxFailuresBeforeLock == 0 {
			cycle := failed / maxFailuresBeforeLock
			dur := baseLockDuration
			for i := 1; i < cycle; i++ {
				dur *= 2
				if dur >= maxLockDuration {
					dur = maxLockDuration
					break
				}
			}
			if err := s.users.SetLockedUntil(ctx, user.ID, now.Add(dur)); err != nil {
				return nil, err
			}

			s.events.Publish(domain.Event{
				Type: domain.EventAccountLocked, Actor: user.ID, IP: input.IP,
				Details: map[string]any{"lock_duration_seconds": dur.Seconds(), "failed_attempts": failed},
			})
			return nil, &in.LockedError{RetryAfterSeconds: int64(dur.Seconds())}
		}

		s.events.Publish(domain.Event{
			Type: domain.EventLoginFailed, Actor: user.ID, IP: input.IP,
			Details: map[string]any{"failed_attempts": failed},
		})
		return nil, domain.ErrInvalidCredentials
	}

	// Success: reset failure counters.
	user.FailedAttempts = 0
	user.LockedUntil = nil
	if err := s.users.Update(ctx, user); err != nil {
		return nil, err
	}

	pair, err := s.issueTokenPair(ctx, user, newID())
	if err != nil {
		return nil, err
	}

	s.events.Publish(domain.Event{
		Type: domain.EventLoginSucceeded, Actor: user.ID, IP: input.IP,
	})

	return pair, nil
}

func (s *AuthService) issueTokenPair(ctx context.Context, user *domain.User, familyID string) (*in.TokenPairOutput, error) {
	return s.issueTokenPairWithID(ctx, user, familyID, newID())
}

func (s *AuthService) Refresh(ctx context.Context, input in.RefreshInput) (*in.TokenPairOutput, error) {
	hashed := hashToken(input.RefreshToken)
	rt, err := s.tokens.FindByHash(ctx, hashed)
	if err != nil {
		return nil, domain.ErrInvalidToken
	}

	now := s.clock.Now()

	if rt.RevokedAt != nil {
		// Reuse of an already-rotated/revoked token: revoke the whole
		// family and alert.
		_ = s.tokens.RevokeFamily(ctx, rt.FamilyID)
		s.events.Publish(domain.Event{
			Type: domain.EventTokenReuseDetect, Actor: rt.UserID, IP: input.IP,
			Details: map[string]any{"family_id": rt.FamilyID},
		})
		return nil, domain.ErrTokenReuseDetected
	}

	if rt.ExpiresAt.Before(now) {
		return nil, domain.ErrTokenExpired
	}

	user, err := s.users.FindByID(ctx, rt.UserID)
	if err != nil {
		return nil, domain.ErrInvalidToken
	}

	// Rotate: claim the old token with a conditional revoke first. If a
	// concurrent request already rotated it, this one lost the race and is
	// treated exactly like reuse of a revoked token.
	newRTID := newID()
	claimed, err := s.tokens.RevokeIfActive(ctx, rt.ID, &newRTID)
	if err != nil {
		return nil, err
	}
	if !claimed {
		_ = s.tokens.RevokeFamily(ctx, rt.FamilyID)
		s.events.Publish(domain.Event{
			Type: domain.EventTokenReuseDetect, Actor: rt.UserID, IP: input.IP,
			Details: map[string]any{"family_id": rt.FamilyID},
		})
		return nil, domain.ErrTokenReuseDetected
	}

	return s.issueTokenPairWithID(ctx, user, rt.FamilyID, newRTID)
}

// issueTokenPairWithID issues a new access token plus a refresh token stored
// under the given id (the id the rotated token now points to via replaced_by).
func (s *AuthService) issueTokenPairWithID(ctx context.Context, user *domain.User, familyID, rtID string) (*in.TokenPairOutput, error) {
	accessToken, _, exp, err := s.issuer.IssueAccessToken(user.ID, user.Role)
	if err != nil {
		return nil, err
	}

	plainRefresh, hashedRefresh, err := newRefreshTokenPair()
	if err != nil {
		return nil, err
	}

	rt := &domain.RefreshToken{
		ID:        rtID,
		UserID:    user.ID,
		TokenHash: hashedRefresh,
		FamilyID:  familyID,
		ExpiresAt: s.clock.Now().Add(s.refreshTTL),
		CreatedAt: s.clock.Now(),
	}
	if err := s.tokens.Create(ctx, rt); err != nil {
		return nil, err
	}

	return &in.TokenPairOutput{
		AccessToken:  accessToken,
		RefreshToken: plainRefresh,
		ExpiresIn:    int64(exp.Sub(s.clock.Now()).Seconds()),
	}, nil
}

func (s *AuthService) Logout(ctx context.Context, accessToken string) error {
	claims, err := s.issuer.ValidateAccessToken(accessToken)
	if err != nil {
		return domain.ErrInvalidToken
	}

	if err := s.tokens.DenylistJTI(ctx, claims.JTI, claims.Expiry); err != nil {
		return err
	}
	// The access token carries no refresh family, so revoke every active
	// refresh token of the user (same behavior as java-api/csharp-api).
	// Otherwise the 7-day refresh token keeps minting access tokens.
	return s.tokens.RevokeAllForUser(ctx, claims.Subject)
}

// newRefreshTokenPair is overridden in tests via package-level indirection
// is avoided; instead we call into the security package through an
// interface-free helper kept here to avoid an import cycle. The real
// implementation lives in adapter/out/security but to keep the service
// layer free of adapter imports, hashing is duplicated via sha256 directly.
func newRefreshTokenPair() (plain string, hashed string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	plain = base64.RawURLEncoding.EncodeToString(b)
	hashed = hashToken(plain)
	return plain, hashed, nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
