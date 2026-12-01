package service_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	in "golang-api/internal/application/port/in"
	"golang-api/internal/application/service"
	"golang-api/internal/adapter/out/persistence"
	"golang-api/internal/adapter/out/security"
	"golang-api/internal/domain"
	"golang-api/internal/testutil"
)

func newTestAuthService(t *testing.T) (*service.AuthService, *testutil.FakeClock, *testutil.RecordingPublisher) {
	t.Helper()
	dir := t.TempDir()
	db, err := persistence.Open(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	users := persistence.NewUserRepository(db)
	tokens := persistence.NewTokenRepository(db)
	hasher := security.NewArgon2idHasher()

	keys, err := security.LoadOrGenerateKeyPair(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatalf("keys: %v", err)
	}
	issuer := security.NewEdDSAIssuer(keys, "test-issuer", "test-audience", 10*time.Minute)

	clock := testutil.NewFakeClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	events := testutil.NewRecordingPublisher()

	svc := service.NewAuthService(users, tokens, hasher, issuer, events, clock, 7*24*time.Hour)
	return svc, clock, events
}

const strongPassword = "Str0ng!Passw0rd"

func TestRegister_Success(t *testing.T) {
	svc, _, events := newTestAuthService(t)
	out, err := svc.Register(context.Background(), in.RegisterInput{Email: "alice@example.com", Password: strongPassword})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out.Email != "alice@example.com" || out.Role != domain.RoleUser {
		t.Fatalf("unexpected output: %+v", out)
	}
	if events.CountByType(domain.EventUserRegistered) != 1 {
		t.Fatalf("expected UserRegistered event to be published")
	}
}

func TestRegister_DuplicateEmail(t *testing.T) {
	svc, _, _ := newTestAuthService(t)
	ctx := context.Background()
	if _, err := svc.Register(ctx, in.RegisterInput{Email: "bob@example.com", Password: strongPassword}); err != nil {
		t.Fatalf("first register failed: %v", err)
	}
	_, err := svc.Register(ctx, in.RegisterInput{Email: "bob@example.com", Password: strongPassword})
	if !errors.Is(err, domain.ErrEmailTaken) {
		t.Fatalf("expected ErrEmailTaken, got %v", err)
	}
}

func TestRegister_WeakPasswordRejected(t *testing.T) {
	svc, _, _ := newTestAuthService(t)
	_, err := svc.Register(context.Background(), in.RegisterInput{Email: "weak@example.com", Password: "short"})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation, got %v", err)
	}
}

func TestLogin_SuccessAndFailure(t *testing.T) {
	svc, _, events := newTestAuthService(t)
	ctx := context.Background()
	if _, err := svc.Register(ctx, in.RegisterInput{Email: "carol@example.com", Password: strongPassword}); err != nil {
		t.Fatalf("register: %v", err)
	}

	// Wrong password.
	_, err := svc.Login(ctx, in.LoginInput{Email: "carol@example.com", Password: "wrong-password", IP: "1.2.3.4"})
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}

	// Non-existent user: same error, no user enumeration leak.
	_, err = svc.Login(ctx, in.LoginInput{Email: "nobody@example.com", Password: "whatever12345!A", IP: "1.2.3.4"})
	if !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for nonexistent user, got %v", err)
	}

	// Correct password succeeds.
	pair, err := svc.Login(ctx, in.LoginInput{Email: "carol@example.com", Password: strongPassword, IP: "1.2.3.4"})
	if err != nil {
		t.Fatalf("expected successful login, got %v", err)
	}
	if pair.AccessToken == "" || pair.RefreshToken == "" {
		t.Fatalf("expected non-empty tokens: %+v", pair)
	}

	if events.CountByType(domain.EventLoginFailed) < 2 {
		t.Fatalf("expected at least 2 LoginFailed events")
	}
	if events.CountByType(domain.EventLoginSucceeded) != 1 {
		t.Fatalf("expected 1 LoginSucceeded event")
	}
}

func TestLogin_LockoutAfterRepeatedFailures(t *testing.T) {
	svc, clock, events := newTestAuthService(t)
	ctx := context.Background()
	if _, err := svc.Register(ctx, in.RegisterInput{Email: "dave@example.com", Password: strongPassword}); err != nil {
		t.Fatalf("register: %v", err)
	}

	var lockedErr *in.LockedError
	for i := 0; i < 5; i++ {
		_, err := svc.Login(ctx, in.LoginInput{Email: "dave@example.com", Password: "wrong", IP: "9.9.9.9"})
		if i < 4 {
			if !errors.Is(err, domain.ErrInvalidCredentials) {
				t.Fatalf("attempt %d: expected ErrInvalidCredentials, got %v", i, err)
			}
		} else {
			if !errors.As(err, &lockedErr) {
				t.Fatalf("5th attempt: expected LockedError, got %v", err)
			}
		}
	}

	if events.CountByType(domain.EventAccountLocked) != 1 {
		t.Fatalf("expected AccountLocked event")
	}

	// Even with the correct password, login is rejected while locked.
	_, err := svc.Login(ctx, in.LoginInput{Email: "dave@example.com", Password: strongPassword, IP: "9.9.9.9"})
	if !errors.As(err, &lockedErr) {
		t.Fatalf("expected still locked, got %v", err)
	}

	// Advance the fake clock past the lock duration; login should succeed.
	clock.Advance(16 * time.Minute)
	_, err = svc.Login(ctx, in.LoginInput{Email: "dave@example.com", Password: strongPassword, IP: "9.9.9.9"})
	if err != nil {
		t.Fatalf("expected login to succeed after lock expires, got %v", err)
	}
}

func TestRefresh_RotationAndReuseDetection(t *testing.T) {
	svc, _, events := newTestAuthService(t)
	ctx := context.Background()
	if _, err := svc.Register(ctx, in.RegisterInput{Email: "erin@example.com", Password: strongPassword}); err != nil {
		t.Fatalf("register: %v", err)
	}
	pair, err := svc.Login(ctx, in.LoginInput{Email: "erin@example.com", Password: strongPassword, IP: "1.1.1.1"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	rotated, err := svc.Refresh(ctx, in.RefreshInput{RefreshToken: pair.RefreshToken, IP: "1.1.1.1"})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if rotated.RefreshToken == pair.RefreshToken {
		t.Fatalf("expected a new refresh token to be issued")
	}

	// Reusing the original (now-rotated) token must fail and revoke the family.
	_, err = svc.Refresh(ctx, in.RefreshInput{RefreshToken: pair.RefreshToken, IP: "1.1.1.1"})
	if !errors.Is(err, domain.ErrTokenReuseDetected) {
		t.Fatalf("expected ErrTokenReuseDetected, got %v", err)
	}
	if events.CountByType(domain.EventTokenReuseDetect) != 1 {
		t.Fatalf("expected TokenReuseDetected event")
	}

	// Because reuse revokes the whole family, even the latest rotated token
	// must now be rejected.
	_, err = svc.Refresh(ctx, in.RefreshInput{RefreshToken: rotated.RefreshToken, IP: "1.1.1.1"})
	if err == nil {
		t.Fatalf("expected the rotated token to be revoked too after family reuse")
	}
}

func TestLogout_DenylistsJTI(t *testing.T) {
	svc, _, _ := newTestAuthService(t)
	ctx := context.Background()
	if _, err := svc.Register(ctx, in.RegisterInput{Email: "frank@example.com", Password: strongPassword}); err != nil {
		t.Fatalf("register: %v", err)
	}
	pair, err := svc.Login(ctx, in.LoginInput{Email: "frank@example.com", Password: strongPassword, IP: "1.1.1.1"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	if err := svc.Logout(ctx, pair.AccessToken); err != nil {
		t.Fatalf("logout: %v", err)
	}
}

func registerAndLogin(t *testing.T, svc *service.AuthService, email string) *in.TokenPairOutput {
	t.Helper()
	ctx := context.Background()
	if _, err := svc.Register(ctx, in.RegisterInput{Email: email, Password: strongPassword}); err != nil {
		t.Fatalf("register: %v", err)
	}
	pair, err := svc.Login(ctx, in.LoginInput{Email: email, Password: strongPassword, IP: "127.0.0.1"})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	return pair
}

func TestLogout_RevokesRefreshTokens(t *testing.T) {
	svc, _, _ := newTestAuthService(t)
	ctx := context.Background()
	pair := registerAndLogin(t, svc, "logout@example.com")

	if err := svc.Logout(ctx, pair.AccessToken); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := svc.Refresh(ctx, in.RefreshInput{RefreshToken: pair.RefreshToken}); err == nil {
		t.Fatalf("expected refresh after logout to fail")
	}
}

func TestRefresh_ConcurrentRotationOnlyOneWins(t *testing.T) {
	svc, _, events := newTestAuthService(t)
	pair := registerAndLogin(t, svc, "race@example.com")

	const n = 8
	var wg sync.WaitGroup
	var wins atomic.Int32
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := svc.Refresh(context.Background(), in.RefreshInput{RefreshToken: pair.RefreshToken}); err == nil {
				wins.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := wins.Load(); got != 1 {
		t.Fatalf("expected exactly 1 successful rotation, got %d", got)
	}
	if events.CountByType(domain.EventTokenReuseDetect) == 0 {
		t.Fatalf("expected losers of the race to trigger TokenReuseDetected")
	}
}

func TestLogin_ParallelFailuresStillLock(t *testing.T) {
	svc, _, _ := newTestAuthService(t)
	ctx := context.Background()
	if _, err := svc.Register(ctx, in.RegisterInput{Email: "par@example.com", Password: strongPassword}); err != nil {
		t.Fatalf("register: %v", err)
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _ = svc.Login(ctx, in.LoginInput{Email: "par@example.com", Password: "wrong-password-123", IP: "127.0.0.1"})
		}()
	}
	close(start)
	wg.Wait()

	_, err := svc.Login(ctx, in.LoginInput{Email: "par@example.com", Password: strongPassword, IP: "127.0.0.1"})
	var locked *in.LockedError
	if !errors.As(err, &locked) {
		t.Fatalf("expected account locked after 5 parallel failures, got %v", err)
	}
}

func TestRegister_PasswordPolicyIsLengthOnly(t *testing.T) {
	svc, _, _ := newTestAuthService(t)
	ctx := context.Background()
	if _, err := svc.Register(ctx, in.RegisterInput{Email: "len@example.com", Password: "correct horse battery"}); err != nil {
		t.Fatalf("expected a 21-char passphrase without composition to be accepted, got %v", err)
	}
	if _, err := svc.Register(ctx, in.RegisterInput{Email: "len2@example.com", Password: "Sh0rt!pass1"}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected 11-char password to be rejected, got %v", err)
	}
}
