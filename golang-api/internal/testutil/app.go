package testutil

import (
	"log/slog"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"golang-api/internal/adapter/in/web"
	"golang-api/internal/adapter/out/events"
	"golang-api/internal/adapter/out/persistence"
	"golang-api/internal/adapter/out/ratelimit"
	"golang-api/internal/adapter/out/security"
	"golang-api/internal/application/service"
	"golang-api/internal/config"
)

// App bundles a fully-wired handler plus its dependencies, for httptest
// based integration tests.
type App struct {
	Handler http.Handler
	Clock   *FakeClock
}

// NewApp builds the full application stack against a temp-dir SQLite
// database, with a FakeClock so lockout/TTL tests don't need real sleeps.
// cfgOverrides lets tests tune rate limits etc.
func NewApp(t *testing.T, cfgOverrides func(*config.Config)) *App {
	t.Helper()
	dir := t.TempDir()

	db, err := persistence.Open(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	keys, err := security.LoadOrGenerateKeyPair(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatalf("keys: %v", err)
	}

	cfg := config.Load()
	cfg.DataDir = dir
	if cfgOverrides != nil {
		cfgOverrides(cfg)
	}

	users := persistence.NewUserRepository(db)
	products := persistence.NewProductRepository(db)
	tokens := persistence.NewTokenRepository(db)
	audit := persistence.NewAuditRepository(db)

	hasher := security.NewArgon2idHasher()
	issuer := security.NewEdDSAIssuer(keys, cfg.JWTIssuer, cfg.JWTAudience, time.Duration(cfg.AccessTokenTTLMin)*time.Minute)
	clock := NewFakeClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))

	logger := slog.New(slog.NewTextHandler(nopWriter{}, nil))
	bus := events.NewBus(logger, audit)
	go bus.Run(t.Context())

	authSvc := service.NewAuthService(users, tokens, hasher, issuer, bus, clock, time.Duration(cfg.RefreshTokenTTLDays)*24*time.Hour)
	productSvc := service.NewProductService(products, bus, clock)

	limiter := ratelimit.NewTokenBucketLimiter()

	handler := web.NewRouter(web.RouterDeps{
		Auth:     authSvc,
		Products: productSvc,
		Tokens:   tokens,
		Issuer:   issuer,
		Limiter:  limiter,
		Events:   bus,
		DB:       db,
		Logger:   logger,
		Cfg:      cfg,
		Metrics:  &web.Metrics{},
	})

	return &App{Handler: handler, Clock: clock}
}

type nopWriter struct{}

func (nopWriter) Write(p []byte) (int, error) { return len(p), nil }
