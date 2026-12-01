// Command api is the composition root: it wires together all adapters
// (persistence, security, events, ratelimit) behind the application ports
// and starts the hardened HTTP server.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	adapterout "golang-api/internal/adapter/out"
	"golang-api/internal/adapter/out/events"
	"golang-api/internal/adapter/out/persistence"
	"golang-api/internal/adapter/out/ratelimit"
	"golang-api/internal/adapter/out/security"
	"golang-api/internal/adapter/in/web"
	"golang-api/internal/application/service"
	"golang-api/internal/config"
	"golang-api/internal/domain"
)

func main() {
	cfg := config.Load()

	logLevel := slog.LevelInfo
	switch cfg.LogLevel {
	case "debug":
		logLevel = slog.LevelDebug
	case "warn":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel}))
	slog.SetDefault(logger)

	db, err := persistence.Open(cfg.DataDir)
	if err != nil {
		logger.Error("failed to open database", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	keys, err := security.LoadOrGenerateKeyPair(filepath.Join(cfg.DataDir, "keys"))
	if err != nil {
		logger.Error("failed to load/generate signing keys", "error", err)
		os.Exit(1)
	}

	userRepo := persistence.NewUserRepository(db)
	productRepo := persistence.NewProductRepository(db)
	tokenRepo := persistence.NewTokenRepository(db)
	auditRepo := persistence.NewAuditRepository(db)

	hasher := security.NewArgon2idHasher()
	issuer := security.NewEdDSAIssuer(keys, cfg.JWTIssuer, cfg.JWTAudience, time.Duration(cfg.AccessTokenTTLMin)*time.Minute)
	clock := adapterout.SystemClock{}

	bus := events.NewBus(logger, auditRepo)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go bus.Run(ctx)

	authService := service.NewAuthService(userRepo, tokenRepo, hasher, issuer, bus, clock,
		time.Duration(cfg.RefreshTokenTTLDays)*24*time.Hour)
	productService := service.NewProductService(productRepo, bus, clock)

	if err := seedAdmin(ctx, userRepo, hasher, clock, cfg); err != nil {
		logger.Error("failed to seed admin user", "error", err)
	}

	limiter := ratelimit.NewTokenBucketLimiter()

	handler := web.NewRouter(web.RouterDeps{
		Auth:     authService,
		Products: productService,
		Tokens:   tokenRepo,
		Issuer:   issuer,
		Limiter:  limiter,
		Events:   bus,
		DB:       db,
		Logger:   logger,
		Cfg:      cfg,
		Metrics:  &web.Metrics{},
	})

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16, // 64 KB
	}

	go func() {
		logger.Info("server starting", "port", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	logger.Info("shutting down")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
	}
}

// seedAdmin creates the initial admin user from ADMIN_EMAIL/ADMIN_PASSWORD
// env vars, if both are set and the user doesn't already exist.
func seedAdmin(ctx context.Context, users *persistence.UserRepository, hasher *security.Argon2idHasher, clock adapterout.SystemClock, cfg *config.Config) error {
	if cfg.AdminEmail == "" || cfg.AdminPassword == "" {
		return nil
	}
	exists, err := users.ExistsByEmail(ctx, cfg.AdminEmail)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}

	hash, err := hasher.Hash(cfg.AdminPassword)
	if err != nil {
		return err
	}

	admin := &domain.User{
		ID:           newAdminID(),
		Email:        cfg.AdminEmail,
		PasswordHash: hash,
		Role:         domain.RoleAdmin,
		CreatedAt:    clock.Now(),
	}
	return users.Create(ctx, admin)
}

func newAdminID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	s := hex.EncodeToString(b)
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}
