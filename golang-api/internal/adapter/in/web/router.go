package web

import (
	"database/sql"
	"log/slog"
	"net/http"
	"strings"

	in "golang-api/internal/application/port/in"
	"golang-api/internal/application/port/out"
	"golang-api/internal/adapter/out/ratelimit"
	"golang-api/internal/config"
)

type RouterDeps struct {
	Auth        in.AuthUseCase
	Products    in.ProductUseCase
	Tokens      out.TokenRepository
	Issuer      out.TokenIssuer
	Limiter     out.RateLimiter
	Events      out.EventPublisher
	DB          *sql.DB
	Logger      *slog.Logger
	Cfg         *config.Config
	Metrics     *Metrics
}

// NewRouter builds the full net/http handler chain: routing, middleware
// (security headers, CORS, body limits, rate limiting, auth, RBAC) per
// docs-and-reports/CONTRACT.md.
func NewRouter(d RouterDeps) http.Handler {
	mux := http.NewServeMux()

	authHandler := NewAuthHandler(d.Auth, d.Tokens)
	productHandler := NewProductHandler(d.Products)
	healthHandler := NewHealthHandler(d.DB, d.Metrics)

	ban := ratelimit.NewBanTracker()

	authed := requireAuth(d.Issuer, d.Tokens)

	// Public.
	mux.HandleFunc("GET /health", healthHandler.Health)
	mux.HandleFunc("GET /ready", healthHandler.Ready)
	mux.Handle("GET /metrics", requireAdminOrLoopback(d.Issuer, d.Tokens)(http.HandlerFunc(healthHandler.Metrics)))

	// Swagger UI / OpenAPI spec: public, no auth, no rate limit (same contract as java-api's
	// springdoc-served /swagger-ui.html and /v3/api-docs).
	if d.Cfg.SwaggerEnabled {
		mux.HandleFunc("GET /swagger-ui/", SwaggerUIHandler)
		mux.HandleFunc("GET /v3/api-docs", SwaggerSpecHandler)
	}

	// Auth routes, each with its own dedicated rate limit per contract.
	registerLimited := rateLimitMiddleware(d.Limiter, ban, 3, 3, byIP, d.Events)
	loginLimited := rateLimitMiddleware(d.Limiter, ban, d.Cfg.RateLimitLoginPerMin, d.Cfg.RateLimitLoginPerMin, byIPAndBodyEmail, d.Events)
	loginIPLimited := rateLimitMiddleware(d.Limiter, ban, d.Cfg.RateLimitLoginIPPerMin, d.Cfg.RateLimitLoginIPPerMin, byIP, d.Events)
	refreshLimited := rateLimitMiddleware(d.Limiter, ban, 10, 10, byIP, d.Events)

	mux.Handle("POST /api/v1/auth/register", registerLimited(http.HandlerFunc(authHandler.Register)))
	mux.Handle("POST /api/v1/auth/login", loginIPLimited(loginLimited(http.HandlerFunc(authHandler.Login))))
	mux.Handle("POST /api/v1/auth/refresh", refreshLimited(http.HandlerFunc(authHandler.Refresh)))
	mux.Handle("POST /api/v1/auth/logout", authed(http.HandlerFunc(authHandler.Logout)))

	// Product routes: Bearer JWT required for all; DELETE additionally
	// requires ADMIN; PUT/PATCH enforce owner-or-admin inside the service
	// layer (IDOR protection).
	readLimited := rateLimitMiddleware(d.Limiter, ban, 100, 100, byUser, d.Events)
	writeLimited := rateLimitMiddleware(d.Limiter, ban, 30, 30, byUser, d.Events)

	mux.Handle("GET /api/v1/products", authed(readLimited(http.HandlerFunc(productHandler.List))))
	mux.Handle("GET /api/v1/products/{id}", authed(readLimited(http.HandlerFunc(productHandler.Get))))
	mux.Handle("POST /api/v1/products", authed(writeLimited(http.HandlerFunc(productHandler.Create))))
	mux.Handle("PUT /api/v1/products/{id}", authed(writeLimited(http.HandlerFunc(productHandler.Update))))
	mux.Handle("PATCH /api/v1/products/{id}", authed(writeLimited(http.HandlerFunc(productHandler.Patch))))
	mux.Handle("DELETE /api/v1/products/{id}", authed(writeLimited(requireAdmin(http.HandlerFunc(productHandler.Delete)))))

	var handler http.Handler = mux
	handler = recoverPanic(d.Logger)(handler)
	handler = accessLog(d.Logger)(handler)
	handler = bodyLimit(handler)
	handler = cors(d.Cfg.CORSAllowedOrigins)(handler)
	handler = securityHeaders(handler)
	handler = concurrencyLimiter(512)(handler)
	handler = requestID(handler)

	return handler
}

// route returns a stable key component identifying the route. It prefers
// the registered mux pattern (e.g. "GET /api/v1/products/{id}") so that
// requests to the same route family share one bucket regardless of the
// concrete path value, and distinct endpoints never share a bucket even
// when keyed by the same IP/user.
func route(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	return r.Method + " " + r.URL.Path
}

func byIP(r *http.Request) string {
	return route(r) + "|ip:" + clientIP(r)
}

func byUser(r *http.Request) string {
	if uid := userIDFromCtx(r); uid != "" {
		return route(r) + "|user:" + uid
	}
	return route(r) + "|ip:" + clientIP(r)
}

// byIPAndBodyEmail keys the login rate limiter by IP+email per contract
// ("5/min por IP+email"). The body is peeked without consuming it so the
// handler can still decode it downstream.
func byIPAndBodyEmail(r *http.Request) string {
	email := strings.ToLower(strings.TrimSpace(peekLoginEmail(r)))
	return route(r) + "|ip:" + clientIP(r) + ":email:" + email
}
