package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"golang-api/internal/application/port/out"
	"golang-api/internal/adapter/out/ratelimit"
)

type ctxKey int

const (
	ctxKeyUserID ctxKey = iota
	ctxKeyRole
	ctxKeyJTI
	ctxKeyRequestID
)

// securityHeaders applies the fixed header set required by
// docs-and-reports/CONTRACT.md to every response, and strips Server/X-Powered-By.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// The API itself serves no HTML/JS, so every response keeps the strictest CSP except
		// the Swagger UI page, which is an actual browser page loading swagger-ui-dist's CSS/JS
		// from the jsdelivr CDN (see swagger.go) - it needs that origin allow-listed or the
		// browser silently blocks the scripts/styles and the page renders blank.
		if strings.HasPrefix(r.URL.Path, "/swagger-ui/") {
			h.Set("Content-Security-Policy", "default-src 'self'; "+
				"style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "+
				"script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "+
				"img-src 'self' data: https://cdn.jsdelivr.net; "+
				"connect-src 'self'")
		} else {
			h.Set("Content-Security-Policy", "default-src 'none'")
		}
		h.Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/v1/auth/") {
			h.Set("Cache-Control", "no-store")
		}
		h.Del("Server")
		h.Del("X-Powered-By")
		next.ServeHTTP(w, r)
	})
}

// cors enforces an allow-list of origins configured via env.
func cors(allowedOrigins []string) func(http.Handler) http.Handler {
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowed[o] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" && allowed[origin] {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// maxBodyBytes caps request bodies at 1 MB per docs-and-reports/CONTRACT.md, guarding
// against oversized payloads.
const maxBodyBytes = 1 << 20 // 1 MB

func bodyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

// concurrencyLimiter bounds in-flight requests with a semaphore, returning
// 503 fast when the limit is exceeded (load shedding).
func concurrencyLimiter(maxInFlight int) func(http.Handler) http.Handler {
	sem := make(chan struct{}, maxInFlight)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				next.ServeHTTP(w, r)
			default:
				writeProblem(w, r, http.StatusServiceUnavailable, "Service Unavailable", "server is at capacity, try again shortly")
			}
		})
	}
}

// recoverPanic converts a panic into a generic 500, never leaking internal
// details (stack traces, SQL, etc.) to the client.
func recoverPanic(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					logger.Error("panic recovered", "error", rec, "path", r.URL.Path)
					internalError(w, r)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// requestID assigns a per-request id, exposed via context and response
// header, and used as the logging correlation key.
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		id := hex.EncodeToString(b)
		w.Header().Set("X-Request-Id", id)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func accessLog(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w, status: 200}
			next.ServeHTTP(sw, r)
			logger.Info("http_request",
				"method", r.Method, "path", r.URL.Path, "status", sw.status,
				"duration_ms", time.Since(start).Milliseconds(),
				"request_id", r.Context().Value(ctxKeyRequestID),
				"remote_ip", clientIP(r),
			)
		})
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// clientIP extracts the caller's IP. X-Forwarded-For is intentionally
// ignored unless a trusted proxy is configured (not implemented here; this
// deployment assumes direct exposure) per docs-and-reports/CONTRACT.md hardening notes.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isLoopback(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	return parsed.IsLoopback()
}

// rateLimitMiddleware applies a token-bucket limit keyed by keyFn, banning
// IPs after repeated violations.
func rateLimitMiddleware(limiter out.RateLimiter, ban *ratelimit.BanTracker, ratePerMin, burst int,
	keyFn func(r *http.Request) string, events out.EventPublisher) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := clientIP(r)

			if banned, retryAfter := ban.IsBanned(ip); banned {
				w.Header().Set("Retry-After", itoa(int64(retryAfter.Seconds())+1))
				writeProblem(w, r, http.StatusTooManyRequests, "Too Many Requests", "ip temporarily banned")
				return
			}

			key := keyFn(r)
			allowed, retryAfter := limiter.Allow(key, ratePerMin, burst)
			if !allowed {
				if ban.RecordViolation(ip) {
					events.Publish(newRateLimitEvent("IpBanned", ip))
				}
				events.Publish(newRateLimitEvent("RateLimited", ip))
				tooManyRequests(w, r, int64(retryAfter.Seconds())+1)
				return
			}
			ban.RecordSuccess(ip)
			next.ServeHTTP(w, r)
		})
	}
}
