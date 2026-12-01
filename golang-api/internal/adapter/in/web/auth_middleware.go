package web

import (
	"context"
	"net/http"
	"strings"

	"golang-api/internal/application/port/out"
)

// requireAuth validates the Bearer access token (EdDSA signature, claims,
// and jti denylist) and injects userID/role/jti into the request context.
func requireAuth(issuer out.TokenIssuer, tokens out.TokenRepository) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authz := r.Header.Get("Authorization")
			if !strings.HasPrefix(authz, "Bearer ") {
				unauthorized(w, r, "missing bearer token")
				return
			}
			token := strings.TrimPrefix(authz, "Bearer ")

			claims, err := issuer.ValidateAccessToken(token)
			if err != nil {
				unauthorized(w, r, "invalid or expired token")
				return
			}

			denylisted, err := tokens.IsJTIDenylisted(r.Context(), claims.JTI)
			if err != nil {
				internalError(w, r)
				return
			}
			if denylisted {
				unauthorized(w, r, "token has been revoked")
				return
			}

			ctx := context.WithValue(r.Context(), ctxKeyUserID, claims.Subject)
			ctx = context.WithValue(ctx, ctxKeyRole, claims.Role)
			ctx = context.WithValue(ctx, ctxKeyJTI, claims.JTI)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func userIDFromCtx(r *http.Request) string {
	v, _ := r.Context().Value(ctxKeyUserID).(string)
	return v
}

func roleFromCtx(r *http.Request) string {
	v, _ := r.Context().Value(ctxKeyRole).(string)
	return v
}

// requireAdmin gates access to ADMIN-role users only.
func requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if roleFromCtx(r) != "ADMIN" {
			forbidden(w, r, "admin role required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAdminOrLoopback gates /metrics to ADMIN users or loopback callers.
func requireAdminOrLoopback(issuer out.TokenIssuer, tokens out.TokenRepository) func(http.Handler) http.Handler {
	authed := requireAuthOptional(issuer, tokens)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isLoopback(clientIP(r)) {
				next.ServeHTTP(w, r)
				return
			}
			authed(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if roleFromCtx(r) != "ADMIN" {
					forbidden(w, r, "admin role or loopback access required")
					return
				}
				next.ServeHTTP(w, r)
			})).ServeHTTP(w, r)
		})
	}
}

// requireAuthOptional behaves like requireAuth but returns 403 (instead of
// 401) on failure, since it's used inside requireAdminOrLoopback where a
// missing/invalid token simply means "not an admin".
func requireAuthOptional(issuer out.TokenIssuer, tokens out.TokenRepository) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authz := r.Header.Get("Authorization")
			if !strings.HasPrefix(authz, "Bearer ") {
				forbidden(w, r, "admin role or loopback access required")
				return
			}
			token := strings.TrimPrefix(authz, "Bearer ")
			claims, err := issuer.ValidateAccessToken(token)
			if err != nil {
				forbidden(w, r, "admin role or loopback access required")
				return
			}
			denylisted, _ := tokens.IsJTIDenylisted(r.Context(), claims.JTI)
			if denylisted {
				forbidden(w, r, "admin role or loopback access required")
				return
			}
			ctx := context.WithValue(r.Context(), ctxKeyUserID, claims.Subject)
			ctx = context.WithValue(ctx, ctxKeyRole, claims.Role)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
