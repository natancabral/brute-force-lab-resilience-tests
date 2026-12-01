package web

import (
	"encoding/json"
	"errors"
	"net/http"

	in "golang-api/internal/application/port/in"
	"golang-api/internal/application/port/out"
	"golang-api/internal/domain"
)

type AuthHandler struct {
	auth   in.AuthUseCase
	tokens out.TokenRepository
}

func NewAuthHandler(auth in.AuthUseCase, tokens out.TokenRepository) *AuthHandler {
	return &AuthHandler{auth: auth, tokens: tokens}
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, r, "invalid request body")
		return
	}

	result, err := h.auth.Register(r.Context(), in.RegisterInput{Email: req.Email, Password: req.Password})
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrEmailTaken):
			// Contract: don't let the error message/timing distinguish
			// "email exists" from other validation failures.
			conflict(w, r, "registration could not be completed")
		case errors.Is(err, domain.ErrValidation):
			badRequest(w, r, "invalid email or password does not meet policy")
		default:
			internalError(w, r)
		}
		return
	}

	writeJSON(w, http.StatusCreated, registerResponse{ID: result.ID, Email: result.Email, Role: string(result.Role)})
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, r, "invalid request body")
		return
	}

	pair, err := h.auth.Login(r.Context(), in.LoginInput{Email: req.Email, Password: req.Password, IP: clientIP(r)})
	if err != nil {
		var lockedErr *in.LockedError
		switch {
		case errors.As(err, &lockedErr):
			locked(w, r, lockedErr.RetryAfterSeconds)
		case errors.Is(err, domain.ErrInvalidCredentials):
			unauthorized(w, r, "invalid email or password")
		default:
			internalError(w, r)
		}
		return
	}

	writeJSON(w, http.StatusOK, tokenPairResponse{AccessToken: pair.AccessToken, RefreshToken: pair.RefreshToken, ExpiresIn: pair.ExpiresIn})
}

func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, r, "invalid request body")
		return
	}
	if req.RefreshToken == "" {
		if c, cerr := r.Cookie("refreshToken"); cerr == nil {
			req.RefreshToken = c.Value
		}
	}
	if req.RefreshToken == "" {
		badRequest(w, r, "refreshToken is required")
		return
	}

	pair, err := h.auth.Refresh(r.Context(), in.RefreshInput{RefreshToken: req.RefreshToken, IP: clientIP(r)})
	if err != nil {
		unauthorized(w, r, "invalid, expired, or revoked refresh token")
		return
	}

	writeJSON(w, http.StatusOK, tokenPairResponse{AccessToken: pair.AccessToken, RefreshToken: pair.RefreshToken, ExpiresIn: pair.ExpiresIn})
}

func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	authz := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(authz) <= len(prefix) || authz[:len(prefix)] != prefix {
		unauthorized(w, r, "missing bearer token")
		return
	}
	token := authz[len(prefix):]

	if err := h.auth.Logout(r.Context(), token); err != nil {
		unauthorized(w, r, "invalid token")
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
