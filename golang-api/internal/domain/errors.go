package domain

import "errors"

// Domain-level sentinel errors. Adapters/services translate these into
// transport-specific representations (e.g. RFC 7807 problem+json).
var (
	ErrEmailTaken          = errors.New("email already registered")
	ErrInvalidCredentials  = errors.New("invalid credentials")
	ErrAccountLocked       = errors.New("account locked")
	ErrUserNotFound        = errors.New("user not found")
	ErrProductNotFound     = errors.New("product not found")
	ErrSKUTaken            = errors.New("sku already registered")
	ErrForbidden           = errors.New("forbidden")
	ErrVersionConflict     = errors.New("version conflict")
	ErrInvalidToken        = errors.New("invalid token")
	ErrTokenExpired        = errors.New("token expired")
	ErrTokenRevoked        = errors.New("token revoked")
	ErrTokenReuseDetected  = errors.New("refresh token reuse detected")
	ErrValidation          = errors.New("validation error")
	ErrRateLimited         = errors.New("rate limited")
)
