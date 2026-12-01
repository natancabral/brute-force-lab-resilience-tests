// Package in declares the "driving" ports: use-case interfaces implemented
// by application/service and called by adapters in adapter/in/web.
package in

import (
	"context"

	"golang-api/internal/domain"
)

type RegisterInput struct {
	Email    string
	Password string
}

type RegisterOutput struct {
	ID    string
	Email string
	Role  domain.Role
}

type LoginInput struct {
	Email    string
	Password string
	IP       string
}

type TokenPairOutput struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int64 // seconds
}

// LockedError is returned by Login when the account is locked; RetryAfter
// is the remaining lock duration.
type LockedError struct {
	RetryAfterSeconds int64
}

func (e *LockedError) Error() string { return "account locked" }

type RefreshInput struct {
	RefreshToken string
	IP           string
}

type AuthUseCase interface {
	Register(ctx context.Context, in RegisterInput) (*RegisterOutput, error)
	Login(ctx context.Context, in LoginInput) (*TokenPairOutput, error)
	Refresh(ctx context.Context, in RefreshInput) (*TokenPairOutput, error)
	Logout(ctx context.Context, accessToken string) error
}

type CreateProductInput struct {
	SKU         string
	Name        string
	Description string
	PriceCents  int64
	Stock       int64
	Active      bool
	OwnerID     string
}

type UpdateProductInput struct {
	ID          string
	SKU         string
	Name        string
	Description string
	PriceCents  int64
	Stock       int64
	Active      bool
	Version     int64
	RequesterID string
	IsAdmin     bool
}

// PatchProductInput mirrors UpdateProductInput but with optional (nil-able)
// fields, for partial updates via PATCH.
type PatchProductInput struct {
	ID          string
	SKU         *string
	Name        *string
	Description *string
	PriceCents  *int64
	Stock       *int64
	Active      *bool
	Version     int64
	RequesterID string
	IsAdmin     bool
}

type DeleteProductInput struct {
	ID          string
	RequesterID string
	IsAdmin     bool
}

type ProductUseCase interface {
	Get(ctx context.Context, id string) (*domain.Product, error)
	Search(ctx context.Context, q string, page, size int) (*domain.Page[domain.Product], error)
	Create(ctx context.Context, in CreateProductInput) (*domain.Product, error)
	Update(ctx context.Context, in UpdateProductInput) (*domain.Product, error)
	Patch(ctx context.Context, in PatchProductInput) (*domain.Product, error)
	Delete(ctx context.Context, in DeleteProductInput) error
}
