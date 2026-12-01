package domain

import "time"

// Product mirrors the `products` table defined in docs-and-reports/CONTRACT.md.
type Product struct {
	ID          string
	SKU         string
	Name        string
	Description string
	PriceCents  int64
	Stock       int64
	Active      bool
	OwnerID     string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	Version     int64
}

// Page is a generic paginated result envelope: {items, page, size, total}.
type Page[T any] struct {
	Items []T   `json:"items"`
	Page  int   `json:"page"`
	Size  int   `json:"size"`
	Total int64 `json:"total"`
}
