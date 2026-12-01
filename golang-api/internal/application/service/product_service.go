package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"

	in "golang-api/internal/application/port/in"
	"golang-api/internal/application/port/out"
	"golang-api/internal/domain"
)

type ProductService struct {
	products out.ProductRepository
	events   out.EventPublisher
	clock    out.Clock
}

func NewProductService(products out.ProductRepository, events out.EventPublisher, clock out.Clock) *ProductService {
	return &ProductService{products: products, events: events, clock: clock}
}

var _ in.ProductUseCase = (*ProductService)(nil)

func (s *ProductService) Get(ctx context.Context, id string) (*domain.Product, error) {
	return s.products.FindByID(ctx, id)
}

func (s *ProductService) Search(ctx context.Context, q string, page, size int) (*domain.Page[domain.Product], error) {
	if size <= 0 || size > 100 {
		size = 20
	}
	if page < 0 {
		page = 0
	}
	items, total, err := s.products.Search(ctx, q, page, size)
	if err != nil {
		return nil, err
	}
	return &domain.Page[domain.Product]{Items: items, Page: page, Size: size, Total: total}, nil
}

func validateProductFields(name string, priceCents, stock int64) error {
	if len(name) < 1 || len(name) > 120 {
		return domain.ErrValidation
	}
	if priceCents < 0 || stock < 0 {
		return domain.ErrValidation
	}
	return nil
}

func (s *ProductService) Create(ctx context.Context, input in.CreateProductInput) (*domain.Product, error) {
	if err := validateProductFields(input.Name, input.PriceCents, input.Stock); err != nil {
		return nil, err
	}
	if len(input.Description) > 2000 {
		return nil, domain.ErrValidation
	}
	if input.SKU == "" {
		return nil, domain.ErrValidation
	}

	exists, err := s.products.ExistsBySKU(ctx, input.SKU)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, domain.ErrSKUTaken
	}

	now := s.clock.Now()
	p := &domain.Product{
		ID:          newProductID(),
		SKU:         input.SKU,
		Name:        input.Name,
		Description: input.Description,
		PriceCents:  input.PriceCents,
		Stock:       input.Stock,
		Active:      input.Active,
		OwnerID:     input.OwnerID,
		CreatedAt:   now,
		UpdatedAt:   now,
		Version:     1,
	}
	if err := s.products.Create(ctx, p); err != nil {
		return nil, err
	}

	s.events.Publish(domain.Event{
		Type: domain.EventProductCreated, Actor: input.OwnerID,
		Details: map[string]any{"product_id": p.ID, "sku": p.SKU},
	})

	return p, nil
}

func canModify(ownerID, requesterID string, isAdmin bool) bool {
	return isAdmin || ownerID == requesterID
}

func (s *ProductService) Update(ctx context.Context, input in.UpdateProductInput) (*domain.Product, error) {
	existing, err := s.products.FindByID(ctx, input.ID)
	if err != nil {
		return nil, err
	}
	if !canModify(existing.OwnerID, input.RequesterID, input.IsAdmin) {
		return nil, domain.ErrForbidden
	}
	if err := validateProductFields(input.Name, input.PriceCents, input.Stock); err != nil {
		return nil, err
	}
	if input.Version != existing.Version {
		return nil, domain.ErrVersionConflict
	}

	existing.SKU = input.SKU
	existing.Name = input.Name
	existing.Description = input.Description
	existing.PriceCents = input.PriceCents
	existing.Stock = input.Stock
	existing.Active = input.Active
	existing.UpdatedAt = s.clock.Now()
	existing.Version++

	if err := s.products.Update(ctx, existing); err != nil {
		return nil, err
	}

	s.events.Publish(domain.Event{
		Type: domain.EventProductUpdated, Actor: input.RequesterID,
		Details: map[string]any{"product_id": existing.ID},
	})

	return existing, nil
}

func (s *ProductService) Patch(ctx context.Context, input in.PatchProductInput) (*domain.Product, error) {
	existing, err := s.products.FindByID(ctx, input.ID)
	if err != nil {
		return nil, err
	}
	if !canModify(existing.OwnerID, input.RequesterID, input.IsAdmin) {
		return nil, domain.ErrForbidden
	}
	if input.Version != existing.Version {
		return nil, domain.ErrVersionConflict
	}

	if input.SKU != nil {
		existing.SKU = *input.SKU
	}
	if input.Name != nil {
		existing.Name = *input.Name
	}
	if input.Description != nil {
		existing.Description = *input.Description
	}
	if input.PriceCents != nil {
		existing.PriceCents = *input.PriceCents
	}
	if input.Stock != nil {
		existing.Stock = *input.Stock
	}
	if input.Active != nil {
		existing.Active = *input.Active
	}

	if err := validateProductFields(existing.Name, existing.PriceCents, existing.Stock); err != nil {
		return nil, err
	}

	existing.UpdatedAt = s.clock.Now()
	existing.Version++

	if err := s.products.Update(ctx, existing); err != nil {
		return nil, err
	}

	s.events.Publish(domain.Event{
		Type: domain.EventProductUpdated, Actor: input.RequesterID,
		Details: map[string]any{"product_id": existing.ID},
	})

	return existing, nil
}

func (s *ProductService) Delete(ctx context.Context, input in.DeleteProductInput) error {
	existing, err := s.products.FindByID(ctx, input.ID)
	if err != nil {
		return err
	}
	if !input.IsAdmin {
		return domain.ErrForbidden
	}

	if err := s.products.Delete(ctx, input.ID); err != nil {
		return err
	}

	s.events.Publish(domain.Event{
		Type: domain.EventProductDeleted, Actor: input.RequesterID,
		Details: map[string]any{"product_id": existing.ID},
	})

	return nil
}

func newProductID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	s := hex.EncodeToString(b)
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}
