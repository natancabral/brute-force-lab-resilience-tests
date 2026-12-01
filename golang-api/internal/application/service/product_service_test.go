package service_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	in "golang-api/internal/application/port/in"
	"golang-api/internal/application/service"
	"golang-api/internal/adapter/out/persistence"
	"golang-api/internal/domain"
	"golang-api/internal/testutil"
)

func newTestProductService(t *testing.T) *service.ProductService {
	t.Helper()
	dir := t.TempDir()
	db, err := persistence.Open(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	// Seed two owning users to satisfy the products.owner_id FK.
	users := persistence.NewUserRepository(db)
	clock := testutil.NewFakeClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, id := range []string{"owner-1", "owner-2"} {
		u := &domain.User{ID: id, Email: id + "@example.com", PasswordHash: "x", Role: domain.RoleUser, CreatedAt: clock.Now()}
		if err := users.Create(context.Background(), u); err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}

	products := persistence.NewProductRepository(db)
	events := testutil.NewRecordingPublisher()
	return service.NewProductService(products, events, clock)
}

func TestProductCreateAndGet(t *testing.T) {
	svc := newTestProductService(t)
	ctx := context.Background()

	p, err := svc.Create(ctx, in.CreateProductInput{SKU: "SKU-1", Name: "Widget", Description: "d", PriceCents: 100, Stock: 5, Active: true, OwnerID: "owner-1"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if p.Version != 1 {
		t.Fatalf("expected initial version 1, got %d", p.Version)
	}

	got, err := svc.Get(ctx, p.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.SKU != "SKU-1" {
		t.Fatalf("unexpected sku: %s", got.SKU)
	}
}

func TestProductCreate_DuplicateSKU(t *testing.T) {
	svc := newTestProductService(t)
	ctx := context.Background()
	if _, err := svc.Create(ctx, in.CreateProductInput{SKU: "DUP", Name: "A", PriceCents: 1, Stock: 1, OwnerID: "owner-1"}); err != nil {
		t.Fatalf("create: %v", err)
	}
	_, err := svc.Create(ctx, in.CreateProductInput{SKU: "DUP", Name: "B", PriceCents: 1, Stock: 1, OwnerID: "owner-1"})
	if !errors.Is(err, domain.ErrSKUTaken) {
		t.Fatalf("expected ErrSKUTaken, got %v", err)
	}
}

func TestProductUpdate_OwnerAllowed_OthersForbidden(t *testing.T) {
	svc := newTestProductService(t)
	ctx := context.Background()
	p, err := svc.Create(ctx, in.CreateProductInput{SKU: "SKU-2", Name: "Widget", PriceCents: 100, Stock: 5, OwnerID: "owner-1"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// Owner can update (IDOR protection: owner check passes).
	updated, err := svc.Update(ctx, in.UpdateProductInput{
		ID: p.ID, SKU: p.SKU, Name: "Widget v2", PriceCents: 150, Stock: 5, Active: true,
		Version: p.Version, RequesterID: "owner-1", IsAdmin: false,
	})
	if err != nil {
		t.Fatalf("owner update: %v", err)
	}
	if updated.Name != "Widget v2" || updated.Version != 2 {
		t.Fatalf("unexpected update result: %+v", updated)
	}

	// A different, non-admin user cannot update someone else's product (IDOR).
	_, err = svc.Update(ctx, in.UpdateProductInput{
		ID: p.ID, SKU: p.SKU, Name: "Hacked", PriceCents: 1, Stock: 1, Active: true,
		Version: updated.Version, RequesterID: "owner-2", IsAdmin: false,
	})
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for non-owner update, got %v", err)
	}

	// Admin can update regardless of ownership.
	_, err = svc.Update(ctx, in.UpdateProductInput{
		ID: p.ID, SKU: p.SKU, Name: "Admin edit", PriceCents: 200, Stock: 5, Active: true,
		Version: updated.Version, RequesterID: "owner-2", IsAdmin: true,
	})
	if err != nil {
		t.Fatalf("admin update: %v", err)
	}
}

func TestProductUpdate_VersionConflict(t *testing.T) {
	svc := newTestProductService(t)
	ctx := context.Background()
	p, err := svc.Create(ctx, in.CreateProductInput{SKU: "SKU-3", Name: "Widget", PriceCents: 100, Stock: 5, OwnerID: "owner-1"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	_, err = svc.Update(ctx, in.UpdateProductInput{
		ID: p.ID, SKU: p.SKU, Name: "V2", PriceCents: 100, Stock: 5, Active: true,
		Version: p.Version - 1, RequesterID: "owner-1", IsAdmin: false,
	})
	if !errors.Is(err, domain.ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}
}

func TestProductDelete_RequiresAdmin(t *testing.T) {
	svc := newTestProductService(t)
	ctx := context.Background()
	p, err := svc.Create(ctx, in.CreateProductInput{SKU: "SKU-4", Name: "Widget", PriceCents: 100, Stock: 5, OwnerID: "owner-1"})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	err = svc.Delete(ctx, in.DeleteProductInput{ID: p.ID, RequesterID: "owner-1", IsAdmin: false})
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for non-admin delete, got %v", err)
	}

	err = svc.Delete(ctx, in.DeleteProductInput{ID: p.ID, RequesterID: "owner-1", IsAdmin: true})
	if err != nil {
		t.Fatalf("admin delete: %v", err)
	}

	_, err = svc.Get(ctx, p.ID)
	if !errors.Is(err, domain.ErrProductNotFound) {
		t.Fatalf("expected product to be gone, got %v", err)
	}
}

func TestProductSearch_Pagination(t *testing.T) {
	svc := newTestProductService(t)
	ctx := context.Background()
	for i := 0; i < 25; i++ {
		_, err := svc.Create(ctx, in.CreateProductInput{SKU: "SKU-P" + string(rune('A'+i)), Name: "Item", PriceCents: 1, Stock: 1, OwnerID: "owner-1"})
		if err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}

	page, err := svc.Search(ctx, "", 0, 20)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if page.Total != 25 {
		t.Fatalf("expected total=25, got %d", page.Total)
	}
	if len(page.Items) != 20 {
		t.Fatalf("expected 20 items on first page, got %d", len(page.Items))
	}

	page2, err := svc.Search(ctx, "", 1, 20)
	if err != nil {
		t.Fatalf("search page 2: %v", err)
	}
	if len(page2.Items) != 5 {
		t.Fatalf("expected 5 items on second page, got %d", len(page2.Items))
	}
}
