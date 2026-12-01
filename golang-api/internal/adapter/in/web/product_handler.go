package web

import (
	"errors"
	"net/http"
	"strconv"

	in "golang-api/internal/application/port/in"
	"golang-api/internal/domain"
)

type ProductHandler struct {
	products in.ProductUseCase
}

func NewProductHandler(products in.ProductUseCase) *ProductHandler {
	return &ProductHandler{products: products}
}

func toProductResponse(p *domain.Product) productResponse {
	return productResponse{
		ID: p.ID, SKU: p.SKU, Name: p.Name, Description: p.Description,
		PriceCents: p.PriceCents, Stock: p.Stock, Active: p.Active, OwnerID: p.OwnerID,
		CreatedAt: p.CreatedAt.Format(timeLayout), UpdatedAt: p.UpdatedAt.Format(timeLayout),
		Version: p.Version,
	}
}

func (h *ProductHandler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("size"))
	if size == 0 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	search := q.Get("q")

	result, err := h.products.Search(r.Context(), search, page, size)
	if err != nil {
		internalError(w, r)
		return
	}

	items := make([]productResponse, 0, len(result.Items))
	for i := range result.Items {
		items = append(items, toProductResponse(&result.Items[i]))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"items": items, "page": result.Page, "size": result.Size, "total": result.Total,
	})
}

func (h *ProductHandler) Get(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, err := h.products.Get(r.Context(), id)
	if err != nil {
		h.handleErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProductResponse(p))
}

func (h *ProductHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req productRequest
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, r, "invalid request body")
		return
	}

	p, err := h.products.Create(r.Context(), in.CreateProductInput{
		SKU: req.SKU, Name: req.Name, Description: req.Description,
		PriceCents: req.PriceCents, Stock: req.Stock, Active: req.Active,
		OwnerID: userIDFromCtx(r),
	})
	if err != nil {
		h.handleErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toProductResponse(p))
}

func (h *ProductHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req productRequest
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, r, "invalid request body")
		return
	}

	p, err := h.products.Update(r.Context(), in.UpdateProductInput{
		ID: id, SKU: req.SKU, Name: req.Name, Description: req.Description,
		PriceCents: req.PriceCents, Stock: req.Stock, Active: req.Active, Version: req.Version,
		RequesterID: userIDFromCtx(r), IsAdmin: roleFromCtx(r) == "ADMIN",
	})
	if err != nil {
		h.handleErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProductResponse(p))
}

func (h *ProductHandler) Patch(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req patchProductRequest
	if err := decodeJSON(r, &req); err != nil {
		badRequest(w, r, "invalid request body")
		return
	}

	p, err := h.products.Patch(r.Context(), in.PatchProductInput{
		ID: id, SKU: req.SKU, Name: req.Name, Description: req.Description,
		PriceCents: req.PriceCents, Stock: req.Stock, Active: req.Active, Version: req.Version,
		RequesterID: userIDFromCtx(r), IsAdmin: roleFromCtx(r) == "ADMIN",
	})
	if err != nil {
		h.handleErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toProductResponse(p))
}

func (h *ProductHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := h.products.Delete(r.Context(), in.DeleteProductInput{
		ID: id, RequesterID: userIDFromCtx(r), IsAdmin: roleFromCtx(r) == "ADMIN",
	})
	if err != nil {
		h.handleErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *ProductHandler) handleErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrProductNotFound):
		notFound(w, r, "product not found")
	case errors.Is(err, domain.ErrForbidden):
		forbidden(w, r, "you do not have permission to perform this action")
	case errors.Is(err, domain.ErrVersionConflict):
		conflict(w, r, "product was modified concurrently; refetch and retry")
	case errors.Is(err, domain.ErrSKUTaken):
		conflict(w, r, "sku already registered")
	case errors.Is(err, domain.ErrValidation):
		badRequest(w, r, "invalid product fields")
	default:
		internalError(w, r)
	}
}
