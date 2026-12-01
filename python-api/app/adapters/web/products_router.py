from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response

from app.adapters.web.deps import CurrentUser, get_product_service, require_admin, require_auth
from app.adapters.web.ratelimit_deps import rate_limit_by_user
from app.adapters.web.schemas import PageResponse, PatchProductRequest, ProductRequest, ProductResponse
from app.application.ports.in_ports import (
    CreateProductInput,
    DeleteProductInput,
    PatchProductInput,
    ProductUseCase,
    UpdateProductInput,
)
from app.domain.models import Product

router = APIRouter(prefix="/api/v1/products", tags=["products"])

read_limit = Depends(rate_limit_by_user(100, 100))
write_limit = Depends(rate_limit_by_user(30, 30))


def _to_response(p: Product) -> ProductResponse:
    return ProductResponse(
        id=p.id,
        sku=p.sku,
        name=p.name,
        description=p.description,
        price_cents=p.price_cents,
        stock=p.stock,
        active=p.active,
        owner_id=p.owner_id,
        created_at=p.created_at.isoformat(),
        updated_at=p.updated_at.isoformat(),
        version=p.version,
    )


@router.get("", response_model=PageResponse, dependencies=[Depends(require_auth), read_limit])
async def list_products(
    request: Request,
    page: int = 0,
    size: int = 20,
    q: str = "",
    products: ProductUseCase = Depends(get_product_service),
) -> PageResponse:
    if size <= 0 or size > 100:
        size = 20
    result = await products.search(q, page, size)
    return PageResponse(items=[_to_response(p) for p in result.items], page=result.page, size=result.size, total=result.total)


@router.get("/{product_id}", response_model=ProductResponse, dependencies=[Depends(require_auth), read_limit])
async def get_product(product_id: str, products: ProductUseCase = Depends(get_product_service)) -> ProductResponse:
    p = await products.get(product_id)
    return _to_response(p)


@router.post("", response_model=ProductResponse, status_code=201, dependencies=[write_limit])
async def create_product(
    body: ProductRequest,
    user: CurrentUser = Depends(require_auth),
    products: ProductUseCase = Depends(get_product_service),
) -> ProductResponse:
    p = await products.create(
        CreateProductInput(
            sku=body.sku, name=body.name, description=body.description,
            price_cents=body.price_cents, stock=body.stock, active=body.active,
            owner_id=user.user_id,
        )
    )
    return _to_response(p)


@router.put("/{product_id}", response_model=ProductResponse, dependencies=[write_limit])
async def update_product(
    product_id: str,
    body: ProductRequest,
    user: CurrentUser = Depends(require_auth),
    products: ProductUseCase = Depends(get_product_service),
) -> ProductResponse:
    p = await products.update(
        UpdateProductInput(
            id=product_id, sku=body.sku, name=body.name, description=body.description,
            price_cents=body.price_cents, stock=body.stock, active=body.active, version=body.version,
            requester_id=user.user_id, is_admin=user.is_admin,
        )
    )
    return _to_response(p)


@router.patch("/{product_id}", response_model=ProductResponse, dependencies=[write_limit])
async def patch_product(
    product_id: str,
    body: PatchProductRequest,
    user: CurrentUser = Depends(require_auth),
    products: ProductUseCase = Depends(get_product_service),
) -> ProductResponse:
    p = await products.patch(
        PatchProductInput(
            id=product_id, sku=body.sku, name=body.name, description=body.description,
            price_cents=body.price_cents, stock=body.stock, active=body.active, version=body.version,
            requester_id=user.user_id, is_admin=user.is_admin,
        )
    )
    return _to_response(p)


@router.delete("/{product_id}", status_code=204, dependencies=[write_limit])
async def delete_product(
    product_id: str,
    user: CurrentUser = Depends(require_admin),
    products: ProductUseCase = Depends(get_product_service),
) -> Response:
    await products.delete(DeleteProductInput(id=product_id, requester_id=user.user_id, is_admin=user.is_admin))
    return Response(status_code=204)
