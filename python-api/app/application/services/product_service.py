"""ProductService: implements ProductUseCase. Mirrors golang-api's
application/service/product_service.go and java-api's ProductService.
"""

from __future__ import annotations

import uuid

from app.application.ports.in_ports import (
    CreateProductInput,
    DeleteProductInput,
    PatchProductInput,
    ProductUseCase,
    UpdateProductInput,
)
from app.application.ports.out_ports import Clock, EventPublisher, ProductRepository
from app.domain.exceptions import (
    ForbiddenError,
    NotFoundError,
    OptimisticLockError,
    SkuAlreadyExistsError,
    ValidationError,
)
from app.domain.models import Page, Product


def _new_product_id() -> str:
    return str(uuid.uuid4())


def _validate_product_fields(name: str, price_cents: int, stock: int) -> None:
    if not (1 <= len(name) <= 120):
        raise ValidationError("name must be 1..120 chars")
    if price_cents < 0 or stock < 0:
        raise ValidationError("priceCents/stock must be >= 0")


def _can_modify(owner_id: str, requester_id: str, is_admin: bool) -> bool:
    return is_admin or owner_id == requester_id


class ProductService(ProductUseCase):
    def __init__(self, products: ProductRepository, events: EventPublisher, clock: Clock):
        self._products = products
        self._events = events
        self._clock = clock

    async def get(self, product_id: str) -> Product:
        product = await self._products.find_by_id(product_id)
        if product is None:
            raise NotFoundError("product not found")
        return product

    async def search(self, q: str, page: int, size: int) -> Page:
        if size <= 0 or size > 100:
            size = 20
        if page < 0:
            page = 0
        items, total = await self._products.search(q, page, size)
        return Page(items=items, page=page, size=size, total=total)

    async def create(self, input: CreateProductInput) -> Product:
        _validate_product_fields(input.name, input.price_cents, input.stock)
        if len(input.description) > 2000:
            raise ValidationError("description too long")
        if not input.sku:
            raise ValidationError("sku is required")

        if await self._products.exists_by_sku(input.sku):
            raise SkuAlreadyExistsError()

        now = self._clock.now()
        product = Product(
            id=_new_product_id(),
            sku=input.sku,
            name=input.name,
            description=input.description,
            price_cents=input.price_cents,
            stock=input.stock,
            active=input.active,
            owner_id=input.owner_id,
            created_at=now,
            updated_at=now,
            version=1,
        )
        await self._products.create(product)

        self._events.publish(
            "ProductCreated", actor=input.owner_id, details={"product_id": product.id, "sku": product.sku}
        )
        return product

    async def update(self, input: UpdateProductInput) -> Product:
        existing = await self._products.find_by_id(input.id)
        if existing is None:
            raise NotFoundError("product not found")
        if not _can_modify(existing.owner_id, input.requester_id, input.is_admin):
            raise ForbiddenError()
        _validate_product_fields(input.name, input.price_cents, input.stock)
        if input.version != existing.version:
            raise OptimisticLockError()

        existing.sku = input.sku
        existing.name = input.name
        existing.description = input.description
        existing.price_cents = input.price_cents
        existing.stock = input.stock
        existing.active = input.active
        existing.updated_at = self._clock.now()
        existing.version += 1

        if not await self._products.update(existing, expected_version=input.version):
            raise OptimisticLockError()

        self._events.publish("ProductUpdated", actor=input.requester_id, details={"product_id": existing.id})
        return existing

    async def patch(self, input: PatchProductInput) -> Product:
        existing = await self._products.find_by_id(input.id)
        if existing is None:
            raise NotFoundError("product not found")
        if not _can_modify(existing.owner_id, input.requester_id, input.is_admin):
            raise ForbiddenError()
        if input.version != existing.version:
            raise OptimisticLockError()

        if input.sku is not None:
            existing.sku = input.sku
        if input.name is not None:
            existing.name = input.name
        if input.description is not None:
            existing.description = input.description
        if input.price_cents is not None:
            existing.price_cents = input.price_cents
        if input.stock is not None:
            existing.stock = input.stock
        if input.active is not None:
            existing.active = input.active

        _validate_product_fields(existing.name, existing.price_cents, existing.stock)

        existing.updated_at = self._clock.now()
        existing.version += 1

        if not await self._products.update(existing, expected_version=input.version):
            raise OptimisticLockError()

        self._events.publish("ProductUpdated", actor=input.requester_id, details={"product_id": existing.id})
        return existing

    async def delete(self, input: DeleteProductInput) -> None:
        existing = await self._products.find_by_id(input.id)
        if existing is None:
            raise NotFoundError("product not found")
        if not input.is_admin:
            raise ForbiddenError()

        await self._products.delete(input.id)

        self._events.publish("ProductDeleted", actor=input.requester_id, details={"product_id": existing.id})
