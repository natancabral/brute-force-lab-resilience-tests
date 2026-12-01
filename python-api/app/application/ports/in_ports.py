"""Inbound ("driving") ports: use-case interfaces implemented by
app/application/services/*. Mirrors golang-api's application/port/in and
java-api's application.port.in (AuthUseCase, ProductUseCase).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional

from app.domain.models import Product, Role


@dataclass
class RegisterInput:
    email: str
    password: str


@dataclass
class RegisterOutput:
    id: str
    email: str
    role: Role


@dataclass
class LoginInput:
    email: str
    password: str
    ip: str


@dataclass
class RefreshInput:
    refresh_token: str
    ip: str


@dataclass
class TokenPairOutput:
    access_token: str
    refresh_token: str
    expires_in: int


@dataclass
class CreateProductInput:
    sku: str
    name: str
    description: str
    price_cents: int
    stock: int
    active: bool
    owner_id: str


@dataclass
class UpdateProductInput:
    id: str
    sku: str
    name: str
    description: str
    price_cents: int
    stock: int
    active: bool
    version: int
    requester_id: str
    is_admin: bool


@dataclass
class PatchProductInput:
    id: str
    requester_id: str
    is_admin: bool
    version: int
    sku: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    price_cents: Optional[int] = None
    stock: Optional[int] = None
    active: Optional[bool] = None


@dataclass
class DeleteProductInput:
    id: str
    requester_id: str
    is_admin: bool


class AuthUseCase(ABC):
    @abstractmethod
    async def register(self, input: RegisterInput) -> RegisterOutput: ...

    @abstractmethod
    async def login(self, input: LoginInput) -> TokenPairOutput: ...

    @abstractmethod
    async def refresh(self, input: RefreshInput) -> TokenPairOutput: ...

    @abstractmethod
    async def logout(self, access_token: str) -> None: ...


class ProductUseCase(ABC):
    @abstractmethod
    async def get(self, product_id: str) -> Product: ...

    @abstractmethod
    async def search(self, q: str, page: int, size: int): ...

    @abstractmethod
    async def create(self, input: CreateProductInput) -> Product: ...

    @abstractmethod
    async def update(self, input: UpdateProductInput) -> Product: ...

    @abstractmethod
    async def patch(self, input: PatchProductInput) -> Product: ...

    @abstractmethod
    async def delete(self, input: DeleteProductInput) -> None: ...
