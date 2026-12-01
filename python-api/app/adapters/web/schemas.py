"""Pydantic request/response DTOs for the web adapter. Field names use
camelCase (via Pydantic aliases) to match java-api/golang-api's JSON wire
format exactly, per docs-and-reports/CONTRACT.md.
"""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str
    password: str


class RegisterResponse(BaseModel):
    id: str
    email: str
    role: str


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str
    password: str


class TokenResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    access_token: str = Field(serialization_alias="accessToken")
    refresh_token: str = Field(serialization_alias="refreshToken")
    expires_in: int = Field(serialization_alias="expiresIn")


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    refresh_token: Optional[str] = Field(default=None, alias="refreshToken")


class ProductRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    sku: str
    name: str
    description: str = ""
    price_cents: int = Field(alias="priceCents")
    stock: int
    active: bool = True
    version: int = 0


class PatchProductRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    sku: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    price_cents: Optional[int] = Field(default=None, alias="priceCents")
    stock: Optional[int] = None
    active: Optional[bool] = None
    version: int = 0


class ProductResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    id: str
    sku: str
    name: str
    description: str
    price_cents: int = Field(serialization_alias="priceCents")
    stock: int
    active: bool
    owner_id: str = Field(serialization_alias="ownerId")
    created_at: str = Field(serialization_alias="createdAt")
    updated_at: str = Field(serialization_alias="updatedAt")
    version: int


class PageResponse(BaseModel):
    items: list[ProductResponse]
    page: int
    size: int
    total: int


class ProblemDetail(BaseModel):
    type: str = "about:blank"
    title: str
    status: int
    detail: Optional[str] = None
    instance: Optional[str] = None
