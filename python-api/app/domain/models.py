"""Domain entities for python-api, mirroring java-api/golang-api's domain
package. Plain dataclasses are used here (not Pydantic) to keep the domain
layer free of any web/serialization framework dependency, per hexagonal
architecture - only app/adapters/web/schemas.py knows about Pydantic.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional


class Role(str, Enum):
    ADMIN = "ADMIN"
    USER = "USER"


@dataclass
class User:
    id: str
    email: str
    password_hash: str
    role: Role
    created_at: datetime
    failed_attempts: int = 0
    locked_until: Optional[datetime] = None

    def is_locked(self, now: datetime) -> bool:
        return self.locked_until is not None and self.locked_until > now


@dataclass
class Product:
    id: str
    sku: str
    name: str
    description: str
    price_cents: int
    stock: int
    active: bool
    owner_id: str
    created_at: datetime
    updated_at: datetime
    version: int = 1


@dataclass
class RefreshToken:
    id: str
    user_id: str
    token_hash: str
    family_id: str
    expires_at: datetime
    created_at: datetime
    revoked_at: Optional[datetime] = None
    replaced_by: Optional[str] = None


@dataclass
class AuditEvent:
    id: str
    type: str
    actor: str
    ip: str
    details: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.utcnow)


@dataclass
class Page:
    items: list[Any]
    page: int
    size: int
    total: int
