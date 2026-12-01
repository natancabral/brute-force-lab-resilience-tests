"""Outbound ("driven") ports: abstract interfaces the application layer
depends on, implemented by adapters in app/adapters/*. Mirrors
golang-api/internal/application/port/out and
java-api/.../application/port/out.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Optional

from app.domain.models import Product, RefreshToken, Role, User


class UserRepository(ABC):
    @abstractmethod
    async def create(self, user: User) -> None: ...

    @abstractmethod
    async def find_by_email(self, email: str) -> Optional[User]: ...

    @abstractmethod
    async def find_by_id(self, user_id: str) -> Optional[User]: ...

    @abstractmethod
    async def exists_by_email(self, email: str) -> bool: ...

    @abstractmethod
    async def update(self, user: User) -> None: ...

    @abstractmethod
    async def increment_failed_attempts(self, user_id: str) -> int:
        """Adds one failure in a single conditional write and returns the
        new count, so parallel wrong-password attempts can't lose increments."""

    @abstractmethod
    async def set_locked_until(self, user_id: str, until: datetime) -> None:
        """Writes only the lock deadline, leaving the counter untouched."""


class ProductRepository(ABC):
    @abstractmethod
    async def create(self, product: Product) -> None: ...

    @abstractmethod
    async def find_by_id(self, product_id: str) -> Optional[Product]: ...

    @abstractmethod
    async def exists_by_sku(self, sku: str) -> bool: ...

    @abstractmethod
    async def update(self, product: Product, expected_version: int) -> bool:
        """Returns False if the update affected zero rows (version mismatch
        under concurrent writers), so the caller can raise an optimistic-lock
        error even when two requests race between read and write."""

    @abstractmethod
    async def delete(self, product_id: str) -> None: ...

    @abstractmethod
    async def search(self, q: str, page: int, size: int) -> tuple[list[Product], int]: ...


class TokenRepository(ABC):
    @abstractmethod
    async def create(self, token: RefreshToken) -> None: ...

    @abstractmethod
    async def find_by_hash(self, token_hash: str) -> Optional[RefreshToken]: ...

    @abstractmethod
    async def revoke_if_active(self, token_id: str, replaced_by: Optional[str]) -> bool:
        """Revokes the token only if still active, in one conditional write.
        Returns False when a concurrent request already rotated it."""

    @abstractmethod
    async def revoke_all_for_user(self, user_id: str) -> None: ...

    @abstractmethod
    async def revoke_family(self, family_id: str) -> None: ...


class JtiDenylistRepository(ABC):
    @abstractmethod
    async def denylist(self, jti: str, expires_at: datetime) -> None: ...

    @abstractmethod
    async def is_denylisted(self, jti: str) -> bool: ...


class AuditEventRepository(ABC):
    @abstractmethod
    async def save(self, event) -> None: ...


class PasswordHasher(ABC):
    @abstractmethod
    def hash(self, password: str) -> str: ...

    @abstractmethod
    def verify(self, password: str, encoded_hash: str) -> bool: ...

    @abstractmethod
    def dummy_hash(self) -> str: ...


@dataclass
class Claims:
    subject: str
    role: str
    jti: str
    issued_at: datetime
    expiry: datetime


class TokenIssuer(ABC):
    @abstractmethod
    def issue_access_token(self, user_id: str, role: Role) -> tuple[str, str, datetime]:
        """Returns (signed_jwt, jti, expires_at)."""

    @abstractmethod
    def validate_access_token(self, token: str) -> Claims: ...


class Clock(ABC):
    @abstractmethod
    def now(self) -> datetime: ...


class RateLimiter(ABC):
    @abstractmethod
    def allow(self, key: str, rate_per_min: int, burst: int) -> tuple[bool, float]:
        """Returns (allowed, retry_after_seconds)."""


class EventPublisher(ABC):
    @abstractmethod
    def publish(self, event_type: str, actor: str, ip: str = "", details: Optional[dict[str, Any]] = None) -> None: ...
