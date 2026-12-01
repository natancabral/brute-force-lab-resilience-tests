"""Domain exceptions, mirroring java-api's domain.exception package and
golang-api's domain/errors.go sentinel errors.
"""

from __future__ import annotations


class DomainError(Exception):
    """Base class for all domain-level errors."""


class ValidationError(DomainError):
    pass


class EmailAlreadyExistsError(DomainError):
    pass


class SkuAlreadyExistsError(DomainError):
    pass


class InvalidCredentialsError(DomainError):
    pass


class AccountLockedError(DomainError):
    def __init__(self, retry_after_seconds: int):
        super().__init__("account temporarily locked")
        self.retry_after_seconds = retry_after_seconds


class InvalidRefreshTokenError(DomainError):
    pass


class TokenReuseDetectedError(DomainError):
    pass


class NotFoundError(DomainError):
    pass


class ForbiddenError(DomainError):
    pass


class OptimisticLockError(DomainError):
    pass


class RateLimitedError(DomainError):
    def __init__(self, retry_after_seconds: int):
        super().__init__("rate limit exceeded")
        self.retry_after_seconds = retry_after_seconds
