"""RFC 7807 application/problem+json helpers and the global exception
handlers wired into main.py. Mirrors java-api's GlobalExceptionHandler and
golang-api's problem.go.

CRITICAL (bug already found/fixed in java-api and golang-api - see
docs-and-reports/CONTRACT.md and git history): a generic catch-all exception handler
must never turn a legitimate 404 (unmatched route, including under
/swagger-ui/ or any other static-ish path) into a 500. FastAPI's own
StarletteHTTPException for 404 is handled by `http_exception_handler` below
*before* the catch-all `unhandled_exception_handler`, so an unmatched route
keeps returning 404 application/problem+json, never 500.
"""

from __future__ import annotations

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.domain.exceptions import (
    AccountLockedError,
    EmailAlreadyExistsError,
    ForbiddenError,
    InvalidCredentialsError,
    InvalidRefreshTokenError,
    NotFoundError,
    OptimisticLockError,
    RateLimitedError,
    SkuAlreadyExistsError,
    TokenReuseDetectedError,
    ValidationError,
)

PROBLEM_CONTENT_TYPE = "application/problem+json"


def problem_response(request: Request, status: int, title: str, detail: str | None = None,
                      retry_after: int | None = None) -> JSONResponse:
    body = {
        "type": "about:blank",
        "title": title,
        "status": status,
        "detail": detail,
        "instance": request.url.path,
    }
    headers = {}
    if retry_after is not None:
        headers["Retry-After"] = str(max(retry_after, 0))
    return JSONResponse(status_code=status, content=body, media_type=PROBLEM_CONTENT_TYPE, headers=headers)


async def domain_error_handler(request: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, EmailAlreadyExistsError):
        # Contract: don't let the error message/timing distinguish "email
        # exists" from other validation failures (anti user-enumeration).
        return problem_response(request, 409, "Conflict", "registration could not be completed")
    if isinstance(exc, SkuAlreadyExistsError):
        return problem_response(request, 409, "Conflict", "sku already registered")
    if isinstance(exc, OptimisticLockError):
        return problem_response(request, 409, "Conflict", "product was modified concurrently; refetch and retry")
    if isinstance(exc, ValidationError):
        return problem_response(request, 400, "Bad Request", str(exc) or "invalid request")
    if isinstance(exc, InvalidCredentialsError):
        return problem_response(request, 401, "Unauthorized", "invalid email or password")
    if isinstance(exc, InvalidRefreshTokenError):
        return problem_response(request, 401, "Unauthorized", "invalid, expired, or revoked refresh token")
    if isinstance(exc, TokenReuseDetectedError):
        return problem_response(request, 401, "Unauthorized", "refresh token reuse detected; session revoked")
    if isinstance(exc, AccountLockedError):
        return problem_response(request, 423, "Locked", "account temporarily locked", retry_after=exc.retry_after_seconds)
    if isinstance(exc, RateLimitedError):
        return problem_response(request, 429, "Too Many Requests", "rate limit exceeded", retry_after=exc.retry_after_seconds)
    if isinstance(exc, ForbiddenError):
        return problem_response(request, 403, "Forbidden", "you do not have permission to perform this action")
    if isinstance(exc, NotFoundError):
        return problem_response(request, 404, "Not Found", str(exc) or "resource not found")
    # Should not happen: every DomainError subclass is handled above.
    return problem_response(request, 500, "Internal Server Error", "an unexpected error occurred")


async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    return problem_response(request, 400, "Bad Request", "invalid request body")


async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    # Preserves FastAPI/Starlette's own 404 (unmatched route), 405, etc.
    # instead of letting them fall through to the generic 500 handler.
    title = {404: "Not Found", 405: "Method Not Allowed", 401: "Unauthorized", 403: "Forbidden"}.get(
        exc.status_code, "Error"
    )
    detail = exc.detail if isinstance(exc.detail, str) else "request could not be processed"
    return problem_response(request, exc.status_code, title, detail)


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    # Never leak stack traces/SQL/internal details to the client.
    return problem_response(request, 500, "Internal Server Error", "an unexpected error occurred")
