"""FastAPI dependency-injection wiring: pulls composed services/adapters off
`request.app.state` (populated once at startup in main.py's lifespan) and
exposes them as `Depends(...)` callables, plus the Bearer-JWT auth
dependency and RBAC/owner-check helpers.
"""

from __future__ import annotations

import ipaddress

from fastapi import Depends, Header, Request

from app.application.ports.in_ports import AuthUseCase, ProductUseCase
from app.application.ports.out_ports import JtiDenylistRepository, TokenIssuer
from app.domain.exceptions import ForbiddenError, InvalidCredentialsError


def get_auth_service(request: Request) -> AuthUseCase:
    return request.app.state.auth_service


def get_product_service(request: Request) -> ProductUseCase:
    return request.app.state.product_service


def get_issuer(request: Request) -> TokenIssuer:
    return request.app.state.issuer


def get_jti_denylist(request: Request) -> JtiDenylistRepository:
    return request.app.state.jti_denylist


def get_metrics(request: Request):
    return request.app.state.metrics


def client_ip(request: Request) -> str:
    if request.client is None:
        return "unknown"
    return request.client.host


def is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


class CurrentUser:
    __slots__ = ("user_id", "role", "jti")

    def __init__(self, user_id: str, role: str, jti: str):
        self.user_id = user_id
        self.role = role
        self.jti = jti

    @property
    def is_admin(self) -> bool:
        return self.role == "ADMIN"


async def require_auth(
    request: Request,
    authorization: str | None = Header(default=None),
    issuer: TokenIssuer = Depends(get_issuer),
    jti_denylist: JtiDenylistRepository = Depends(get_jti_denylist),
) -> CurrentUser:
    if not authorization or not authorization.startswith("Bearer "):
        raise InvalidCredentialsError("missing bearer token")
    token = authorization[len("Bearer "):]

    try:
        claims = issuer.validate_access_token(token)
    except Exception:
        raise InvalidCredentialsError("invalid or expired token")

    if await jti_denylist.is_denylisted(claims.jti):
        raise InvalidCredentialsError("token has been revoked")

    user = CurrentUser(user_id=claims.subject, role=claims.role, jti=claims.jti)
    request.state.current_user = user
    return user


def require_admin(user: CurrentUser = Depends(require_auth)) -> CurrentUser:
    if not user.is_admin:
        raise ForbiddenError("admin role required")
    return user


async def require_admin_or_loopback(
    request: Request,
    authorization: str | None = Header(default=None),
    issuer: TokenIssuer = Depends(get_issuer),
    jti_denylist: JtiDenylistRepository = Depends(get_jti_denylist),
) -> None:
    ip = client_ip(request)
    if is_loopback(ip):
        return
    if not authorization or not authorization.startswith("Bearer "):
        raise ForbiddenError("admin role or loopback access required")
    token = authorization[len("Bearer "):]
    try:
        claims = issuer.validate_access_token(token)
    except Exception:
        raise ForbiddenError("admin role or loopback access required")
    if await jti_denylist.is_denylisted(claims.jti):
        raise ForbiddenError("admin role or loopback access required")
    if claims.role != "ADMIN":
        raise ForbiddenError("admin role or loopback access required")
