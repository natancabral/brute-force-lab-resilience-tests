from __future__ import annotations

from fastapi import APIRouter, Depends, Header, Request, Response

from app.adapters.web.deps import CurrentUser, client_ip, get_auth_service, require_auth
from app.adapters.web.ratelimit_deps import rate_limit_by_ip, rate_limit_login
from app.adapters.web.schemas import (
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
    RegisterResponse,
    TokenResponse,
)
from app.application.ports.in_ports import AuthUseCase, LoginInput, RefreshInput, RegisterInput
from app.domain.exceptions import ValidationError

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=201,
    dependencies=[Depends(rate_limit_by_ip(3, 3))],
)
async def register(body: RegisterRequest, auth: AuthUseCase = Depends(get_auth_service)) -> RegisterResponse:
    result = await auth.register(RegisterInput(email=body.email, password=body.password))
    return RegisterResponse(id=result.id, email=result.email, role=result.role.value)


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_login())],
)
async def login(body: LoginRequest, request: Request, auth: AuthUseCase = Depends(get_auth_service)) -> TokenResponse:
    pair = await auth.login(LoginInput(email=body.email, password=body.password, ip=client_ip(request)))
    return TokenResponse(access_token=pair.access_token, refresh_token=pair.refresh_token, expires_in=pair.expires_in)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_by_ip(10, 10))],
)
async def refresh(
    body: RefreshRequest,
    request: Request,
    auth: AuthUseCase = Depends(get_auth_service),
) -> TokenResponse:
    token = body.refresh_token
    if not token:
        token = request.cookies.get("refreshToken")
    if not token:
        raise ValidationError("refreshToken is required")

    pair = await auth.refresh(RefreshInput(refresh_token=token, ip=client_ip(request)))
    return TokenResponse(access_token=pair.access_token, refresh_token=pair.refresh_token, expires_in=pair.expires_in)


@router.post("/logout", status_code=204)
async def logout(
    authorization: str | None = Header(default=None),
    user: CurrentUser = Depends(require_auth),
    auth: AuthUseCase = Depends(get_auth_service),
) -> Response:
    token = authorization[len("Bearer "):]
    await auth.logout(token)
    return Response(status_code=204)
