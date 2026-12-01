"""Composition root: wires every adapter behind the application ports
(hexagonal architecture) and builds the FastAPI app. Mirrors golang-api's
cmd/api/main.go and java-api's ShopApplication+config package.
"""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.cors import CORSMiddleware

from app.adapters.events.bus import InMemoryEventBus
from app.adapters.persistence.audit_repo import SqliteAuditEventRepository
from app.adapters.persistence.db import Database
from app.adapters.persistence.product_repo import SqliteProductRepository
from app.adapters.persistence.token_repo import SqliteTokenRepository
from app.adapters.persistence.user_repo import SqliteUserRepository
from app.adapters.ratelimit.token_bucket import BanTracker, TokenBucketLimiter
from app.adapters.security.clock import SystemClock
from app.adapters.security.jwt_issuer import EdDSAIssuer
from app.adapters.security.keys import load_or_generate_keypair
from app.adapters.security.password import Argon2idHasher
from app.adapters.web.auth_router import router as auth_router
from app.adapters.web.health_router import router as health_router
from app.adapters.web.metrics import Metrics
from app.adapters.web.middleware import (
    BodySizeLimitMiddleware,
    ConcurrencyLimiterMiddleware,
    SecurityHeadersMiddleware,
)
from app.adapters.web.problem import (
    domain_error_handler,
    http_exception_handler,
    unhandled_exception_handler,
    validation_error_handler,
)
from app.adapters.web.products_router import router as products_router
from app.adapters.web.swagger_router import router as swagger_router
from app.application.services.auth_service import AuthService
from app.application.services.product_service import ProductService
from app.config import Settings, load_settings
from app.domain.exceptions import DomainError
from app.domain.models import Role, User
from app.logging_setup import configure_logging

logger = logging.getLogger("python-api")


async def _seed_admin(users: SqliteUserRepository, hasher: Argon2idHasher, clock: SystemClock, cfg: Settings) -> None:
    if not cfg.ADMIN_EMAIL or not cfg.ADMIN_PASSWORD:
        return
    email = cfg.ADMIN_EMAIL.strip().lower()
    if await users.exists_by_email(email):
        return
    admin = User(
        id=str(uuid.uuid4()),
        email=email,
        password_hash=hasher.hash(cfg.ADMIN_PASSWORD),
        role=Role.ADMIN,
        created_at=clock.now(),
    )
    await users.create(admin)
    logger.info("admin_seeded", extra={"email": email})


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    configure_logging(cfg.LOG_LEVEL)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        data_dir = Path(cfg.DATA_DIR)
        db = Database(data_dir)
        keys = load_or_generate_keypair(data_dir / "keys")

        user_repo = SqliteUserRepository(db)
        product_repo = SqliteProductRepository(db)
        token_repo = SqliteTokenRepository(db)
        audit_repo = SqliteAuditEventRepository(db)

        hasher = Argon2idHasher()
        issuer = EdDSAIssuer(
            keys, cfg.JWT_ISSUER, cfg.JWT_AUDIENCE, timedelta(minutes=cfg.ACCESS_TOKEN_TTL_MIN)
        )
        clock = SystemClock()

        event_bus = InMemoryEventBus(audit_repo)
        consumer_task = event_bus.start()

        auth_service = AuthService(
            users=user_repo,
            tokens=token_repo,
            hasher=hasher,
            issuer=issuer,
            events=event_bus,
            clock=clock,
            refresh_ttl=timedelta(days=cfg.REFRESH_TOKEN_TTL_DAYS),
            jti_denylist=token_repo,
        )
        product_service = ProductService(products=product_repo, events=event_bus, clock=clock)

        await _seed_admin(user_repo, hasher, clock, cfg)

        app.state.db = db
        app.state.auth_service = auth_service
        app.state.product_service = product_service
        app.state.issuer = issuer
        app.state.jti_denylist = token_repo
        app.state.limiter = TokenBucketLimiter()
        app.state.ban_tracker = BanTracker()
        app.state.event_bus = event_bus
        app.state.metrics = Metrics()
        app.state.cfg = cfg

        logger.info("server_starting", extra={"port": cfg.PORT})
        try:
            yield
        finally:
            logger.info("shutting_down")
            await event_bus.stop()
            db.close()

    app = FastAPI(
        title="python-api",
        description="FastAPI implementation of the shared java-api/golang-api/csharp-api/python-api "
                     "shop contract (docs-and-reports/CONTRACT.md).",
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/docs" if cfg.SWAGGER_ENABLED else None,
        redoc_url="/redoc" if cfg.SWAGGER_ENABLED else None,
        openapi_url="/openapi.json" if cfg.SWAGGER_ENABLED else None,
    )

    # Exception handlers (RFC 7807 application/problem+json everywhere).
    # Order of registration doesn't matter for dispatch (Starlette resolves
    # by walking the exception's MRO for the most specific registered
    # class), but StarletteHTTPException MUST be handled explicitly so an
    # unmatched route keeps returning its own 404 instead of falling through
    # to the generic 500 catch-all - see problem.py's docstring.
    app.add_exception_handler(DomainError, domain_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)

    # Middleware, innermost-added first (Starlette executes the LAST-added
    # middleware outermost/first). Desired outer->inner order: body-size
    # limit, CORS, security headers, concurrency limiter.
    app.add_middleware(ConcurrencyLimiterMiddleware, max_in_flight=512)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_allowed_origins_list or [],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=1 << 20)

    app.include_router(health_router)
    if cfg.SWAGGER_ENABLED:
        app.include_router(swagger_router)
    app.include_router(auth_router)
    app.include_router(products_router)

    return app


app = create_app()
