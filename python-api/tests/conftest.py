from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.application.ports.out_ports import Clock
from app.config import Settings
from app.main import create_app


class FakeClock(Clock):
    """A settable clock, injected into AuthService/ProductService in place
    of SystemClock so tests can simulate lockout expiry without sleeping.
    """

    def __init__(self, start: datetime | None = None):
        # Must start close to the real wall clock: AuthService computes
        # `expiresIn` as (exp - clock.now()), where `exp` comes from
        # EdDSAIssuer using the REAL system clock (JWT iat/nbf/exp are
        # deliberately not injectable - see jwt_issuer.py). A fake clock
        # parked on an arbitrary date would make expiresIn wildly wrong.
        self._now = start or datetime.now(timezone.utc)

    def now(self) -> datetime:
        return self._now

    def advance(self, delta: timedelta) -> None:
        self._now += delta


@pytest.fixture
def app_and_clock(tmp_path):
    settings = Settings(
        PORT="0",
        DATA_DIR=str(tmp_path / "data"),
        JWT_ISSUER="test-issuer",
        JWT_AUDIENCE="test-audience",
        ACCESS_TOKEN_TTL_MIN=10,
        REFRESH_TOKEN_TTL_DAYS=7,
        # High login/global limits by default so rate limiting doesn't
        # interfere with tests that aren't specifically about rate limits
        # (see test_rate_limit.py for the dedicated, low-limit scenario).
        RATE_LIMIT_LOGIN_PER_MIN=1000,
        RATE_LIMIT_LOGIN_IP_PER_MIN=1000,
        RATE_LIMIT_GLOBAL_PER_SEC=1000,
        LOG_LEVEL="warning",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        fake_clock = FakeClock()
        # Swap in the fake clock after startup (lifespan already wired the
        # real SystemClock into both services' constructors).
        app.state.auth_service._clock = fake_clock
        app.state.product_service._clock = fake_clock
        yield app, client, fake_clock


@pytest.fixture
def client(app_and_clock):
    _, client, _ = app_and_clock
    return client


@pytest.fixture
def clock(app_and_clock):
    _, _, clock = app_and_clock
    return clock


def register_and_login(client, email="user@example.com", password="SuperSecret123!") -> dict:
    client.post("/api/v1/auth/register", json={"email": email, "password": password})
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()
