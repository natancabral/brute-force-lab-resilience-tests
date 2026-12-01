"""Dedicated test-only app with very low rate limits (short windows), per
the task brief's "rate-limit 429 behavior with short test-only windows".
Kept separate from conftest.py's default `client` fixture (which uses high
limits so other tests aren't accidentally rate-limited).
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def test_login_rate_limit_returns_429_with_retry_after(tmp_path):
    settings = Settings(
        PORT="0",
        DATA_DIR=str(tmp_path / "data"),
        RATE_LIMIT_LOGIN_PER_MIN=2,  # burst of 2, per rate_limit_login(5,5) override below
        RATE_LIMIT_GLOBAL_PER_SEC=1000,
        LOG_LEVEL="warning",
    )
    app = create_app(settings)
    with TestClient(app) as client:
        client.post("/api/v1/auth/register", json={"email": "ratelimited@example.com", "password": "SuperSecret123!"})

        # RATE_LIMIT_LOGIN_PER_MIN=2 above sets both the refill rate and the
        # burst capacity for this route (see rate_limit_login() in
        # ratelimit_deps.py), so the 3rd request within the same minute
        # should already be throttled.
        statuses = []
        for _ in range(7):
            resp = client.post(
                "/api/v1/auth/login",
                json={"email": "ratelimited@example.com", "password": "wrong-password"},
            )
            statuses.append(resp.status_code)

        assert 429 in statuses
        idx = statuses.index(429)
        resp = client.post(
            "/api/v1/auth/login", json={"email": "ratelimited@example.com", "password": "wrong-password"}
        )
        assert resp.status_code == 429
        assert "Retry-After" in resp.headers
        assert int(resp.headers["Retry-After"]) >= 0


def test_register_rate_limit_returns_429(tmp_path):
    settings = Settings(PORT="0", DATA_DIR=str(tmp_path / "data"), LOG_LEVEL="warning")
    app = create_app(settings)
    with TestClient(app) as client:
        statuses = []
        for i in range(6):
            resp = client.post(
                "/api/v1/auth/register",
                json={"email": f"burst{i}@example.com", "password": "SuperSecret123!"},
            )
            statuses.append(resp.status_code)
        assert 429 in statuses
