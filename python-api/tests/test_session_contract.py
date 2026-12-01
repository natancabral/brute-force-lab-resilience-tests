"""Logout revocation, race-free refresh rotation, race-free lockout and the
length-only password policy (docs-and-reports/CONTRACT.md)."""

from __future__ import annotations

import asyncio

from app.application.ports.in_ports import LoginInput, RefreshInput
from app.domain.exceptions import AccountLockedError
from tests.conftest import register_and_login


def test_logout_revokes_refresh_token(client):
    pair = register_and_login(client, "logout-rt@example.com")
    resp = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {pair['accessToken']}"})
    assert resp.status_code == 204

    resp = client.post("/api/v1/auth/refresh", json={"refreshToken": pair["refreshToken"]})
    assert resp.status_code == 401


def test_concurrent_refresh_only_one_wins(app_and_clock):
    app, client, _ = app_and_clock
    pair = register_and_login(client, "race@example.com")
    auth = app.state.auth_service

    async def attempt():
        try:
            await auth.refresh(RefreshInput(refresh_token=pair["refreshToken"], ip="127.0.0.1"))
            return True
        except Exception:
            return False

    async def run():
        return await asyncio.gather(*(attempt() for _ in range(8)))

    results = asyncio.run(run())
    assert sum(results) == 1


def test_parallel_wrong_passwords_still_lock(app_and_clock):
    app, client, _ = app_and_clock
    register_and_login(client, "par@example.com")
    auth = app.state.auth_service

    async def attempt(password):
        try:
            await auth.login(LoginInput(email="par@example.com", password=password, ip="127.0.0.1"))
        except Exception as exc:  # noqa: BLE001 - only the outcome matters here
            return exc

    async def run():
        await asyncio.gather(*(attempt("wrong-password-123") for _ in range(5)))
        return await attempt("SuperSecret123!")

    assert isinstance(asyncio.run(run()), AccountLockedError)


def test_password_policy_is_length_only(client):
    resp = client.post("/api/v1/auth/register", json={"email": "len@example.com", "password": "correct horse battery"})
    assert resp.status_code == 201, resp.text
    resp = client.post("/api/v1/auth/register", json={"email": "len2@example.com", "password": "Sh0rt!pass1"})
    assert resp.status_code == 400
