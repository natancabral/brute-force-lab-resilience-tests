from __future__ import annotations


def test_register_success(client):
    resp = client.post(
        "/api/v1/auth/register", json={"email": "alice@example.com", "password": "SuperSecret123!"}
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["email"] == "alice@example.com"
    assert body["role"] == "USER"
    assert "id" in body


def test_register_duplicate_email_is_conflict(client):
    client.post("/api/v1/auth/register", json={"email": "bob@example.com", "password": "SuperSecret123!"})
    resp = client.post("/api/v1/auth/register", json={"email": "bob@example.com", "password": "SuperSecret123!"})
    assert resp.status_code == 409
    assert resp.headers["content-type"] == "application/problem+json"


def test_register_weak_password_rejected(client):
    resp = client.post("/api/v1/auth/register", json={"email": "weak@example.com", "password": "short"})
    assert resp.status_code == 400


def test_login_success_returns_token_pair(client):
    client.post("/api/v1/auth/register", json={"email": "carol@example.com", "password": "SuperSecret123!"})
    resp = client.post("/api/v1/auth/login", json={"email": "carol@example.com", "password": "SuperSecret123!"})
    assert resp.status_code == 200
    body = resp.json()
    assert "accessToken" in body and "refreshToken" in body and body["expiresIn"] > 0


def test_login_wrong_password_is_401(client):
    client.post("/api/v1/auth/register", json={"email": "dave@example.com", "password": "SuperSecret123!"})
    resp = client.post("/api/v1/auth/login", json={"email": "dave@example.com", "password": "WrongPassword123!"})
    assert resp.status_code == 401


def test_login_unknown_user_same_error_as_wrong_password(client):
    """Anti user-enumeration: unknown user and wrong password both yield
    the same generic 401, per docs-and-reports/CONTRACT.md."""
    resp_unknown = client.post(
        "/api/v1/auth/login", json={"email": "nobody@example.com", "password": "WhateverPassword123!"}
    )
    client.post("/api/v1/auth/register", json={"email": "erin@example.com", "password": "SuperSecret123!"})
    resp_wrong = client.post(
        "/api/v1/auth/login", json={"email": "erin@example.com", "password": "WrongPassword123!"}
    )
    assert resp_unknown.status_code == 401
    assert resp_wrong.status_code == 401
    assert resp_unknown.json()["detail"] == resp_wrong.json()["detail"]


def test_logout_revokes_access_token(client):
    client.post("/api/v1/auth/register", json={"email": "frank@example.com", "password": "SuperSecret123!"})
    login = client.post("/api/v1/auth/login", json={"email": "frank@example.com", "password": "SuperSecret123!"}).json()
    access = login["accessToken"]

    resp = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {access}"})
    assert resp.status_code == 204

    # The same (now denylisted) access token must be rejected afterwards.
    resp2 = client.get("/api/v1/products", headers={"Authorization": f"Bearer {access}"})
    assert resp2.status_code == 401


def test_unmatched_route_is_404_not_500(client):
    resp = client.get("/this-route-does-not-exist")
    assert resp.status_code == 404
    assert resp.headers["content-type"] == "application/problem+json"
