from __future__ import annotations

from tests.conftest import register_and_login


def test_refresh_rotates_token(client):
    pair = register_and_login(client, "refresh1@example.com")
    old_refresh = pair["refreshToken"]

    resp = client.post("/api/v1/auth/refresh", json={"refreshToken": old_refresh})
    assert resp.status_code == 200
    new_pair = resp.json()
    assert new_pair["refreshToken"] != old_refresh
    assert new_pair["accessToken"] != pair["accessToken"]


def test_refresh_reuse_detection_revokes_family(client):
    pair = register_and_login(client, "refresh2@example.com")
    old_refresh = pair["refreshToken"]

    # First use: rotates successfully.
    resp1 = client.post("/api/v1/auth/refresh", json={"refreshToken": old_refresh})
    assert resp1.status_code == 200
    new_refresh = resp1.json()["refreshToken"]

    # Reusing the already-rotated (now revoked) token must be rejected...
    resp2 = client.post("/api/v1/auth/refresh", json={"refreshToken": old_refresh})
    assert resp2.status_code == 401

    # ...and must revoke the whole family, so even the latest valid token
    # from that family stops working.
    resp3 = client.post("/api/v1/auth/refresh", json={"refreshToken": new_refresh})
    assert resp3.status_code == 401


def test_refresh_with_garbage_token_is_401(client):
    resp = client.post("/api/v1/auth/refresh", json={"refreshToken": "not-a-real-token"})
    assert resp.status_code == 401


def test_refresh_missing_token_is_400(client):
    resp = client.post("/api/v1/auth/refresh", json={})
    assert resp.status_code == 400
