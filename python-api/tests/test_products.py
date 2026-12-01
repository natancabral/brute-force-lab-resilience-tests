from __future__ import annotations

from tests.conftest import register_and_login


def _auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _create_product(client, token, sku="SKU-001", **overrides) -> dict:
    body = {
        "sku": sku, "name": "Widget", "description": "A widget",
        "priceCents": 1999, "stock": 10, "active": True,
    }
    body.update(overrides)
    resp = client.post("/api/v1/products", json=body, headers=_auth_header(token))
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_create_and_get_product(client):
    pair = register_and_login(client, "owner1@example.com")
    token = pair["accessToken"]

    created = _create_product(client, token, sku="SKU-100")
    resp = client.get(f"/api/v1/products/{created['id']}", headers=_auth_header(token))
    assert resp.status_code == 200
    assert resp.json()["sku"] == "SKU-100"


def test_duplicate_sku_is_conflict(client):
    pair = register_and_login(client, "owner2@example.com")
    token = pair["accessToken"]
    _create_product(client, token, sku="SKU-DUP")

    resp = client.post(
        "/api/v1/products",
        json={"sku": "SKU-DUP", "name": "Other", "description": "", "priceCents": 100, "stock": 1, "active": True},
        headers=_auth_header(token),
    )
    assert resp.status_code == 409


def test_list_products_paginated(client):
    pair = register_and_login(client, "owner3@example.com")
    token = pair["accessToken"]
    for i in range(3):
        _create_product(client, token, sku=f"SKU-LIST-{i}")

    resp = client.get("/api/v1/products?page=0&size=2", headers=_auth_header(token))
    assert resp.status_code == 200
    body = resp.json()
    assert body["size"] == 2
    assert len(body["items"]) == 2
    assert body["total"] >= 3


def test_owner_can_update_own_product(client):
    pair = register_and_login(client, "owner4@example.com")
    token = pair["accessToken"]
    created = _create_product(client, token, sku="SKU-UPD")

    resp = client.put(
        f"/api/v1/products/{created['id']}",
        json={
            "sku": "SKU-UPD", "name": "Updated Name", "description": "updated",
            "priceCents": 2999, "stock": 5, "active": False, "version": created["version"],
        },
        headers=_auth_header(token),
    )
    assert resp.status_code == 200
    assert resp.json()["name"] == "Updated Name"
    assert resp.json()["version"] == created["version"] + 1


def test_non_owner_cannot_update_product_idor(client):
    owner_pair = register_and_login(client, "owner5@example.com")
    other_pair = register_and_login(client, "intruder5@example.com")
    created = _create_product(client, owner_pair["accessToken"], sku="SKU-IDOR")

    resp = client.put(
        f"/api/v1/products/{created['id']}",
        json={
            "sku": "SKU-IDOR", "name": "Hacked", "description": "", "priceCents": 1,
            "stock": 1, "active": True, "version": created["version"],
        },
        headers=_auth_header(other_pair["accessToken"]),
    )
    assert resp.status_code == 403


def test_optimistic_lock_conflict_on_stale_version(client):
    pair = register_and_login(client, "owner6@example.com")
    token = pair["accessToken"]
    created = _create_product(client, token, sku="SKU-OPTLOCK")

    stale_version = created["version"]
    body = {
        "sku": "SKU-OPTLOCK", "name": "First Update", "description": "",
        "priceCents": 100, "stock": 1, "active": True, "version": stale_version,
    }
    resp1 = client.put(f"/api/v1/products/{created['id']}", json=body, headers=_auth_header(token))
    assert resp1.status_code == 200

    # Retrying with the now-stale version must conflict.
    resp2 = client.put(f"/api/v1/products/{created['id']}", json=body, headers=_auth_header(token))
    assert resp2.status_code == 409


def test_patch_partial_update(client):
    pair = register_and_login(client, "owner7@example.com")
    token = pair["accessToken"]
    created = _create_product(client, token, sku="SKU-PATCH")

    resp = client.patch(
        f"/api/v1/products/{created['id']}",
        json={"stock": 42, "version": created["version"]},
        headers=_auth_header(token),
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["stock"] == 42
    assert body["name"] == created["name"]  # untouched field preserved


def test_non_admin_cannot_delete_product(client):
    pair = register_and_login(client, "owner8@example.com")
    token = pair["accessToken"]
    created = _create_product(client, token, sku="SKU-DEL-NOADMIN")

    resp = client.delete(f"/api/v1/products/{created['id']}", headers=_auth_header(token))
    assert resp.status_code == 403


def test_admin_can_delete_any_product(app_and_clock):
    app, client, _ = app_and_clock
    owner_pair = register_and_login(client, "owner9@example.com")
    created = _create_product(client, owner_pair["accessToken"], sku="SKU-DEL-ADMIN")

    register_and_login(client, "admin9@example.com")

    # Promote the second user to ADMIN directly through the repository -
    # equivalent to how the real ADMIN_EMAIL/ADMIN_PASSWORD seed works, but
    # without depending on process-level env vars inside a single test run.
    import asyncio

    from app.domain.models import Role

    user_repo = app.state.auth_service._users

    async def _promote():
        user = await user_repo.find_by_email("admin9@example.com")
        user.role = Role.ADMIN
        await user_repo.update(user)

    asyncio.run(_promote())

    # Re-login so the new access token carries the ADMIN role claim.
    admin_login = client.post(
        "/api/v1/auth/login", json={"email": "admin9@example.com", "password": "SuperSecret123!"}
    ).json()

    resp = client.delete(
        f"/api/v1/products/{created['id']}", headers=_auth_header(admin_login["accessToken"])
    )
    assert resp.status_code == 204


def test_products_require_auth(client):
    resp = client.get("/api/v1/products")
    assert resp.status_code == 401
