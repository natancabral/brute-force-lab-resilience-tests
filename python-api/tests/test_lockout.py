from __future__ import annotations

from datetime import timedelta


def test_account_locks_after_five_failed_logins(client, clock):
    email = "locktest@example.com"
    client.post("/api/v1/auth/register", json={"email": email, "password": "SuperSecret123!"})

    for _ in range(4):
        resp = client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password"})
        assert resp.status_code == 401

    # 5th failure triggers the lock.
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password"})
    assert resp.status_code == 423
    assert "Retry-After" in resp.headers

    # Even the correct password is rejected while locked.
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": "SuperSecret123!"})
    assert resp.status_code == 423


def test_account_unlocks_after_lock_duration_elapses(client, clock):
    email = "unlocktest@example.com"
    client.post("/api/v1/auth/register", json={"email": email, "password": "SuperSecret123!"})

    for _ in range(5):
        client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password"})

    resp = client.post("/api/v1/auth/login", json={"email": email, "password": "SuperSecret123!"})
    assert resp.status_code == 423

    # Fast-forward the injected fake clock past the 15-minute base lockout.
    clock.advance(timedelta(minutes=16))

    resp = client.post("/api/v1/auth/login", json={"email": email, "password": "SuperSecret123!"})
    assert resp.status_code == 200


def test_lockout_doubles_on_second_cycle(client, clock):
    email = "doubletest@example.com"
    client.post("/api/v1/auth/register", json={"email": email, "password": "SuperSecret123!"})

    # First cycle: 5 failures -> ~15 minute lock.
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password"})
    clock.advance(timedelta(minutes=16))

    # Second cycle: 5 more failures -> lock should double to ~30 minutes.
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password"})

    # Not yet past the doubled lock duration.
    clock.advance(timedelta(minutes=20))
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": "SuperSecret123!"})
    assert resp.status_code == 423

    # Past the doubled (30 min) duration from the second lock's start.
    clock.advance(timedelta(minutes=15))
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": "SuperSecret123!"})
    assert resp.status_code == 200
