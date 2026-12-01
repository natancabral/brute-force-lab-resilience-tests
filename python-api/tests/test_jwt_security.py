"""Explicit tests that PyJWT, as used by EdDSAIssuer, rejects alg:none and
HS/RS "algorithm confusion" attacks. This is the exact risk called out in
the task brief: PyJWT's decode() only rejects these when `algorithms=[...]`
is passed explicitly and pinned - these tests exercise EdDSAIssuer itself
(not a mocked/simplified reimplementation) to prove the real adapter is
safe.
"""

from __future__ import annotations

from datetime import timedelta

import jwt
import pytest

from app.adapters.security.jwt_issuer import EdDSAIssuer
from app.adapters.security.keys import load_or_generate_keypair
from app.domain.exceptions import InvalidCredentialsError
from app.domain.models import Role


@pytest.fixture
def issuer(tmp_path):
    keys = load_or_generate_keypair(tmp_path / "keys")
    return EdDSAIssuer(keys, issuer="test-issuer", audience="test-audience", access_ttl=timedelta(minutes=10))


def test_legitimate_token_validates(issuer):
    token, jti, exp = issuer.issue_access_token("user-123", Role.USER)
    claims = issuer.validate_access_token(token)
    assert claims.subject == "user-123"
    assert claims.jti == jti
    assert claims.role == "USER"


def test_alg_none_token_is_rejected(issuer):
    """A forged token with header alg:none and no signature must never
    validate, even though it carries a legitimate-looking payload."""
    forged = jwt.encode(
        {
            "iss": "test-issuer", "aud": "test-audience", "sub": "attacker",
            "role": "ADMIN", "jti": "forged-jti",
        },
        key="",
        algorithm="none",
    )
    with pytest.raises(InvalidCredentialsError):
        issuer.validate_access_token(forged)


def test_hs256_confusion_using_public_key_as_hmac_secret_is_rejected(issuer):
    """Classic RS/HS (here Ed25519/HS) confusion attack: an attacker who
    knows the server's PUBLIC key tries to sign an HS256 token using that
    public key bytes as the HMAC secret, hoping a naive verifier that
    doesn't pin the algorithm will accept it.

    PyJWT's high-level jwt.encode() actually refuses outright to build an
    HS256 token from a PEM-formatted key (it detects the key "looks
    asymmetric" and raises InvalidKeyError) - a nice extra safety net, but
    it means we have to forge the token by hand at the JWS level to
    actually exercise EdDSAIssuer.validate_access_token()'s own defenses,
    the same way a real attacker would (they are not using PyJWT to attack
    PyJWT).
    """
    import base64
    import hashlib
    import hmac
    import json

    public_pem = issuer._keys.public_pem

    def b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "iss": "test-issuer", "aud": "test-audience", "sub": "attacker",
        "role": "ADMIN", "jti": "forged-jti-2",
    }
    signing_input = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(payload).encode())}"
    signature = hmac.new(public_pem, signing_input.encode("ascii"), hashlib.sha256).digest()
    forged = f"{signing_input}.{b64url(signature)}"

    with pytest.raises(InvalidCredentialsError):
        issuer.validate_access_token(forged)


def test_token_signed_with_different_keypair_is_rejected(tmp_path, issuer):
    """A validly-formed EdDSA token, but signed by a DIFFERENT (attacker-
    controlled) Ed25519 key, must not validate against this issuer's
    public key."""
    other_keys = load_or_generate_keypair(tmp_path / "other-keys")
    other_issuer = EdDSAIssuer(other_keys, issuer="test-issuer", audience="test-audience",
                                access_ttl=timedelta(minutes=10))
    token, _, _ = other_issuer.issue_access_token("attacker", Role.ADMIN)

    with pytest.raises(InvalidCredentialsError):
        issuer.validate_access_token(token)


def test_expired_token_is_rejected(issuer):
    expired_issuer = EdDSAIssuer(
        issuer._keys, issuer="test-issuer", audience="test-audience", access_ttl=timedelta(seconds=-120)
    )
    token, _, _ = expired_issuer.issue_access_token("user-123", Role.USER)
    with pytest.raises(InvalidCredentialsError):
        issuer.validate_access_token(token)


def test_wrong_audience_is_rejected(tmp_path, issuer):
    wrong_aud_issuer = EdDSAIssuer(
        issuer._keys, issuer="test-issuer", audience="some-other-audience", access_ttl=timedelta(minutes=10)
    )
    token, _, _ = wrong_aud_issuer.issue_access_token("user-123", Role.USER)
    with pytest.raises(InvalidCredentialsError):
        issuer.validate_access_token(token)
