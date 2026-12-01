"""EdDSA (Ed25519) JWT access-token issuer/validator, implementing the
TokenIssuer port. Mirrors golang-api's EdDSAIssuer
(adapter/out/security/jwt.go) and java-api's JwtTokenIssuerAdapter.

CRITICAL: PyJWT's decode() only rejects alg:none and HS/RS "algorithm
confusion" when `algorithms=[...]` is passed explicitly and does NOT include
"none"/HS*/RS* - see the explicit test in tests/test_jwt_security.py that
exercises this against this exact class. Both encode() and decode() below
pin "EdDSA" and nothing else.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

import jwt
from jwt import InvalidTokenError

from app.adapters.security.keys import KeyPair
from app.application.ports.out_ports import Claims, TokenIssuer
from app.domain.exceptions import InvalidCredentialsError
from app.domain.models import Role

# Clock skew tolerated for iat/nbf/exp validation, per docs-and-reports/CONTRACT.md.
CLOCK_SKEW_SECONDS = 30


class InvalidTokenDomainError(Exception):
    pass


class EdDSAIssuer(TokenIssuer):
    def __init__(self, keys: KeyPair, issuer: str, audience: str, access_ttl: timedelta):
        self._keys = keys
        self._issuer = issuer
        self._audience = audience
        self._access_ttl = access_ttl

    def issue_access_token(self, user_id: str, role: Role) -> tuple[str, str, datetime]:
        now = datetime.now(timezone.utc)
        exp = now + self._access_ttl
        jti = secrets.token_hex(16)

        payload = {
            "iss": self._issuer,
            "aud": self._audience,
            "sub": user_id,
            "role": role.value if isinstance(role, Role) else str(role),
            "jti": jti,
            "iat": now,
            "nbf": now,
            "exp": exp,
        }

        token = jwt.encode(
            payload,
            self._keys.private_pem,
            algorithm="EdDSA",
            headers={"kid": self._keys.kid},
        )
        return token, jti, exp

    def validate_access_token(self, token: str) -> Claims:
        try:
            payload = jwt.decode(
                token,
                self._keys.public_pem,
                # Pin the algorithm explicitly: this is what rejects alg:none
                # and HS/RS algorithm-confusion attacks. Never pass the
                # caller-supplied header's alg back into this list.
                algorithms=["EdDSA"],
                issuer=self._issuer,
                audience=self._audience,
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": ["exp", "iat", "nbf", "sub", "jti"]},
            )
        except InvalidTokenError:
            raise InvalidCredentialsError()

        return Claims(
            subject=payload["sub"],
            role=payload.get("role", ""),
            jti=payload["jti"],
            issued_at=datetime.fromtimestamp(payload["iat"], tz=timezone.utc),
            expiry=datetime.fromtimestamp(payload["exp"], tz=timezone.utc),
        )
