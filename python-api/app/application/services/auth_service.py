"""AuthService: implements AuthUseCase, depending only on port ABCs
(constructor/dependency injection). Mirrors golang-api's
application/service/auth_service.go and java-api's AuthService.
"""

from __future__ import annotations

import secrets
import uuid
from datetime import timedelta

from app.application.ports.in_ports import (
    AuthUseCase,
    LoginInput,
    RefreshInput,
    RegisterInput,
    RegisterOutput,
    TokenPairOutput,
)
from app.application.ports.out_ports import (
    Clock,
    EventPublisher,
    JtiDenylistRepository,
    PasswordHasher,
    TokenIssuer,
    TokenRepository,
    UserRepository,
)
from app.domain.exceptions import (
    AccountLockedError,
    EmailAlreadyExistsError,
    InvalidCredentialsError,
    InvalidRefreshTokenError,
    TokenReuseDetectedError,
    ValidationError,
)
from app.domain.models import Product, RefreshToken, Role, User

MAX_FAILURES_BEFORE_LOCK = 5
BASE_LOCK_DURATION = timedelta(minutes=15)
MAX_LOCK_DURATION = timedelta(hours=2)

MIN_PASSWORD_LEN = 12
MAX_PASSWORD_LEN = 128


def new_id() -> str:
    return str(uuid.uuid4())


def _validate_password(password: str) -> None:
    """Shared policy from docs-and-reports/CONTRACT.md: 12 to 128 characters (Unicode
    code points), no composition rules (NIST SP 800-63B)."""
    if not MIN_PASSWORD_LEN <= len(password) <= MAX_PASSWORD_LEN:
        raise ValidationError("password must be 12 to 128 characters")


def _validate_email(email: str) -> None:
    email = (email or "").strip()
    if not email or "@" not in email or len(email) > 254:
        raise ValidationError("invalid email")


class AuthService(AuthUseCase):
    def __init__(
        self,
        users: UserRepository,
        tokens: TokenRepository,
        hasher: PasswordHasher,
        issuer: TokenIssuer,
        events: EventPublisher,
        clock: Clock,
        refresh_ttl: timedelta,
        jti_denylist: JtiDenylistRepository,
    ):
        self._users = users
        self._tokens = tokens
        self._hasher = hasher
        self._issuer = issuer
        self._events = events
        self._clock = clock
        self._refresh_ttl = refresh_ttl
        self._jti_denylist = jti_denylist

    async def register(self, input: RegisterInput) -> RegisterOutput:
        _validate_email(input.email)
        _validate_password(input.password)

        email = input.email.strip().lower()
        if await self._users.exists_by_email(email):
            # Still hash the password before returning, to keep response
            # timing similar to the success path (anti user-enumeration).
            self._hasher.hash(input.password)
            raise EmailAlreadyExistsError()

        password_hash = self._hasher.hash(input.password)
        user = User(
            id=new_id(),
            email=email,
            password_hash=password_hash,
            role=Role.USER,
            created_at=self._clock.now(),
        )
        await self._users.create(user)

        self._events.publish("UserRegistered", actor=user.id, details={"email": user.email})

        return RegisterOutput(id=user.id, email=user.email, role=user.role)

    async def login(self, input: LoginInput) -> TokenPairOutput:
        now = self._clock.now()

        user = await self._users.find_by_email(input.email.strip().lower())
        if user is None:
            # User doesn't exist: run the dummy hash comparison so response
            # timing matches the "wrong password" path, then return the same
            # generic error (anti user-enumeration).
            self._hasher.verify(input.password, self._hasher.dummy_hash())
            self._events.publish(
                "LoginFailed", actor="anonymous", ip=input.ip,
                details={"email": input.email, "reason": "no_such_user"},
            )
            raise InvalidCredentialsError()

        if user.is_locked(now):
            self._events.publish(
                "LoginFailed", actor=user.id, ip=input.ip, details={"reason": "locked"},
            )
            retry_after = int((user.locked_until - now).total_seconds()) + 1
            raise AccountLockedError(retry_after_seconds=retry_after)

        if not self._hasher.verify(input.password, user.password_hash):
            failed = await self._users.increment_failed_attempts(user.id)
            # Only the request whose increment lands exactly on a multiple of
            # the threshold applies the lock, so parallel failures lock once.
            if failed >= MAX_FAILURES_BEFORE_LOCK and failed % MAX_FAILURES_BEFORE_LOCK == 0:
                cycle = failed // MAX_FAILURES_BEFORE_LOCK
                duration = BASE_LOCK_DURATION
                for _ in range(1, cycle):
                    duration *= 2
                    if duration >= MAX_LOCK_DURATION:
                        duration = MAX_LOCK_DURATION
                        break
                await self._users.set_locked_until(user.id, now + duration)

                self._events.publish(
                    "AccountLocked", actor=user.id, ip=input.ip,
                    details={"lock_duration_seconds": duration.total_seconds(), "failed_attempts": failed},
                )
                raise AccountLockedError(retry_after_seconds=int(duration.total_seconds()))

            self._events.publish(
                "LoginFailed", actor=user.id, ip=input.ip,
                details={"failed_attempts": failed},
            )
            raise InvalidCredentialsError()

        # Success: reset failure counters.
        user.failed_attempts = 0
        user.locked_until = None
        await self._users.update(user)

        pair = await self._issue_token_pair(user, family_id=new_id())

        self._events.publish("LoginSucceeded", actor=user.id, ip=input.ip)

        return pair

    async def _issue_token_pair(self, user: User, family_id: str, token_id: str | None = None) -> TokenPairOutput:
        access_token, _, exp = self._issuer.issue_access_token(user.id, user.role)
        plain_refresh, hashed_refresh = _new_refresh_token_pair()

        rt = RefreshToken(
            id=token_id or new_id(),
            user_id=user.id,
            token_hash=hashed_refresh,
            family_id=family_id,
            expires_at=self._clock.now() + self._refresh_ttl,
            created_at=self._clock.now(),
        )
        await self._tokens.create(rt)

        expires_in = int((exp - self._clock.now()).total_seconds())
        return TokenPairOutput(access_token=access_token, refresh_token=plain_refresh, expires_in=expires_in)

    async def refresh(self, input: RefreshInput) -> TokenPairOutput:
        hashed = _hash_token(input.refresh_token)
        rt = await self._tokens.find_by_hash(hashed)
        if rt is None:
            raise InvalidRefreshTokenError()

        now = self._clock.now()

        if rt.revoked_at is not None:
            # Reuse of an already-rotated/revoked token: revoke the whole
            # family and alert.
            await self._tokens.revoke_family(rt.family_id)
            self._events.publish(
                "TokenReuseDetected", actor=rt.user_id, ip=input.ip,
                details={"family_id": rt.family_id},
            )
            raise TokenReuseDetectedError()

        if rt.expires_at < now:
            raise InvalidRefreshTokenError()

        user = await self._users.find_by_id(rt.user_id)
        if user is None:
            raise InvalidRefreshTokenError()

        # Rotate: claim the old token with a conditional revoke first. If a
        # concurrent request already rotated it, this one lost the race and
        # is treated exactly like reuse of a revoked token.
        new_rt_id = new_id()
        if not await self._tokens.revoke_if_active(rt.id, replaced_by=new_rt_id):
            await self._tokens.revoke_family(rt.family_id)
            self._events.publish(
                "TokenReuseDetected", actor=rt.user_id, ip=input.ip,
                details={"family_id": rt.family_id},
            )
            raise TokenReuseDetectedError()

        return await self._issue_token_pair(user, family_id=rt.family_id, token_id=new_rt_id)

    async def logout(self, access_token: str) -> None:
        try:
            claims = self._issuer.validate_access_token(access_token)
        except Exception:
            raise InvalidRefreshTokenError()

        await self._jti_denylist.denylist(claims.jti, claims.expiry)
        # The access token carries no refresh family, so revoke every active
        # refresh token of the user (same behavior as java-api/csharp-api).
        # Otherwise the 7-day refresh token keeps minting access tokens.
        await self._tokens.revoke_all_for_user(claims.subject)


def _new_refresh_token_pair() -> tuple[str, str]:
    import base64
    import hashlib

    raw = secrets.token_bytes(32)
    plain = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    hashed = hashlib.sha256(plain.encode("ascii")).hexdigest()
    return plain, hashed


def _hash_token(token: str) -> str:
    import hashlib

    return hashlib.sha256(token.encode("ascii")).hexdigest()
