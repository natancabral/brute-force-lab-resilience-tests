"""Rate-limiting FastAPI dependencies: token-bucket per route, keyed by IP,
by IP+body-email (login), or by authenticated user, with IP-ban escalation
after repeated violations. Mirrors golang-api's rateLimitMiddleware in
adapter/in/web/middleware.go.
"""

from __future__ import annotations

from typing import Callable

from fastapi import Depends, Request

from app.adapters.ratelimit.token_bucket import BanTracker, TokenBucketLimiter
from app.adapters.web.deps import client_ip
from app.application.ports.out_ports import EventPublisher
from app.domain.exceptions import RateLimitedError


def _route_key(request: Request) -> str:
    route = request.scope.get("route")
    path_fmt = getattr(route, "path", request.url.path) if route else request.url.path
    return f"{request.method} {path_fmt}"


async def _peek_login_email(request: Request) -> str:
    try:
        body = await request.json()
        email = body.get("email", "") if isinstance(body, dict) else ""
        return str(email).strip().lower()
    except Exception:
        return ""


def _get_limiter(request: Request) -> TokenBucketLimiter:
    return request.app.state.limiter


def _get_ban_tracker(request: Request) -> BanTracker:
    return request.app.state.ban_tracker


def _get_events(request: Request) -> EventPublisher:
    return request.app.state.event_bus


def rate_limit_by_ip(rate_per_min: int, burst: int | None = None) -> Callable:
    burst = burst if burst is not None else rate_per_min

    async def dependency(
        request: Request,
        limiter: TokenBucketLimiter = Depends(_get_limiter),
        ban: BanTracker = Depends(_get_ban_tracker),
        events: EventPublisher = Depends(_get_events),
    ) -> None:
        await _enforce(request, limiter, ban, events, key=f"{_route_key(request)}|ip:{client_ip(request)}",
                        rate_per_min=rate_per_min, burst=burst)

    return dependency


def rate_limit_login() -> Callable:
    """Keyed by IP+email per docs-and-reports/CONTRACT.md ("5/min por IP+email"). Unlike
    register/refresh (fixed limits, not configurable per contract), the
    login rate is read from `RATE_LIMIT_LOGIN_PER_MIN` on every request
    (via app.state.cfg) rather than captured once at import time, so the
    env var actually takes effect and tests can override it per-app.
    """

    async def dependency(
        request: Request,
        limiter: TokenBucketLimiter = Depends(_get_limiter),
        ban: BanTracker = Depends(_get_ban_tracker),
        events: EventPublisher = Depends(_get_events),
    ) -> None:
        cfg = request.app.state.cfg
        ip = client_ip(request)
        # Per-IP ceiling first: without it every new email gets a fresh
        # IP+email bucket and a spray across many accounts is never throttled.
        ip_rate = cfg.RATE_LIMIT_LOGIN_IP_PER_MIN
        await _enforce(request, limiter, ban, events, key=f"{_route_key(request)}|ip:{ip}",
                       rate_per_min=ip_rate, burst=ip_rate)

        rate_per_min = cfg.RATE_LIMIT_LOGIN_PER_MIN
        email = await _peek_login_email(request)
        key = f"{_route_key(request)}|ip:{ip}:email:{email}"
        await _enforce(request, limiter, ban, events, key=key, rate_per_min=rate_per_min, burst=rate_per_min)

    return dependency


def rate_limit_by_user(rate_per_min: int, burst: int | None = None) -> Callable:
    """Keyed by the authenticated user id when available (set on
    request.state.current_user by require_auth, which FastAPI's dependency
    cache ensures runs at most once per request), else falls back to IP.
    """
    burst = burst if burst is not None else rate_per_min

    async def dependency(
        request: Request,
        limiter: TokenBucketLimiter = Depends(_get_limiter),
        ban: BanTracker = Depends(_get_ban_tracker),
        events: EventPublisher = Depends(_get_events),
    ) -> None:
        user = getattr(request.state, "current_user", None)
        if user is not None:
            key = f"{_route_key(request)}|user:{user.user_id}"
        else:
            key = f"{_route_key(request)}|ip:{client_ip(request)}"
        await _enforce(request, limiter, ban, events, key=key, rate_per_min=rate_per_min, burst=burst)

    return dependency


async def _enforce(request: Request, limiter: TokenBucketLimiter, ban: BanTracker, events: EventPublisher,
                    key: str, rate_per_min: int, burst: int) -> None:
    ip = client_ip(request)

    banned, retry_after = ban.is_banned(ip)
    if banned:
        raise RateLimitedError(retry_after_seconds=int(retry_after) + 1)

    allowed, retry_after = limiter.allow(key, rate_per_min, burst)
    if not allowed:
        if ban.record_violation(ip):
            events.publish("IpBanned", actor=ip, ip=ip)
        events.publish("RateLimited", actor=ip, ip=ip, details={"key": key})
        raise RateLimitedError(retry_after_seconds=int(retry_after) + 1)

    ban.record_success(ip)
