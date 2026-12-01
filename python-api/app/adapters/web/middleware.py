"""ASGI middleware: security headers, 1MB body-size limit, and a fast-503
concurrency limiter. Mirrors golang-api's adapter/in/web/middleware.go.

CRITICAL (bug already found/fixed in java-api and golang-api - see
docs-and-reports/CONTRACT.md and git history): a too-strict
`Content-Security-Policy: default-src 'none'` applied to EVERY response
blocks the Swagger UI page's own JS/CSS from loading in the browser (blank
page). FastAPI's default Swagger UI (`fastapi.openapi.docs.get_swagger_ui_html`)
loads swagger-ui-dist's JS/CSS from the jsdelivr CDN
(https://cdn.jsdelivr.net/npm/swagger-ui-dist@.../...), so /docs,
/swagger-ui.html and /swagger-ui/ get a relaxed CSP that allow-lists exactly
that origin, while every other route keeps the strictest
`default-src 'none'`.
"""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp

DOCS_PATHS_PREFIXES = ("/docs", "/swagger-ui", "/v3/api-docs", "/redoc", "/openapi.json")

MAX_BODY_BYTES = 1 << 20  # 1 MB, per docs-and-reports/CONTRACT.md


def _is_docs_path(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") or path.startswith(p) for p in DOCS_PATHS_PREFIXES)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Also doubles as the request counter for /metrics (requests_total and
    the per-status-family counters), since it already wraps every response
    on the way out - avoiding a separate middleware layer just for that.
    """

    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        h = response.headers

        metrics = getattr(request.app.state, "metrics", None)
        if metrics is not None:
            metrics.inc_requests()
            if response.status_code == 429:
                metrics.inc_rate_limited()
            elif response.status_code == 401:
                metrics.inc_unauthorized()
            elif response.status_code == 423:
                metrics.inc_lockouts()
        h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"

        if _is_docs_path(request.url.path):
            h["Content-Security-Policy"] = (
                "default-src 'self'; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "img-src 'self' data: https://cdn.jsdelivr.net; "
                "connect-src 'self'"
            )
        else:
            h["Content-Security-Policy"] = "default-src 'none'"

        h["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/v1/auth"):
            h["Cache-Control"] = "no-store"

        # Never advertise the server stack.
        if "server" in h:
            del h["server"]
        if "X-Powered-By" in h:
            del h["X-Powered-By"]
        return response


class BodySizeLimitMiddleware:
    """Pure ASGI middleware (not BaseHTTPMiddleware) so it can inspect
    Content-Length cheaply and still enforce the cap even when the header is
    absent, by wrapping the `receive` channel and counting bytes as the body
    streams in - Starlette/Uvicorn do not enforce any body size limit by
    default.
    """

    def __init__(self, app: ASGIApp, max_bytes: int = MAX_BODY_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers") or [])
        content_length = headers.get(b"content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_bytes:
                    await _send_413(send)
                    return
            except ValueError:
                pass

        total = 0

        async def limited_receive():
            nonlocal total
            message = await receive()
            if message["type"] == "http.request":
                total += len(message.get("body", b""))
                if total > self.max_bytes:
                    raise _BodyTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _BodyTooLarge:
            await _send_413(send)


class _BodyTooLarge(Exception):
    pass


async def _send_413(send):
    body = (
        b'{"type":"about:blank","title":"Payload Too Large","status":413,'
        b'"detail":"request body exceeds the 1 MB limit"}'
    )
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [(b"content-type", b"application/problem+json")],
        }
    )
    await send({"type": "http.response.body", "body": body})


class ConcurrencyLimiterMiddleware:
    """Bounds in-flight requests, returning 503 fast when the limit is
    exceeded (load shedding), per docs-and-reports/CONTRACT.md.

    Pure ASGI (not BaseHTTPMiddleware) so the slot is held until the whole
    response body has been sent, and a plain counter instead of
    asyncio.Semaphore so a full server rejects immediately instead of
    queueing. The check and the increment run with no await in between, so
    on the single-threaded event loop nothing can interleave. The limit is
    per worker process.
    """

    def __init__(self, app: ASGIApp, max_in_flight: int = 512):
        self.app = app
        self._max = max_in_flight
        self._in_flight = 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if self._in_flight >= self._max:
            response = JSONResponse(
                status_code=503,
                media_type="application/problem+json",
                content={
                    "type": "about:blank",
                    "title": "Service Unavailable",
                    "status": 503,
                    "detail": "server is at capacity, try again shortly",
                    "instance": scope.get("path", ""),
                },
            )
            await response(scope, receive, send)
            return
        self._in_flight += 1
        try:
            await self.app(scope, receive, send)
        finally:
            self._in_flight -= 1
