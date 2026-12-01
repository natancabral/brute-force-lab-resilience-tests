# python-api

FastAPI (Python 3.14) implementation of the shared contract in
[`../docs-and-reports/CONTRACT.md`](../docs-and-reports/CONTRACT.md), built as a sibling to
`java-api`, `golang-api` and `csharp-api` for direct comparison. Hexagonal
architecture (ports & adapters), stdlib `sqlite3` behind `asyncio.to_thread`,
EdDSA (Ed25519) JWT access tokens via PyJWT, Argon2id password hashing via
`argon2-cffi`, opaque rotating refresh tokens, progressive lockout,
token-bucket rate limiting, RBAC + owner checks, and an async in-memory event
bus (`asyncio.Queue` + background consumer task).

## Project layout

```
app/domain/                          entities, Role enum, domain exceptions
app/application/ports/                ABCs: in_ports (AuthUseCase, ProductUseCase),
                                       out_ports (UserRepository, TokenIssuer, ...)
app/application/services/             use-case implementations (depend only on ports)
app/adapters/web/                     FastAPI routers, schemas, middleware, RFC 7807 errors
app/adapters/persistence/             SQLite repos + embedded SQL migrations
app/adapters/security/                Argon2id hasher, EdDSA JWT issuer, Ed25519 keys
app/adapters/events/                  in-memory bounded event bus + audit subscriber
app/adapters/ratelimit/               token-bucket limiter + IP ban tracker
app/config.py                         env var loading (pydantic-settings)
app/main.py                           composition root (wiring/DI, FastAPI app)
tests/                                pytest + FastAPI TestClient
```

## Setup

Requires Python 3.14. Dependencies are installed into a project-local venv
(never into the system/global Python):

```bash
cd python-api
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Running

```bash
.venv/bin/uvicorn app.main:app --port 8884
```

The server listens on `:8884` by default (configurable via `PORT`, though
uvicorn's own `--port` flag is what actually binds the socket — keep them in
sync, or use `--port "$PORT"`). On first boot it:

- creates `data/shop.db` (SQLite, WAL mode) and runs the embedded migration;
- generates an Ed25519 keypair under `data/keys/` (`0600` permissions) if absent;
- optionally seeds an admin user from `ADMIN_EMAIL`/`ADMIN_PASSWORD`.

For a server header matching the other siblings (none at all), run with
`--no-server-header`:

```bash
.venv/bin/uvicorn app.main:app --port 8884 --no-server-header
```

### Swagger UI / OpenAPI

FastAPI generates OpenAPI/Swagger UI automatically. For consistency with the
other three siblings, the same document is additionally served at the
java-api/golang-api-style paths:

- Swagger UI: `http://localhost:8884/swagger-ui.html` or `http://localhost:8884/swagger-ui/`
  (FastAPI's own UI is also available at `/docs`)
- OpenAPI JSON: `http://localhost:8884/v3/api-docs` (also at FastAPI's own `/openapi.json`)

These routes are public (no auth, no rate limit, no IP-ban enforcement) and
get a relaxed Content-Security-Policy that allow-lists `cdn.jsdelivr.net`
(where FastAPI's bundled Swagger UI loads its JS/CSS from) — every other
route keeps the strict `default-src 'none'`. See the docstring at the top of
`app/adapters/web/middleware.py` for the exact bug this avoids (a
too-strict CSP applied to every response blanks out the Swagger UI page in
the browser — already hit and fixed in java-api and golang-api).

### Environment variables

| Var | Default | Notes |
|---|---|---|
| `PORT` | `8884` | informational; pass `--port` to uvicorn to actually bind it |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | — | optional admin seed on first boot |
| `JWT_ISSUER` | `python-api` | |
| `JWT_AUDIENCE` | `shop-api` | |
| `ACCESS_TOKEN_TTL_MIN` | `10` | |
| `REFRESH_TOKEN_TTL_DAYS` | `7` | |
| `RATE_LIMIT_LOGIN_PER_MIN` | `5` | per IP+email; also sets that bucket's burst capacity |
| `RATE_LIMIT_LOGIN_IP_PER_MIN` | `20` | per IP across all emails (stops password spray) |
| `SWAGGER_ENABLED` | `true` | `false` drops `/docs`, `/swagger-ui/` and `/v3/api-docs` (the UI loads from the jsDelivr CDN) |
| `RATE_LIMIT_GLOBAL_PER_SEC` | `100` | loaded; see Deviations |
| `CORS_ALLOWED_ORIGINS` | — | comma-separated allow-list |
| `LOG_LEVEL` | `info` | `debug`\|`info`\|`warning`\|`error` |
| `DATA_DIR` | `data` | not part of the shared contract; lets tests/CI redirect storage |

Example:

```bash
ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD='SuperSecret123!' \
  JWT_ISSUER=python-api JWT_AUDIENCE=shop-api \
  PORT=8884 .venv/bin/uvicorn app.main:app --port 8884
```

## Testing

```bash
.venv/bin/pytest -q          # add -v for per-test output
```

33 tests cover: register (success/duplicate-email/weak-password), login
(success/failure/anti-enumeration — unknown user and wrong password return
the identical 401), progressive lockout including the doubling second cycle
(via an injected fake `Clock`, no real sleeps), refresh rotation + reuse
detection (revokes the whole token family), logout/JTI denylist, product
CRUD + optimistic locking (`version` conflict → 409), RBAC (admin-only
delete) + IDOR protection (owner-or-admin check on PUT/PATCH), unmatched
routes returning 404 (not 500), EdDSA JWT validation explicitly rejecting
`alg:none`, HS256 "algorithm confusion" (hand-forged at the JWS level, since
PyJWT's own `encode()` refuses to build that forgery for you), tokens signed
by a different keypair, expired tokens, and wrong-audience tokens — and
HTTP-level rate-limit `429` behavior with small, test-only configured
limits (deterministic within a handful of requests, no timing-dependent
sleeps).

## Example curl flows

Assuming the server is running on `localhost:8884`:

```bash
# Register
curl -s -X POST localhost:8884/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"user1@example.com","password":"GoodPassw0rd!"}'

# Login
curl -s -X POST localhost:8884/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"user1@example.com","password":"GoodPassw0rd!"}'
# => {"accessToken":"...","refreshToken":"...","expiresIn":600}

# Create a product (owner = the authenticated user)
curl -s -X POST localhost:8884/api/v1/products \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"sku":"SKU1","name":"Widget","description":"desc","priceCents":1000,"stock":5,"active":true}'

# List products (paginated)
curl -s "localhost:8884/api/v1/products?page=0&size=20&q=widget" \
  -H "Authorization: Bearer $ACCESS_TOKEN"

# Refresh (rotates the refresh token; reusing the old one revokes the family)
curl -s -X POST localhost:8884/api/v1/auth/refresh \
  -H 'Content-Type: application/json' \
  -d "{\"refreshToken\":\"$REFRESH_TOKEN\"}"

# Logout (denylists the access token's jti)
curl -s -X POST localhost:8884/api/v1/auth/logout \
  -H "Authorization: Bearer $ACCESS_TOKEN"

# Delete (ADMIN role only)
curl -s -X DELETE localhost:8884/api/v1/products/$PRODUCT_ID \
  -H "Authorization: Bearer $ADMIN_ACCESS_TOKEN"

# Health / readiness / metrics (metrics: loopback or ADMIN only)
curl -s localhost:8884/health
curl -s localhost:8884/ready
curl -s localhost:8884/metrics
```

Repeating a wrong password 5 times locks the account (`423 Locked` with
`Retry-After`); repeating login attempts quickly beyond
`RATE_LIMIT_LOGIN_PER_MIN` returns `429 Too Many Requests` with
`Retry-After` first (the login route's rate limit and the lockout threshold
are both 5 by default, so in practice the rate limiter is usually what you
hit first on a tight retry loop — raise `RATE_LIMIT_LOGIN_PER_MIN` if you
want to observe the 423 lockout path manually via curl instead of through
the test suite's injected clock).

## Deviations from the Java/Go siblings, and why

- **SQLite access is synchronous `sqlite3`, not `aiosqlite`.** A single
  process-wide connection (`check_same_thread=False`) guarded by a
  `threading.Lock`, with every call dispatched through `asyncio.to_thread`
  so it never blocks the event loop. This mirrors golang-api's
  `db.SetMaxOpenConns(1)` choice (SQLite allows exactly one writer at a
  time, so serializing access is equivalent there too) while keeping the
  dependency surface to the standard library. See
  `app/adapters/persistence/db.py`'s docstring.
- **Domain layer uses plain `@dataclass`, not Pydantic models** — kept free
  of any web/serialization framework dependency per hexagonal architecture.
  Only `app/adapters/web/schemas.py` (the inbound web adapter) uses
  Pydantic, for request/response DTOs and validation.
- **Lockout counting is per-email only** (stored on `users.failed_attempts`/
  `locked_until`, as the contract's table schema defines), not a separate
  `(ip, email)` table — the contract's domain tables don't define one.
  Per-IP+email throttling is instead enforced by the dedicated login rate
  limiter, explicitly keyed by `ip+email` (same approach as golang-api).
- **`RATE_LIMIT_GLOBAL_PER_SEC`** is loaded into config but not wired to a
  single global bucket; the enforced limits today are the contract's
  per-route numbers (register/login/refresh per IP(+email), products per
  user), matching the "Rate limit dedicado" column in the contract's
  endpoint table directly — same deviation golang-api documents.
- **Password policy**: 12 to 128 characters, no composition rules, as
  defined in `docs-and-reports/CONTRACT.md` (same rule in all four APIs).
- **No separate `recoverPanic`/`accessLog`/`requestID` middleware layers**
  like golang-api's: FastAPI/Starlette's own exception-handling middleware
  (`ServerErrorMiddleware`) already converts any unhandled exception into
  the registered `Exception` handler (`unhandled_exception_handler` in
  `app/adapters/web/problem.py`), which serves the same "never leak a stack
  trace" purpose as a panic-recovery middleware. Structured JSON logging
  covers the audit-log need; a dedicated request-id/access-log middleware
  was judged non-essential to the contract and left out to keep the
  middleware stack smaller.
- **Concurrency limiter is a best-effort fast-path check** (`asyncio.Semaphore`
  with a non-blocking `_value > 0` peek) rather than a true atomic
  try-acquire, since `asyncio.Semaphore` has no non-blocking `acquire()`;
  under a very tight race this can very rarely let one extra request past
  the stated cap before blocking on the `async with`. Given the limiter's
  purpose (graceful 503 load-shedding under sustained overload, not a hard
  precise cap), this is an acceptable approximation — documented in
  `app/adapters/web/middleware.py`.
- Everything else (endpoints, status codes, JWT claims/algorithm/kid,
  refresh token format/rotation/reuse-detection, RBAC/IDOR rules, event
  types, SQLite pragmas/paths, env var names, HTTP hardening, RFC 7807
  error shape) follows `docs-and-reports/CONTRACT.md` as written, verified directly
  against golang-api's implementation for exact wire-format parity
  (camelCase JSON fields, identical problem+json structure, identical
  claims).

## Verification performed

```bash
.venv/bin/pytest -q     # 33 tests, all passing
```

Additionally manually smoke-tested against a running instance (see
commands above): `/health`, `/ready`, `/v3/api-docs`, `/swagger-ui.html`,
`/swagger-ui/`, `/docs` (FastAPI's own UI) all return `200`; register →
login → create product → list → get → refresh (rotation) → refresh-reuse
(`401` + family revocation) → non-admin delete (`403`, IDOR/RBAC) →
admin login → admin delete (`204`) → `/metrics` from loopback (no auth
needed); progressive lockout confirmed via the test suite's fake clock
(`423` after 5 failures, doubling on the second cycle); an unmatched route
returns `404` `application/problem+json`, never `500`; the `Server` header
is absent when run with `--no-server-header`.

An explicit script was also run directly against `PyJWT` + `cryptography`
before writing any application code, confirming that `jwt.decode(...,
algorithms=["EdDSA"])` rejects both a hand-crafted `alg:none` token and an
HS256 "confusion" token signed with the server's own public key as the
HMAC secret — the exact risk flagged in the task brief.
