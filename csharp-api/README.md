# csharp-api

ASP.NET Core 8 / C# implementation of the shared contract in
[`../docs-and-reports/CONTRACT.md`](../docs-and-reports/CONTRACT.md), built as a sibling to
`java-api` and `golang-api` for direct comparison. Hexagonal architecture
(ports & adapters), `Microsoft.Data.Sqlite` (raw parameterized SQL, no
heavy ORM), EdDSA (Ed25519) JWT access tokens via `NSec.Cryptography`,
Argon2id password hashing via `Konscious.Security.Cryptography.Argon2`,
opaque rotating refresh tokens, progressive lockout, token-bucket rate
limiting with IP-ban escalation, RBAC + owner checks, and an async
in-memory event bus (`System.Threading.Channels`).

## Project layout

```
Program.cs                            composition root (DI wiring, Kestrel/pipeline config)
Domain/                               User, Product, RefreshToken, AuditEvent, Role
Domain/Events/                        domain events (UserRegistered, LoginFailed, ...)
Domain/Exceptions/                    domain exceptions (mapped to RFC 7807 responses)
Application/Ports/In/                 IAuthUseCase, IProductUseCase
Application/Ports/Out/                IUserRepository, ITokenIssuer, IRateLimiter, ...
Application/Services/                 AuthService, ProductService (depend only on ports)
Adapters/In/Web/                      controllers, DTOs, middleware (auth, rate-limit,
                                       security headers, body-size-limit, exceptions)
Adapters/Out/Persistence/             SQLite repos + embedded-SQL migration runner
Adapters/Out/Security/                Argon2id hasher, EdDSA JWT issuer, Ed25519 KeyManager
Adapters/Out/RateLimit/               token-bucket limiter + IP ban tracker
Adapters/Out/Events/                  bounded Channel event bus + BackgroundService subscriber
Config/                               AppOptions (env var loading)
tests/ShopApi.Tests/                  xUnit + WebApplicationFactory integration tests
```

## Running

Requires the .NET 8 SDK. In this sandbox it's installed at `$HOME/.dotnet`
and is **not** on `PATH` by default, so every command below needs:

```bash
export PATH="$HOME/.dotnet:$PATH"
export DOTNET_ROOT="$HOME/.dotnet"
```

Then:

```bash
cd csharp-api
dotnet run
```

The server listens on `:8883` by default. On first boot it:

- creates `data/shop.db` (SQLite, WAL mode) and runs the embedded migration;
- generates an Ed25519 keypair under `data/keys/` (`0600` permissions on
  Unix) if absent;
- optionally seeds an admin user from `ADMIN_EMAIL`/`ADMIN_PASSWORD`.

### Environment variables

| Var | Default | Notes |
|---|---|---|
| `PORT` | `8883` | |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | — | optional admin seed on first boot |
| `JWT_ISSUER` | `shop-api` | |
| `JWT_AUDIENCE` | `shop-clients` | |
| `ACCESS_TOKEN_TTL_MIN` | `10` | |
| `REFRESH_TOKEN_TTL_DAYS` | `7` | |
| `RATE_LIMIT_LOGIN_PER_MIN` | `5` | per IP+email |
| `RATE_LIMIT_LOGIN_IP_PER_MIN` | `20` | per IP across all emails (stops password spray) |
| `RATE_LIMIT_GLOBAL_PER_SEC` | `50` | per-IP bucket across all non-exempt routes |
| `CORS_ALLOWED_ORIGINS` | — | comma-separated allow-list |
| `LOG_LEVEL` | `Information` | `Trace`\|`Debug`\|`Information`\|`Warning`\|`Error` |
| `DATA_DIR` | `data` | not part of the shared contract; lets tests/CI redirect storage |
| `RATE_LIMIT_REGISTER_PER_MIN` / `RATE_LIMIT_REFRESH_PER_MIN` / `RATE_LIMIT_PRODUCTS_READ_PER_MIN` / `RATE_LIMIT_PRODUCTS_WRITE_PER_MIN` | `3`/`10`/`100`/`30` | not part of the shared contract's required list; added so the dedicated per-route buckets follow the same env-var convention and so tests can raise them |

Example:

```bash
ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD='SuperSecret123!' \
  JWT_ISSUER=shop-api JWT_AUDIENCE=shop-clients \
  PORT=8883 dotnet run
```

## Swagger / OpenAPI

- Spec (JSON): `GET /v3/api-docs`
- UI: `GET /swagger-ui.html` (302-redirects to `/swagger-ui/index.html`,
  matching `java-api`'s URLs)

Both are public (no auth, no rate limiting, no IP-ban blocking) and the
Swagger UI route gets a relaxed CSP (`default-src 'self'; ...`) so its
same-origin assets load, while every other response keeps the strict
`default-src 'none'`. Use "Authorize" in the UI with the `accessToken`
from `/api/v1/auth/login` (prefixed `Bearer `).

## Testing

```bash
cd csharp-api
dotnet test
```

19 xUnit integration tests (via `WebApplicationFactory<Program>` against a
throwaway temp-file SQLite db, never the real `data/shop.db`) cover:
register (success/duplicate-email), login (success/failure/lockout via an
injected `FakeClock`, no real sleeps), refresh rotation + reuse detection
(revokes the whole token family), logout/JTI denylist, product CRUD +
optimistic locking (409 on stale version), RBAC (admin-only delete) + IDOR
protection (403 on non-owner PUT), EdDSA JWT validation (rejects
`alg:none`, HS256 "confusion" tokens, and tampered payloads), and
route-level 429 rate-limit behavior with `Retry-After` (a separate factory
with a deliberately low `RATE_LIMIT_LOGIN_PER_MIN`).

## Example curl flows

Assuming the server is running on `localhost:8883`:

```bash
# Register
curl -s -X POST localhost:8883/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"user1@example.com","password":"GoodPassw0rd!"}'

# Login
curl -s -X POST localhost:8883/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"user1@example.com","password":"GoodPassw0rd!"}'
# => {"accessToken":"...","refreshToken":"...","expiresIn":600}

# Create a product (owner = the authenticated user)
curl -s -X POST localhost:8883/api/v1/products \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"sku":"SKU1","name":"Widget","description":"desc","priceCents":1000,"stock":5,"active":true}'

# List products (paginated)
curl -s "localhost:8883/api/v1/products?page=0&size=20&q=widget" \
  -H "Authorization: Bearer $ACCESS_TOKEN"

# Refresh (rotates the refresh token; reusing the old one revokes the family)
curl -s -X POST localhost:8883/api/v1/auth/refresh \
  -H 'Content-Type: application/json' \
  -d "{\"refreshToken\":\"$REFRESH_TOKEN\"}"

# Logout (denylists the access token's jti)
curl -s -X POST localhost:8883/api/v1/auth/logout \
  -H "Authorization: Bearer $ACCESS_TOKEN"

# Delete (ADMIN role only)
curl -s -X DELETE localhost:8883/api/v1/products/$PRODUCT_ID \
  -H "Authorization: Bearer $ADMIN_ACCESS_TOKEN"

# Health / readiness / metrics (metrics: loopback or ADMIN only)
curl -s localhost:8883/health
curl -s localhost:8883/ready
curl -s localhost:8883/metrics
```

Repeating a wrong password 5 times locks the account (`423 Locked` with
`Retry-After`); repeating login attempts quickly beyond
`RATE_LIMIT_LOGIN_PER_MIN` returns `429 Too Many Requests` with
`Retry-After`.

## Deviations from the plan / contract, and why

- **Ed25519 via `NSec.Cryptography` 22.4.0, not the BCL.** .NET 8's own
  `System.Security.Cryptography` does not expose a cross-platform Ed25519
  signer (no `Ed25519`/`SignatureAlgorithm` type ships in the net8.0 BCL on
  this platform — verified directly before committing to a library). The
  newest `NSec.Cryptography` (26.x) targets net9.0 only; `22.4.0` is the
  latest version that still targets `net8.0`/`netstandard2.1` and was
  verified end-to-end (keypair generation, sign, verify) before use. JWTs
  are otherwise hand-rolled (not via a generic JWT library): the header's
  `alg` is checked against the literal string `"EdDSA"` before any
  signature bytes are touched, so `alg:none` and HS/RS "confusion" tokens
  are rejected outright rather than relying on a library's algorithm
  allow-list.
- **`Microsoft.Data.Sqlite` pinned to `8.0.11`**, not the newest `11.0.0`,
  which targets `net10.0` only and fails to restore against this project's
  `net8.0` target.
- **Login/register/refresh/products-read/products-write rate limits are
  each configurable via their own env var** (see table above) in addition
  to the two the contract requires (`RATE_LIMIT_LOGIN_PER_MIN`,
  `RATE_LIMIT_GLOBAL_PER_SEC`). The contract doesn't ask for this, but it
  follows the same convention and is what let the integration test suite
  raise the register/refresh/products buckets independently of the
  5-failure account-lockout threshold without the two mechanisms
  interfering with each other.
- **Lockout counting is per-email only**, stored on `users.failed_attempts`
  / `locked_until` as the contract's table schema defines, not a separate
  `(ip, email)` table (the contract's domain tables don't define one).
  Per-IP+email throttling is handled separately by the dedicated login
  rate limiter, which *is* keyed by `ip+email` (sniffed from the request
  body before model binding, since the limiter runs ahead of MVC routing).
- **Route handlers are ASP.NET Core controllers**, not minimal-API endpoint
  groups — chosen for parity with `java-api`'s Spring MVC controllers and
  to keep attribute-based routing/model-binding/validation idiomatic,
  while still keeping them thin (every action just maps a DTO, calls the
  application-service port, and maps the result).
- **Auth is a custom middleware, not `AddAuthentication().AddJwtBearer()`.**
  The standard JWT bearer handler is built around `Microsoft.IdentityModel`,
  which does not support a hand-pinned EdDSA/Ed25519 signature algorithm
  out of the box. `JwtAuthMiddleware` parses/validates the token itself
  (via the same `ITokenIssuer` used to issue it) and populates
  `HttpContext.User`; controllers check `HttpContext.IsAuthenticated()`
  explicitly rather than using `[Authorize]`.
- Everything else (endpoints, status codes, JWT claims/algorithm, refresh
  token format/rotation/reuse-detection, RBAC/IDOR rules, event types,
  SQLite pragmas/paths, env var names, HTTP hardening, Swagger URLs)
  follows `docs-and-reports/CONTRACT.md` and the `java-api`/`golang-api` siblings as
  written.

## Verification performed

```bash
dotnet build       # clean, 0 warnings/errors
dotnet test         # 19 tests, all passing
```

Additionally manually smoke-tested against a running instance (`dotnet run`
in the background, `curl` against it, then stopped):

- `GET /health`, `GET /ready` → `200`, no `Server`/`X-Powered-By` headers.
- `GET /v3/api-docs` → `200`, valid OpenAPI 3.0 JSON.
- `GET /swagger-ui.html` → `302` to `/swagger-ui/index.html` → `200`
  (relaxed CSP on Swagger routes, strict `default-src 'none'` elsewhere).
- Full flow: register → login (user) → login (seeded admin) → create
  product → list products → delete as non-admin (`403`) → delete as admin
  (`204`) → re-fetch deleted product (`404` problem+json, not a generic
  `500`).
