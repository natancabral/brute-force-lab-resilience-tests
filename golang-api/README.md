# golang-api

Go 1.26 implementation of the shared contract in
[`../docs-and-reports/CONTRACT.md`](../docs-and-reports/CONTRACT.md), built as a sibling to
`java-api` for direct comparison. Hexagonal architecture (ports & adapters),
`net/http` with Go 1.22+ method+path routing, `modernc.org/sqlite` (pure Go,
no CGO), EdDSA (Ed25519) JWT access tokens, Argon2id password hashing,
opaque rotating refresh tokens, progressive lockout, token-bucket rate
limiting, RBAC + owner checks, and an async in-memory event bus.

## Project layout

```
cmd/api/main.go                      composition root (wiring/DI)
internal/domain/                     entities, value objects, domain errors
internal/application/port/in/        use-case interfaces (AuthUseCase, ProductUseCase)
internal/application/port/out/       repository/infra interfaces (UserRepository, TokenIssuer, ...)
internal/application/service/        use-case implementations (depend only on ports)
internal/adapter/in/web/             HTTP handlers, middleware, RFC 7807 errors
internal/adapter/out/persistence/    SQLite repos + embedded SQL migrations
internal/adapter/out/security/       Argon2id hasher, EdDSA JWT issuer, Ed25519 keys
internal/adapter/out/events/         in-memory bounded event bus + audit subscriber
internal/adapter/out/ratelimit/      token-bucket limiter + IP ban tracker
internal/config/                     env var loading
internal/testutil/                   test harness (fake clock, fully-wired app)
```

## Running

Requires Go 1.26 (no CGO toolchain needed — `modernc.org/sqlite` is pure Go).

```bash
cd golang-api
go run ./cmd/api
```

The server listens on `:8882` by default. On first boot it:

- creates `data/shop.db` (SQLite, WAL mode) and runs embedded migrations;
- generates an Ed25519 keypair under `data/keys/` (`0600` permissions) if absent;
- optionally seeds an admin user from `ADMIN_EMAIL`/`ADMIN_PASSWORD`.

### Environment variables

| Var | Default | Notes |
|---|---|---|
| `PORT` | `8882` | |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | — | optional admin seed on first boot |
| `JWT_ISSUER` | `golang-api` | |
| `JWT_AUDIENCE` | `shop-api` | |
| `ACCESS_TOKEN_TTL_MIN` | `10` | |
| `REFRESH_TOKEN_TTL_DAYS` | `7` | |
| `RATE_LIMIT_LOGIN_PER_MIN` | `5` | per IP+email |
| `RATE_LIMIT_LOGIN_IP_PER_MIN` | `20` | per IP across all emails (stops password spray) |
| `SWAGGER_ENABLED` | `true` | `false` drops `/swagger-ui/` and `/v3/api-docs` (the UI loads from the jsDelivr CDN) |
| `RATE_LIMIT_GLOBAL_PER_SEC` | `100` | (reserved; per-route limits are the enforced ones today) |
| `CORS_ALLOWED_ORIGINS` | — | comma-separated allow-list |
| `LOG_LEVEL` | `info` | `debug`\|`info`\|`warn`\|`error` |
| `DATA_DIR` | `data` | not part of the shared contract; lets tests/CI redirect storage |

Example:

```bash
ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD='SuperSecret123!' \
  JWT_ISSUER=golang-api JWT_AUDIENCE=shop-api \
  PORT=8882 go run ./cmd/api
```

## Testing

```bash
go build ./...
go vet ./...
go test ./...          # add -v for per-test output
```

Tests cover: register (success/duplicate/weak-password), login
(success/failure/anti-enumeration), progressive lockout (via an injected
fake clock, no real sleeps), refresh rotation + reuse detection (revokes the
whole token family), logout/JTI denylist, product CRUD + optimistic
locking, RBAC (admin-only delete) + IDOR protection (owner-or-admin check),
EdDSA JWT validation (rejects `alg:none` and HS256 "confusion" tokens,
rejects tampered tokens), Argon2id hash/verify, and HTTP-level rate-limit
429 behavior (small configured limits, deterministic within a handful of
requests — no timing-dependent sleeps).

## Example curl flows

Assuming the server is running on `localhost:8882`:

```bash
# Register
curl -s -X POST localhost:8882/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"user1@example.com","password":"GoodPassw0rd!"}'

# Login
curl -s -X POST localhost:8882/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"user1@example.com","password":"GoodPassw0rd!"}'
# => {"accessToken":"...","refreshToken":"...","expiresIn":600}

# Create a product (owner = the authenticated user)
curl -s -X POST localhost:8882/api/v1/products \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"sku":"SKU1","name":"Widget","description":"desc","priceCents":1000,"stock":5,"active":true}'

# List products (paginated)
curl -s "localhost:8882/api/v1/products?page=0&size=20&q=widget" \
  -H "Authorization: Bearer $ACCESS_TOKEN"

# Refresh (rotates the refresh token; reusing the old one revokes the family)
curl -s -X POST localhost:8882/api/v1/auth/refresh \
  -H 'Content-Type: application/json' \
  -d "{\"refreshToken\":\"$REFRESH_TOKEN\"}"

# Logout (denylists the access token's jti)
curl -s -X POST localhost:8882/api/v1/auth/logout \
  -H "Authorization: Bearer $ACCESS_TOKEN"

# Delete (ADMIN role only)
curl -s -X DELETE localhost:8882/api/v1/products/$PRODUCT_ID \
  -H "Authorization: Bearer $ADMIN_ACCESS_TOKEN"

# Health / readiness / metrics (metrics: loopback or ADMIN only)
curl -s localhost:8882/health
curl -s localhost:8882/ready
curl -s localhost:8882/metrics
```

Repeating a wrong password 5 times locks the account (`423 Locked` with
`Retry-After`); repeating login attempts quickly beyond
`RATE_LIMIT_LOGIN_PER_MIN` returns `429 Too Many Requests` with
`Retry-After`.

## Deviations from the plan / contract, and why

- **Lockout counting is per-email only** (stored on `users.failed_attempts`/
  `locked_until`, as the contract's table schema defines), not a separate
  `(ip, email)` table — the contract's domain tables don't define such a
  table. Per-IP+email throttling is instead enforced by the dedicated login
  rate limiter, which is explicitly keyed by `ip+email`, giving equivalent
  practical protection without inventing an extra table absent from the
  shared schema.
- **`RATE_LIMIT_GLOBAL_PER_SEC`** is loaded but the enforced limits today are
  the contract's per-route numbers (login/register/refresh per IP(+email),
  products per user) rather than a single global bucket; this matches the
  "Rate limit dedicado" column in the contract's endpoint table more
  directly. Wiring a global per-IP bucket in front of all routes would be a
  small additive change if direct comparison with Java needs it.
- **Password policy**: 12 to 128 characters, no composition rules, as
  defined in `docs-and-reports/CONTRACT.md` (same rule in all four APIs).
- Everything else (endpoints, status codes, JWT claims/algorithm, refresh
  token format/rotation/reuse-detection, RBAC/IDOR rules, event types,
  SQLite pragmas/paths, env var names, HTTP hardening) follows
  `docs-and-reports/CONTRACT.md` as written.

## Verification performed

```bash
go build ./...   # clean
go vet ./...     # clean
go test ./...    # 20 tests, all passing
```

Additionally manually smoke-tested against a running instance: register,
login, product CRUD, RBAC (`403` on non-admin delete, `403` on IDOR
update), refresh rotation, refresh reuse detection (`401` + family
revocation), and progressive lockout (`423` after 5 failed attempts).
