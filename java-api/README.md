# java-api

Secure, hexagonal-architecture Spring Boot 3 / Java 17 implementation of the shared
[`docs-and-reports/CONTRACT.md`](../docs-and-reports/CONTRACT.md) contract, built to be directly comparable to its Go
sibling (`golang-api/`, port 8882) and the `csharp-api`/`python-api` siblings (8883/8884). Runs
on **port 8881** by default.

## Architecture

```
com.example.shop/
  domain/                 entities (User, Product, RefreshToken, AuditEvent), exceptions, domain events
  application/
    port/in/               use-case interfaces (AuthUseCase, ProductUseCase)
    port/out/              UserRepository, ProductRepository, RefreshTokenRepository, AuditEventRepository,
                           JtiDenylistRepository, PasswordHasher, TokenIssuer, ClockPort, RateLimiterPort,
                           DomainEventPublisherPort
    service/               AuthService, ProductService - use-case implementations, depend only on ports
  adapter/in/web/          REST controllers, DTOs, security/rate-limit filters, RFC 7807 exception handler
  adapter/out/
    persistence/           JDBC repositories (SQLite), hand-rolled migration runner
    security/              Argon2id hasher, EdDSA JWT issuer, Ed25519 key manager
    events/                Spring ApplicationEventPublisher adapter + @Async audit-event listener
    ratelimit/             in-memory token-bucket rate limiter
  config/                  Spring wiring, properties, security filter chain, admin seeding
```

## Running

Requires only a JDK 17 - Maven itself is downloaded on first run via the wrapper.

```bash
./mvnw spring-boot:run
```

The server starts on `http://localhost:8881`. On first boot it will:
- create `data/shop.db` (SQLite, WAL mode) and run the embedded migration (`V1__init.sql`);
- generate an Ed25519 keypair under `data/keys/` (mode `0600`) if one doesn't exist yet;
- seed an `ADMIN` user if `ADMIN_EMAIL`/`ADMIN_PASSWORD` are set (see below).

## Testing

```bash
./mvnw test
```

9 JUnit5/MockMvc tests across two classes:
- `ShopApplicationTests` - register/login, duplicate email (409), wrong password / unknown user (401,
  same response for both), lockout after 5 failed logins (423 + `Retry-After`), refresh-token rotation
  and reuse detection (401 + whole-family revocation), product CRUD with RBAC (DELETE = ADMIN) and
  IDOR protection (a non-owner cannot PUT/PATCH someone else's product).
- `RateLimitTest` - a separate Spring context with a tiny `login-per-min` limit, verifying `429` +
  `Retry-After` once the bucket is exhausted.

The functional test class uses generous rate-limit settings (see `application-test.yml`) so the many
sequential requests in the lockout/CRUD scenarios aren't themselves rate-limited; the dedicated
`RateLimitTest` class overrides the limit down to 3/min in its own isolated context instead, so the two
don't interfere with each other.

## Configuration (environment variables)

| Var | Default | Notes |
|---|---|---|
| `PORT` | 8881 | |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | _(unset)_ | optional one-time admin seed on first boot |
| `JWT_ISSUER` | `shop-java-api` | |
| `JWT_AUDIENCE` | `shop-clients` | |
| `ACCESS_TOKEN_TTL_MIN` | 10 | |
| `REFRESH_TOKEN_TTL_DAYS` | 7 | |
| `RATE_LIMIT_LOGIN_PER_MIN` | 5 | per IP+email (checked in `AuthController` after the body is parsed) |
| `RATE_LIMIT_LOGIN_IP_PER_MIN` | 20 | per IP across all emails (checked in `RateLimitFilter`) |
| `RATE_LIMIT_GLOBAL_PER_SEC` | 100 | fallback per-IP budget for routes with no dedicated limit |
| `RATE_LIMIT_REGISTER_PER_MIN` | 3 | |
| `RATE_LIMIT_REFRESH_PER_MIN` | 10 | |
| `RATE_LIMIT_PRODUCTS_READ_PER_MIN` | 100 | per authenticated user |
| `RATE_LIMIT_PRODUCTS_WRITE_PER_MIN` | 30 | per authenticated user |
| `CORS_ALLOWED_ORIGINS` | _(empty = none allowed)_ | comma-separated allow-list |
| `LOG_LEVEL` | INFO | |
| `APP_DATA_DIR` | `./data` | where `shop.db` and `keys/` live |

## Example curl flow

```bash
# Register
curl -s -X POST localhost:8881/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"StrongPass123"}'

# Login -> access + refresh tokens
TOKEN_RESPONSE=$(curl -s -X POST localhost:8881/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"StrongPass123"}')
ACCESS_TOKEN=$(echo "$TOKEN_RESPONSE" | python3 -c "import sys,json;print(json.load(sys.stdin)['accessToken'])")

# Create a product
curl -s -X POST localhost:8881/api/v1/products \
  -H "Authorization: Bearer $ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"sku":"SKU-1","name":"Widget","description":"a widget","priceCents":1999,"stock":10,"active":true}'

# List products (paginated)
curl -s "localhost:8881/api/v1/products?page=0&size=20" -H "Authorization: Bearer $ACCESS_TOKEN"

# Delete requires ADMIN role (set ADMIN_EMAIL/ADMIN_PASSWORD on boot, then log in as that user)
curl -s -X DELETE localhost:8881/api/v1/products/<id> -H "Authorization: Bearer $ADMIN_ACCESS_TOKEN"

# Health / readiness / metrics (metrics: loopback or ADMIN only)
curl -s localhost:8881/health
curl -s localhost:8881/ready
curl -s localhost:8881/metrics
```

## Deviations from the task brief (and why)

- **Migrations: hand-rolled runner instead of Flyway.** Flyway's SQLite support needs the separate,
  less battle-tested `flyway-community-db-support` module. A small `MigrationRunner`
  (`adapter/out/persistence/MigrationRunner.java`) that runs versioned `classpath:db/migration/V*.sql`
  files once each (tracked in a `schema_migrations` table) covers this project's one migration with no
  extra runtime dependency or version-compat risk.
- **Rate limiting: hand-rolled token bucket instead of Bucket4j.** `TokenBucketRateLimiterAdapter` is a
  small continuous token bucket per key (`ConcurrentHashMap<String, Bucket>`, capacity = limit,
  refill = limit / window), with a periodic cleanup task. Simpler to reason about at this project's scale and avoids an extra dependency; Bucket4j would
  be the better choice if burst-smoothing or clustered rate limiting were required.
- **EdDSA via `java.security` + jjwt, not BouncyCastle directly.** Ed25519 keys are generated with the
  JDK's built-in `KeyPairGenerator.getInstance("Ed25519")` (available since Java 15); jjwt signs/verifies
  with them directly. BouncyCastle (`bcprov-jdk18on`) is still a dependency, but only because Spring
  Security's `Argon2PasswordEncoder` delegates to BC's Argon2 implementation internally - it's never
  used directly from this codebase.
- **SQLite connection pool capped at 1.** SQLite only supports one writer at a time; rather than the
  plan's "1 writer + N readers" split (which needs a routing `DataSource`), the pool is a single Hikari
  connection with WAL mode, which is simpler and avoids `SQLITE_BUSY` for this project's traffic levels.
  PRAGMAs (`journal_mode=WAL`, `busy_timeout=5000`, `foreign_keys=ON`, `synchronous=NORMAL`) are
  (re-)applied on every `getConnection()` rather than via Hikari's single-statement
  `connectionInitSql`, since the SQLite JDBC driver doesn't reliably run multiple `;`-separated
  statements in one call.
- **`/metrics` counters are a small in-memory `MetricsRegistry`**, not Micrometer/Actuator, to keep the
  surface small; Actuator is still on the classpath (`spring-boot-starter-actuator`) for `/actuator/health`
  but the contract's own `/health`, `/ready`, `/metrics` routes are implemented directly.
- **JWT denylist (for logout) and `audit_events` are both plain SQLite tables**, queried on every
  authenticated request (denylist) - simplest option that matches the contract's SQLite-only storage
  model; for much higher traffic an in-memory/cache layer would be worth adding.
- **HTTP hardening is best-effort within embedded Tomcat's configuration surface.** Body size is
  enforced in two ways (`Content-Length` check + a bounded `InputStream` wrapper) via a custom
  `BodySizeLimitFilter`, capped at 1 MB. Header/body read timeouts and max connections are configured
  via `server.tomcat.*` properties (`connection-timeout`, `accept-count`, `max-connections`,
  `threads.max`) as a reasonable approximation of anti-slowloris protection; a fully custom Tomcat
  connector (separate read/write timeouts per phase) was out of scope here.
- **`X-Forwarded-For` is not parsed** - rate limiting and audit logging use `request.getRemoteAddr()`
  directly. Fine for direct/local comparison testing (this project's purpose); a trusted-proxy allow-list
  would be needed before parsing `X-Forwarded-For` safely in a real deployment.
- **Optimistic locking (`version`) is required on both PUT and PATCH** bodies (not just assumed from an
  `If-Match` header), since the contract doesn't specify a concurrency-control transport - this keeps it
  explicit and simple to test.

## Known limitations / what's left for a production deployment

- No HTTPS termination here (the `Strict-Transport-Security` header is sent, but TLS itself is expected
  to be handled by a reverse proxy in front of this service, matching the sibling Go API's assumptions).
- `CORS_ALLOWED_ORIGINS` is empty by default (no cross-origin access); set it explicitly for browser
  clients.
- The anti-slowloris timeouts are embedded-Tomcat-level approximations, not a fully custom connector.
