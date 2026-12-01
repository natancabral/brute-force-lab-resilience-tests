# restest

`restest` is a **local resilience/security test client** for the five
sibling APIs in this repository — `java-api/` (8881), `golang-api/`
(8882), `csharp-api/` (8883), `python-api/` (8884) and `rust-api/` (8885). It is used to
validate — not to break — the defenses described in
[`../docs-and-reports/CONTRACT.md`](../docs-and-reports/CONTRACT.md): login lockout, rate limiting
(`429` + `Retry-After`), anti-slowloris HTTP timeouts, SQL-injection
resistance, broken-authorization (IDOR) and JWT-tampering resistance. It
then produces a side-by-side comparison report of how all four
implementations behave under the same load/attack.

This is **not** an offensive tool. By default it only targets
loopback/localhost/private-use addresses (see the `--allow-remote` flag
below) and uses a small built-in list of clearly fake test credentials —
never real-world leaked credentials. It is meant to be run by the owner of
these APIs against their own local instances, as part of verifying that
the security work in those projects actually holds up.

## Build & run

```sh
cd restest
go build ./cmd/restest
./restest --scenario login-flood
```

or, without a separate build step:

```sh
go run ./cmd/restest --scenario login-flood
```

The repo root also has [`../start.sh`](../start.sh), which starts all four
APIs and offers to run `restest` against them in one step.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--java` | `http://localhost:8881` | base URL of the java-api target |
| `--go` | `http://localhost:8882` | base URL of the golang-api target |
| `--csharp` | `http://localhost:8883` | base URL of the csharp-api target |
| `--python` | `http://localhost:8884` | base URL of the python-api target |
| `--rust` | `http://localhost:8885` | base URL of the rust-api target |
| `--no-java` / `--no-go` / `--no-csharp` / `--no-python` / `--no-rust` | `false` | skip that target |
| `--scenario` | `login-flood` | see **Scenarios** below |
| `--rps` | `30` | target requests per second per target (client-side token-bucket pacing) |
| `--concurrency` | `8` | max concurrent in-flight requests per target |
| `--duration` | `20s` | how long to run the scenario |
| `--timeout` | `5s` | per-request HTTP timeout |
| `--report` | `report.json` | path to write the JSON report |
| `--allow-remote` | `false` | allow a target that is not loopback/localhost/private-use. **Only use this against hosts you own and are authorized to test.** |

Run `./restest --help` for the full, current list.

### The loopback-only guardrail

Unless `--allow-remote` is passed, every target URL is checked (by hostname,
no DNS lookup) against: `localhost`, `*.localhost`, `0.0.0.0`, loopback IPs
(`127.0.0.1`, `::1`), and RFC1918/ULA private-use ranges
(`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local). Anything else
is refused with a nonzero exit before any request is sent. This keeps the
tool scoped to "my own services on my own machine/network" by default.

## Scenarios

All four APIs should already be running (see `../start.sh`, or each
project's own README) before you run any scenario against them.

### `contract`

Asserts the same rules from `docs-and-reports/CONTRACT.md` on every target, so a stack
that drifts fails here even when its own test suite passes:

- a 12+ character passphrase with no upper/digit/symbol is accepted, and an
  11-character password is rejected (400);
- a duplicate register returns 409 whose `detail` doesn't confirm the email;
- after logout, the refresh token from that login is rejected (401);
- 6 concurrent refreshes with the same token produce exactly one 200;
- 5 parallel wrong passwords on a fresh account still produce a 423;
- a login spray (one attempt per email) from one IP gets a 429 with
  `Retry-After` before 30 attempts.

The checks share one client IP and are ordered to fit the default rate
limits, so run them against freshly started APIs:

```bash
../start.sh --scenario contract
```

Each check is printed as PASS/FAIL, appears as a row in the comparison table
and under `checks` in `report.json`. Any FAIL makes `restest` exit 1.

### `credential-stuffing`

Cycles through a small built-in list of fake test credentials
(`internal/scenario/credentials.go`) against `POST /api/v1/auth/login`,
counting how many attempts it takes before the server starts returning
`423 Locked` or `429 Too Many Requests`. Validates account lockout /
login backoff.

```sh
./restest --scenario credential-stuffing --rps 20 --duration 15s
```

### `login-flood`

The core "can it defend itself under load" scenario. Fires a mix of
valid/invalid login requests and authenticated `GET /api/v1/products`
requests at the target RPS for the given duration, while a separate
goroutine polls `/health` every 200ms the whole time to confirm the
service keeps responding instead of degrading to unavailable.

```sh
./restest --scenario login-flood --rps 50 --duration 30s --report out/report.json
```

### `slow-body`

Opens a small, **fixed** number of concurrent connections (3) and writes
each request body one byte at a time, to confirm the server's
anti-slowloris read timeouts actually trigger. The scenario is deliberately
bounded — it never scales up connection count and caps its own wall-clock
time at 20s regardless of `--duration` — because the goal is to observe a
timeout, not to exhaust a real server's resources.

```sh
./restest --scenario slow-body --duration 15s
```

### `sql-injection`

Sends a set of classic SQL-injection payloads into the login email field,
the register email field, and the product search query (`?q=`), flagging
any `5xx` (a leaked SQL/driver error, suggesting unparameterized SQL) or
unexpected `2xx` (possible authentication bypass). It's a correctness
probe, not a load test — it reports a finding count rather than a
"defended at request #N" line.

```sh
./restest --scenario sql-injection
```

### `data-exfiltration`

Goes one step further than `sql-injection`: it actually **seeds** a
throwaway "secret" user and product using the API's own, perfectly
legitimate `register` / `login` / `create product` endpoints — this is how
it gets a known, unique value into whichever SQLite file the target is
using; it never opens the `.db` file directly and never changes any API
code. It then logs in as a second, unrelated "attacker" user and tries
dozens of **UNION-based** SQL-injection payloads against the product
search endpoint (`?q=`), checking whether the secret user's email ever
resurfaces in the response — which would mean the search query is built by
string concatenation instead of a bound parameter, and that an attacker
could pull arbitrary data (other users' emails, password hashes, …)
through a field the API never intended to expose this way.

```sh
./restest --scenario data-exfiltration
```

Every sibling API here is built on parameterized/prepared-statement SQL
(see `docs-and-reports/CONTRACT.md`), so **the expected, correct result is 0
findings** — the whole payload is bound as a single opaque search string
and can never change the query's shape. A clean run confirms the defense;
it is not the probe failing to do anything. A finding here would be
critical and means real data exfiltration was achieved.

### `idor-probe`

Registers two unrelated users, has user A create a product, then tries to
read/update/delete that product as user B. Per the contract, product
*reads* are a shared catalog (any authenticated user may `GET` any
product), so only `PUT`/`PATCH`/`DELETE` are checked — any `2xx` there is a
broken-authorization (IDOR) finding.

```sh
./restest --scenario idor-probe
```

### `jwt-tamper`

Tries a handful of classic JWT attacks against a protected endpoint: an
`alg: none` token, an HS256-signed token forged using the server's own
public identifiers as an HMAC secret (RS/EdDSA-to-HMAC confusion), a token
with its payload tampered to claim the `ADMIN` role, and a structurally
garbage token. Every one must be rejected with `401` — any `2xx` is a
critical authentication-bypass finding.

```sh
./restest --scenario jwt-tamper
```

### `full-assault`

Runs `login-flood`, `credential-stuffing`, `slow-body`, `sql-injection`,
`idor-probe` and `jwt-tamper` concurrently against the same target — the
heaviest single-command test this tool can run. (`data-exfiltration` is
deliberately left out of `full-assault`: it needs clean, quiet responses
to reliably detect a leak, which concurrent load would make noisy.)

```sh
./restest --scenario full-assault --rps 80 --duration 30s
```

## Reading `report.json`

The report has one entry per target under `targets`, keyed by name
(`"java"` / `"go"` / `"csharp"` / `"python"` / `"rust"`):

```json
{
  "scenario": "login-flood",
  "startedAt": "2026-11-29T12:00:00Z",
  "durationNs": 30000000000,
  "targets": {
    "java": {
      "target": "java",
      "requests": 1500,
      "successes": 1200,
      "errors": 3,
      "statusCounts": {"200": 1200, "401": 150, "429": 147},
      "errorRate": 0.002,
      "p50Ms": 4.2,
      "p95Ms": 18.1,
      "p99Ms": 55.0,
      "firstDefenseAt": 42,
      "firstDefenseStatus": 429,
      "healthChecks": 150,
      "healthFailures": 0,
      "healthStayedUp": true
    },
    "go": { "...": "..." }
  }
}
```

- **`firstDefenseAt`** — the request index (1-based) at which the target
  first responded `423`/`429`; `0` means the defense never triggered during
  the run (worth investigating — either the scenario didn't generate enough
  load, or the defense isn't working).
- **`healthStayedUp`** — `true` only if every `/health` poll during the run
  succeeded with a 2xx. `false` means the service degraded to unavailable
  under load, which the contract says should not happen.
- **`p50Ms` / `p95Ms` / `p99Ms`** — request latency percentiles in
  milliseconds, for comparing implementations' response times under the
  same load.

Results from `contract` are recorded under each target's `checks` array
(`name`, `passed`, `detail`).

Findings from `sql-injection`, `data-exfiltration`, `idor-probe` and
`jwt-tamper` are printed to stdout as they're found (`FINDING` /
`CRITICAL FINDING` lines); they are not currently broken out as separate
fields in `report.json`, so check the console output for those scenarios.

A human-readable comparison table is also printed to stdout after each run.

## Tests

```sh
go test ./...
```

Tests use `httptest.Server` fakes (never the real sibling APIs, which may
not be running) to exercise the report aggregation logic and scenario
parameter validation, including the loopback-only guard and flag parsing.
