<p align="center">
  <img src="docs-and-reports/assets/logo.svg" alt="Shield with padlock" width="120" height="120">
</p>

<h1 align="center">brute-force-lab-resilience-tests</h1>

<p align="center">
  One secure REST API, implemented five times — <b>Java, Go, C#, Python and Rust</b> — against the same HTTP contract,<br>
  plus a local attack/resilience client that measures how each one holds up.
</p>

<p align="center">
  <img alt="Java" src="https://img.shields.io/badge/Java-17-orange">
  <img alt="Go" src="https://img.shields.io/badge/Go-1.26-00ADD8">
  <img alt="C#" src="https://img.shields.io/badge/.NET-8-512BD4">
  <img alt="Python" src="https://img.shields.io/badge/Python-FastAPI-3776AB">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-axum-B7410E">
  <img alt="Scope" src="https://img.shields.io/badge/scope-localhost%20only-success">
</p>

---

## What's in this repo

| Folder | Stack | Default port |
|---|---|---|
| [`java-api/`](java-api) | Spring Boot 3 / Java 17 | 8881 |
| [`golang-api/`](golang-api) | Go 1.26 / `net/http` | 8882 |
| [`csharp-api/`](csharp-api) | ASP.NET Core 8 / C# | 8883 |
| [`python-api/`](python-api) | FastAPI / Python | 8884 |
| [`rust-api/`](rust-api) | axum 0.7 / Rust (2021 edition) | 8885 |
| [`restest/`](restest) | Go resilience/attack test client | — |
| [`start.sh`](start.sh) | Orchestrator: boots the APIs and runs the full suite | — |
| [`docs-and-reports/`](docs-and-reports) | Shared contract and security reports | — |

Ports are configurable through the `PORT` environment variable (or `JAVA_PORT`, `GO_PORT`, `CSHARP_PORT`, `PYTHON_PORT`, `RUST_PORT` for `start.sh`).

## The idea

All five APIs implement exactly the same domain, endpoints, security rules and response formats, so the comparison is apples to apples. Each one uses hexagonal architecture (ports & adapters), SQLite for storage, and exposes Swagger/OpenAPI docs.

Shared defenses:

- **EdDSA (Ed25519) JWT** access tokens (10 min), with `kid`-based key rotation
- **Opaque rotating refresh tokens**, stored as SHA-256 hashes, with reuse detection that revokes the whole token family
- **Argon2id** password hashing, with a dummy hash for unknown users to avoid timing-based user enumeration
- **Progressive account lockout** (5 failures → 15 min, doubling up to a cap)
- **Token-bucket rate limiting** per IP and per sensitive route (login, register, refresh), with `429` + `Retry-After` and temporary IP bans
- **Parameterized SQL** everywhere — no string-built queries
- **RBAC + owner checks**, optimistic locking on products
- **Hardened HTTP**: security headers, 1 MB body limit, slowloris timeouts, connection cap, CORS allow-list
- **RFC 7807** `application/problem+json` errors
- **Async audit events** (`LoginFailed`, `AccountLocked`, `IpBanned`, `TokenReuseDetected`, ...)

See [`docs-and-reports/CONTRACT.md`](docs-and-reports/CONTRACT.md) for the full specification.

## Quick start

One command boots every API it can find a toolchain for, runs **every** scenario, and restarts all APIs between scenarios so each technique is measured against clean rate-limit/ban state:

```sh
./start.sh
```

| Command | What it does |
|---|---|
| `./start.sh` | full suite, restarting the APIs per scenario (asks for confirmation) |
| `./start.sh --no-prompt` | same, without the confirmation |
| `./start.sh --scenario NAME` | a single scenario against freshly booted APIs |
| `./start.sh --serve` | just start all APIs and keep them up for manual testing (state is **not** reset) |
| `--no-reclaim` | skip ports already in use instead of taking them over |

Reports go to `restest/out/<scenario>.json`, API logs to `.run/<api>.log`. Ctrl-C stops everything the script started. Missing toolchains (JDK, .NET, Python, Rust/`cargo`) are skipped; Go and `curl` are required.

Console output is color-coded by level, using background-colored badges: `INFO` blue, `LOAD` cyan, `OK` green, `WARN` yellow, `ERROR` red, `FIND` magenta (possible security finding) and `CRIT` bright red (confirmed bypass or leak). HTTP status codes get a background by class (2xx green, 3xx cyan, 4xx yellow, `429` orange, 5xx red), response bodies printed in the logs are JSON-highlighted, and the summary table has a `responses` row with the count per status code. Colors are turned off automatically when output isn't a terminal. Set `NO_COLOR=1` to disable them, or `FORCE_COLOR=1` to force them on in restest.

To run a single API manually, see its own README. In short:

```sh
cd java-api   && ./mvnw spring-boot:run                        # Java (JDK 17)
cd golang-api && go run ./cmd/api                              # Go
cd csharp-api && dotnet run                                    # C#
cd python-api && pip install -r requirements.txt && uvicorn app.main:app --port 8884   # Python
cd rust-api   && cargo run --release                           # Rust
```

```sh
curl http://localhost:8881/health
```

What a run looks like:

<p align="center">
  <img src="docs-and-reports/assets/start-sh-output.png" alt="./start.sh output: level badges, per-API colors, the summary table for credential-stuffing, and the start of data-exfiltration" width="900">
</p>

## Latest results

Full suite run with `./start.sh` on 2026-12-01, against `java`, `go`, `csharp` and `python`. Rust was not in the suite yet. Each scenario ran against freshly restarted APIs. The raw JSON reports are in `restest/out/` (git-ignored).

| Scenario | csharp | go | java | python |
|---|---|---|---|---|
| `credential-stuffing` | blocked at #1 (`429`) | blocked at #1 (`429`) | blocked at #1 (`429`) | blocked at #3 (`429`) |
| `login-flood` | 588× `429`, 4× `423` | 486× `429`, 113× `200` | 579× `429`, 4× `423` | 294× `429`, 4× `423` |
| `register-flood` | 3 created, then 604× `429` | 3 created, then 604× `429` | 3 created, then 604× `429` | 3 created, then 604× `429` |
| `slow-body` | 3/3 connections closed by the server | 3/3 closed | 3/3 closed | 3/3 closed |
| `sql-injection` | 0 findings (no `5xx`, no `2xx`) | 0 findings | 0 findings | 0 findings |
| `data-exfiltration` | 0 leaks / 84 payloads | 0 leaks / 84 | 0 leaks / 84 | 0 leaks / 84 |
| `idor-probe` | 0 findings (`403`) | 0 findings (`403`) | 0 findings (`400`/`403`) | 0 findings (`403`) |
| `jwt-tamper` | 5/5 tokens rejected (`401`) | 5/5 rejected | 5/5 rejected | 5/5 rejected |
| `contract` | 7/7 checks pass | 7/7 pass | 7/7 pass | 7/7 pass |
| `full-assault` | 1253× `429`, 1/199 health checks failed | 1235× `429`, 1/199 failed | 1251× `429`, 2/200 failed | 925× `429`, 0/198 failed |

Reading it:

- **No security findings.** No auth bypass, no SQL error leak, no cross-user write and no data leak, on any API.
- **The `200`s are legitimate traffic.** In `credential-stuffing`, the single `200` on `go` is the one valid test credential, seeded by an earlier scenario into the same SQLite file. In `login-flood`, the `200`s on `go` are the authenticated listing load: `go` throttled less of that legitimate traffic than the others did.
- **`/health` under load.** A few `/health` polls failed: under `full-assault` (java 2, csharp 1, go 1), `login-flood` (go 1, python 1) and `register-flood` (python 1). These were isolated failures, at most 2 out of ~200 polls, but any failure marks the API as "stayed healthy: NO" in the report.

## Attack techniques tested

[`restest/`](restest) probes each API the way an attacker would try to get data out of it, grouped by technique:

### Brute force & volume

| Scenario | Technique | Expected defense |
|---|---|---|
| `credential-stuffing` | cycles fake credentials against `POST /auth/login` | lockout (`423`) and login rate limit (`429`) |
| `login-flood` | sustained login + authenticated listing load, polling `/health` | rate limiting while the service stays up |
| `register-flood` | mass account creation with a unique email per request | register limit (3/min per IP) → `429`, then IP ban |
| `slow-body` | slowloris: request bodies written one byte at a time | server read timeouts close the connection |

### Data extraction (injection)

| Scenario | Technique | Expected defense |
|---|---|---|
| `sql-injection` | classic payloads in login, register and search (`?q=`) | no `5xx` (leaked SQL errors), no auth bypass |
| `data-exfiltration` | seeds a secret via the API, then tries UNION-based SQLi as another user to pull it back | 0 findings — the secret never leaks |

### Authentication & authorization bypass

| Scenario | Technique | Expected defense |
|---|---|---|
| `idor-probe` | user B tries to update/delete user A's product by id | `403`/`404`, never `2xx` |
| `jwt-tamper` | `alg:none`, HS256 algorithm confusion, role-escalated payload, garbage token | every token rejected with `401` |

### Combined

| Scenario | Technique |
|---|---|
| `full-assault` | `login-flood`, `credential-stuffing`, `register-flood`, `slow-body`, `sql-injection`, `idor-probe` and `jwt-tamper` concurrently (`data-exfiltration` is left out because it needs quiet responses) |

Running one scenario by hand:

```sh
cd restest
go run ./cmd/restest --scenario login-flood --rps 50 --duration 20s
```

Each report has status counts, error rate, latency percentiles (p50/p95/p99), the request at which a defense first triggered (`firstDefenseAt`), and whether `/health` stayed up. Findings from the injection and bypass scenarios are printed as `FINDING` / `CRITICAL FINDING` lines. See [`restest/README.md`](restest/README.md) for every flag and the report format.

> **Safety:** `restest` only targets loopback and private-network addresses unless `--allow-remote` is passed, and uses a small list of obviously fake credentials. Only point it at services you own and are authorized to test.

## Security reports

- [`docs-and-reports/SECURITY_FINDINGS.md`](docs-and-reports/SECURITY_FINDINGS.md) — investigation of the brute-force "breach" and the fixes that followed (pt-BR)
- Rendered reports: [English](docs-and-reports/SECURITY_REPORT_en.html) · [Português](docs-and-reports/SECURITY_REPORT_pt.html) · [Español](docs-and-reports/SECURITY_REPORT_es.html) · [Français](docs-and-reports/SECURITY_REPORT_fr.html)

## License

Add a license of your choice before publishing.
