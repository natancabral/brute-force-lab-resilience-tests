//! End-to-end tests over real HTTP: each test boots its own server (fresh
//! SQLite file, fresh limiter state) on 127.0.0.1 and talks to it with
//! reqwest, so the middleware, extractors and SQLite writes are all real.

use std::sync::Arc;
use std::time::Duration;

use futures::future::join_all;
use reqwest::{Client, Response, StatusCode};
use rust_api::adapter::outbound::security::Argon2idHasher;
use rust_api::bootstrap::{self, App};
use rust_api::config::Config;
use serde_json::{json, Value};
use tokio::net::TcpListener;

const PASSWORD: &str = "a long passphrase without rules";

struct TestApp {
    base: String,
    http: Client,
    app: App,
    _dir: tempfile::TempDir,
}

async fn spawn_with(tweak: impl FnOnce(&mut Config)) -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::defaults(dir.path().to_str().unwrap());
    tweak(&mut cfg);
    // Cheaper Argon2id cost keeps the suite fast; the production cost is
    // covered by the hasher's own unit test.
    let app = bootstrap::build_with_hasher(cfg, Arc::new(Argon2idHasher::with_params(8 * 1024, 1, 1))).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(bootstrap::serve(listener, app.router.clone(), std::future::pending()));
    TestApp {
        base: format!("http://{addr}"),
        http: Client::builder().timeout(Duration::from_secs(30)).build().unwrap(),
        app,
        _dir: dir,
    }
}

async fn spawn() -> TestApp {
    spawn_with(|_| {}).await
}

impl TestApp {
    async fn post(&self, path: &str, body: Value, bearer: Option<&str>) -> Response {
        let mut req = self.http.post(format!("{}{path}", self.base)).json(&body);
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        req.send().await.unwrap()
    }

    async fn get(&self, path: &str, bearer: Option<&str>) -> Response {
        let mut req = self.http.get(format!("{}{path}", self.base));
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        req.send().await.unwrap()
    }

    async fn register(&self, email: &str, password: &str) -> Response {
        self.post("/api/v1/auth/register", json!({"email": email, "password": password}), None).await
    }

    async fn login(&self, email: &str, password: &str) -> Response {
        self.post("/api/v1/auth/login", json!({"email": email, "password": password}), None).await
    }

    /// Registers and logs in; returns (accessToken, refreshToken).
    async fn session(&self, email: &str) -> (String, String) {
        assert_eq!(self.register(email, PASSWORD).await.status(), StatusCode::CREATED);
        let res = self.login(email, PASSWORD).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = res.json().await.unwrap();
        (body["accessToken"].as_str().unwrap().into(), body["refreshToken"].as_str().unwrap().into())
    }

    async fn refresh(&self, token: &str) -> Response {
        self.post("/api/v1/auth/refresh", json!({"refreshToken": token}), None).await
    }

    fn query_i64(&self, sql: &str, arg: &str) -> i64 {
        self.app.state.db.conn().query_row(sql, [arg], |r| r.get(0)).unwrap()
    }
}

fn retry_after(res: &Response) -> u64 {
    res.headers().get("retry-after").expect("Retry-After header").to_str().unwrap().parse().unwrap()
}

async fn problem(res: Response) -> Value {
    assert_eq!(res.headers()["content-type"], "application/problem+json");
    res.json().await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_login_and_generic_conflict() {
    let t = spawn().await;

    let res = t.register("  Alice@Example.COM ", PASSWORD).await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let h = res.headers();
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["content-security-policy"], "default-src 'none'");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["cache-control"], "no-store");
    assert!(h.contains_key("strict-transport-security"));
    assert!(!h.contains_key("server"));
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["email"], "alice@example.com");
    assert_eq!(body["role"], "USER");

    // Duplicate (different case): 409 with the fixed, non-confirming detail.
    let res = t.register("alice@example.com", PASSWORD).await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    let p = problem(res).await;
    assert_eq!(p["detail"], "registration could not be completed");
    assert_eq!(p["status"], 409);
    assert_eq!(p["instance"], "/api/v1/auth/register");

    let res = t.login("ALICE@example.com", PASSWORD).await;
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["expiresIn"], 600);
    let refresh = body["refreshToken"].as_str().unwrap();
    // 256-bit opaque token, stored only as its SHA-256 hash.
    assert_eq!(refresh.len(), 43);
    assert_eq!(t.query_i64("SELECT COUNT(*) FROM refresh_tokens WHERE token_hash = ?1", refresh), 0);

    // Wrong password and unknown user are indistinguishable.
    let wrong = problem(t.login("alice@example.com", "not the right password").await).await;
    let unknown = problem(t.login("nobody@example.com", "not the right password").await).await;
    assert_eq!(wrong["status"], 401);
    assert_eq!(wrong["detail"], unknown["detail"]);

    // Events reach audit_events asynchronously.
    let mut found = 0;
    for _ in 0..50 {
        found = t.query_i64("SELECT COUNT(*) FROM audit_events WHERE type = ?1", "UserRegistered");
        if found > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(found, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_policy_is_length_only() {
    // Register allows 3/min per IP, so the cases are split over two servers.
    let t = spawn().await;
    assert_eq!(t.register("p1@example.com", "Sh0rt!pass1").await.status(), StatusCode::BAD_REQUEST); // 11
    assert_eq!(t.register("p2@example.com", &"a".repeat(129)).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(t.register("p3@example.com", "twelve chars").await.status(), StatusCode::CREATED); // no composition

    let t = spawn().await;
    assert_eq!(t.register("p4@example.com", &"a".repeat(128)).await.status(), StatusCode::CREATED);
    // 12 code points, 24 bytes.
    assert_eq!(t.register("p5@example.com", &"ç".repeat(12)).await.status(), StatusCode::CREATED);
    // The 4th register from the same IP within a minute is rate limited.
    let res = t.register("p6@example.com", PASSWORD).await;
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(retry_after(&res) >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_wrong_passwords_lock_exactly_once() {
    let t = spawn().await;
    assert_eq!(t.register("lock@example.com", PASSWORD).await.status(), StatusCode::CREATED);

    let attempts = (0..5).map(|_| t.login("lock@example.com", "wrong password here"));
    let responses = join_all(attempts).await;
    let locked: Vec<&Response> = responses.iter().filter(|r| r.status() == StatusCode::LOCKED).collect();
    let unauthorized = responses.iter().filter(|r| r.status() == StatusCode::UNAUTHORIZED).count();
    assert_eq!(locked.len(), 1, "statuses: {:?}", responses.iter().map(Response::status).collect::<Vec<_>>());
    assert_eq!(unauthorized, 4);
    assert_eq!(retry_after(locked[0]), 15 * 60);
    // No increment was lost to the race.
    assert_eq!(t.query_i64("SELECT failed_attempts FROM users WHERE email = ?1", "lock@example.com"), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locked_account_refuses_correct_password() {
    let t = spawn_with(|c| c.rate_limit_login_per_min = 50).await;
    assert_eq!(t.register("lock2@example.com", PASSWORD).await.status(), StatusCode::CREATED);
    for i in 1..=5 {
        let res = t.login("lock2@example.com", "wrong password here").await;
        let want = if i < 5 { StatusCode::UNAUTHORIZED } else { StatusCode::LOCKED };
        assert_eq!(res.status(), want, "attempt {i}");
    }
    let res = t.login("lock2@example.com", PASSWORD).await;
    assert_eq!(res.status(), StatusCode::LOCKED);
    assert!(retry_after(&res) > 14 * 60);
    assert_eq!(problem(res).await["detail"], "account temporarily locked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_refresh_has_exactly_one_winner() {
    let t = spawn().await;
    let (_, refresh) = t.session("race@example.com").await;

    let responses = join_all((0..6).map(|_| t.refresh(&refresh))).await;
    let ok = responses.iter().filter(|r| r.status() == StatusCode::OK).count();
    let rejected = responses.iter().filter(|r| r.status() == StatusCode::UNAUTHORIZED).count();
    assert_eq!((ok, rejected), (1, 5), "statuses: {:?}", responses.iter().map(Response::status).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reuse_of_rotated_token_revokes_family() {
    let t = spawn().await;
    let (_, first) = t.session("reuse@example.com").await;

    let res = t.refresh(&first).await;
    assert_eq!(res.status(), StatusCode::OK);
    let second = res.json::<Value>().await.unwrap()["refreshToken"].as_str().unwrap().to_string();
    assert_ne!(first, second);

    // Replaying the rotated token is reuse: 401, and the whole family dies.
    assert_eq!(t.refresh(&first).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(t.refresh(&second).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn logout_denylists_access_and_revokes_refresh() {
    let t = spawn().await;
    let (access, refresh) = t.session("bye@example.com").await;
    assert_eq!(t.get("/api/v1/products", Some(&access)).await.status(), StatusCode::OK);

    let res = t.post("/api/v1/auth/logout", Value::Null, Some(&access)).await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    assert_eq!(t.refresh(&refresh).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(t.get("/api/v1/products", Some(&access)).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(t.post("/api/v1/auth/logout", Value::Null, Some(&access)).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_spray_is_contained_per_ip() {
    let t = spawn().await;
    let mut first_429 = None;
    for i in 1..=30 {
        let res = t.login(&format!("spray-{i}@example.com"), "wrong password here").await;
        if res.status() == StatusCode::TOO_MANY_REQUESTS {
            assert!(retry_after(&res) >= 1);
            first_429 = Some(i);
            break;
        }
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    // 20/min per IP across all emails, even though every email is new.
    assert_eq!(first_429, Some(21));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_limit_per_ip_and_email() {
    let t = spawn().await;
    for _ in 0..5 {
        assert_eq!(t.login("target@example.com", "wrong password here").await.status(), StatusCode::UNAUTHORIZED);
    }
    // Same email with different case/whitespace shares the bucket.
    let res = t.login("  TARGET@example.com ", "wrong password here").await;
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(retry_after(&res) >= 1);
    // Another email from the same IP still has its own bucket.
    assert_eq!(t.login("other@example.com", "wrong password here").await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn products_crud_with_owner_and_admin_rules() {
    let t = spawn().await;
    let (alice, _) = t.session("owner@example.com").await;
    let (bob, _) = t.session("other@example.com").await;

    let res = t
        .post("/api/v1/products", json!({"sku": "SKU-1", "name": "Widget", "priceCents": 999, "stock": 3, "active": true}), Some(&alice))
        .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let p: Value = res.json().await.unwrap();
    let id = p["id"].as_str().unwrap().to_string();
    assert_eq!(p["version"], 1);

    let dup = t.post("/api/v1/products", json!({"sku": "SKU-1", "name": "Again"}), Some(&alice)).await;
    assert_eq!(dup.status(), StatusCode::CONFLICT);
    let bad = t.post("/api/v1/products", json!({"sku": "SKU-2", "name": "", "priceCents": -1}), Some(&alice)).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    let unknown_field = t.post("/api/v1/products", json!({"sku": "SKU-3", "name": "x", "owner": "me"}), Some(&alice)).await;
    assert_eq!(unknown_field.status(), StatusCode::BAD_REQUEST);

    let url = format!("{}/api/v1/products/{id}", t.base);
    // IDOR: another user can't modify it.
    let res = t.http.patch(&url).bearer_auth(&bob).json(&json!({"stock": 0, "version": 1})).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    // Owner can; stale versions conflict.
    let res = t.http.patch(&url).bearer_auth(&alice).json(&json!({"stock": 7, "version": 1})).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.json::<Value>().await.unwrap()["version"], 2);
    let res = t.http.put(&url).bearer_auth(&alice).json(&json!({"sku": "SKU-1", "name": "W", "version": 1})).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);

    let list: Value = t.get("/api/v1/products?q=widg&size=500", Some(&bob)).await.json().await.unwrap();
    assert_eq!(list["total"], 1);
    assert_eq!(list["size"], 100);
    assert_eq!(list["items"][0]["stock"], 7);

    // DELETE is ADMIN only.
    let res = t.http.delete(&url).bearer_auth(&alice).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let auth = t.app.auth.clone();
    tokio::task::spawn_blocking(move || auth.seed_admin("admin@example.com", PASSWORD).unwrap()).await.unwrap();
    let res = t.login("admin@example.com", PASSWORD).await;
    let admin = res.json::<Value>().await.unwrap()["accessToken"].as_str().unwrap().to_string();
    let res = t.http.delete(&url).bearer_auth(&admin).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(t.get(&format!("/api/v1/products/{id}"), Some(&admin)).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hardening_and_operational_endpoints() {
    let t = spawn().await;

    assert_eq!(t.get("/health", None).await.status(), StatusCode::OK);
    assert_eq!(t.get("/ready", None).await.status(), StatusCode::OK);
    // Loopback caller.
    let metrics: Value = t.get("/metrics", None).await.json().await.unwrap();
    assert!(metrics["requests_total"].as_u64().unwrap() >= 2);
    let docs = t.get("/v3/api-docs", None).await;
    assert_eq!(docs.status(), StatusCode::OK);
    assert_eq!(docs.json::<Value>().await.unwrap()["openapi"], "3.0.3");

    let p = problem(t.get("/nope", None).await).await;
    assert_eq!(p["status"], 404);
    assert_eq!(p["instance"], "/nope");

    assert_eq!(problem(t.get("/api/v1/products", None).await).await["status"], 401);
    let forged = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ4In0.";
    assert_eq!(t.get("/api/v1/products", Some(forged)).await.status(), StatusCode::UNAUTHORIZED);

    // Bodies over 1 MB are refused.
    let big = "x".repeat(1_100_000);
    let res = t.post("/api/v1/auth/register", json!({"email": big, "password": PASSWORD}), None).await;
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(problem(res).await["status"], 413);

    // CORS: only allow-listed origins get headers (none configured here).
    let res = t.http.get(format!("{}/health", t.base)).header("Origin", "https://evil.example").send().await.unwrap();
    assert!(!res.headers().contains_key("access-control-allow-origin"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cors_allow_list() {
    let t = spawn_with(|c| c.cors_allowed_origins = vec!["https://app.example".into()]).await;
    let res = t.http.request(reqwest::Method::OPTIONS, format!("{}/api/v1/products", t.base))
        .header("Origin", "https://app.example")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(res.headers()["access-control-allow-origin"], "https://app.example");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_headers_are_cut_off() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let t = spawn().await;
    let addr = t.base.trim_start_matches("http://");
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n").await.unwrap();
    // Never finish the head: the server must drop the connection.
    let mut buf = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(12), stream.read_to_end(&mut buf)).await;
    assert!(read.is_ok(), "connection still open after the header read timeout");
}
