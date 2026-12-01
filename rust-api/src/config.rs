//! 12-factor configuration loaded from environment variables, using the
//! exact names defined in docs/CONTRACT.md.

use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub admin_email: String,
    pub admin_password: String,

    pub jwt_issuer: String,
    pub jwt_audience: String,

    pub access_token_ttl_min: i64,
    pub refresh_token_ttl_days: i64,

    /// Logins per IP+email per minute.
    pub rate_limit_login_per_min: u32,
    /// Logins per IP per minute across all emails, so a password spray (one
    /// attempt per email) can't get a fresh bucket for every address.
    pub rate_limit_login_ip_per_min: u32,
    /// Requests per second per IP across every route.
    pub rate_limit_global_per_sec: u32,

    pub cors_allowed_origins: Vec<String>,
    pub log_level: String,

    /// Serves the OpenAPI document at /v3/api-docs. There is no bundled
    /// Swagger UI; point any local OpenAPI viewer at that URL.
    pub swagger_enabled: bool,

    /// Not part of the shared contract; lets tests redirect storage.
    pub data_dir: String,
}

fn get(key: &str, default: &str) -> String {
    match env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => default.to_string(),
    }
}

fn get_num<T: std::str::FromStr>(key: &str, default: T) -> T {
    env::var(key).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

impl Config {
    pub fn from_env() -> Config {
        let cors_allowed_origins = get("CORS_ALLOWED_ORIGINS", "")
            .split(',')
            .map(|o| o.trim().to_string())
            .filter(|o| !o.is_empty())
            .collect();

        Config {
            port: get_num("PORT", 8085),
            admin_email: get("ADMIN_EMAIL", ""),
            admin_password: get("ADMIN_PASSWORD", ""),
            jwt_issuer: get("JWT_ISSUER", "rust-api"),
            jwt_audience: get("JWT_AUDIENCE", "shop-api"),
            access_token_ttl_min: get_num("ACCESS_TOKEN_TTL_MIN", 10),
            refresh_token_ttl_days: get_num("REFRESH_TOKEN_TTL_DAYS", 7),
            rate_limit_login_per_min: get_num("RATE_LIMIT_LOGIN_PER_MIN", 5),
            rate_limit_login_ip_per_min: get_num("RATE_LIMIT_LOGIN_IP_PER_MIN", 20),
            rate_limit_global_per_sec: get_num("RATE_LIMIT_GLOBAL_PER_SEC", 100),
            cors_allowed_origins,
            log_level: get("LOG_LEVEL", "info"),
            swagger_enabled: get("SWAGGER_ENABLED", "true") != "false",
            data_dir: get("DATA_DIR", "data"),
        }
    }

    /// Defaults with no environment lookup, for tests.
    pub fn defaults(data_dir: &str) -> Config {
        Config {
            port: 0,
            admin_email: String::new(),
            admin_password: String::new(),
            jwt_issuer: "rust-api".into(),
            jwt_audience: "shop-api".into(),
            access_token_ttl_min: 10,
            refresh_token_ttl_days: 7,
            rate_limit_login_per_min: 5,
            rate_limit_login_ip_per_min: 20,
            rate_limit_global_per_sec: 100,
            cors_allowed_origins: Vec::new(),
            log_level: "info".into(),
            swagger_enabled: true,
            data_dir: data_dir.into(),
        }
    }
}
