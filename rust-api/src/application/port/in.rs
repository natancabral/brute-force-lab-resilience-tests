//! Driving ports: use-case traits implemented by application::service and
//! called by adapter::inbound::web.
//!
//! The services are synchronous (Argon2id and SQLite both block), so the web
//! adapter calls them from `tokio::task::spawn_blocking`.

use crate::domain::{DomainResult, Page, Product, Role};

pub struct RegisterInput {
    pub email: String,
    pub password: String,
}

pub struct RegisterOutput {
    pub id: String,
    pub email: String,
    pub role: Role,
}

pub struct LoginInput {
    pub email: String,
    pub password: String,
    pub ip: String,
}

pub struct TokenPairOutput {
    pub access_token: String,
    pub refresh_token: String,
    /// Seconds until the access token expires.
    pub expires_in: i64,
}

pub struct RefreshInput {
    pub refresh_token: String,
    pub ip: String,
}

pub trait AuthUseCase: Send + Sync {
    fn register(&self, input: RegisterInput) -> DomainResult<RegisterOutput>;
    fn login(&self, input: LoginInput) -> DomainResult<TokenPairOutput>;
    fn refresh(&self, input: RefreshInput) -> DomainResult<TokenPairOutput>;
    fn logout(&self, access_token: &str) -> DomainResult<()>;
}

pub struct CreateProductInput {
    pub sku: String,
    pub name: String,
    pub description: String,
    pub price_cents: i64,
    pub stock: i64,
    pub active: bool,
    pub owner_id: String,
}

pub struct UpdateProductInput {
    pub id: String,
    pub sku: String,
    pub name: String,
    pub description: String,
    pub price_cents: i64,
    pub stock: i64,
    pub active: bool,
    pub version: i64,
    pub requester_id: String,
    pub is_admin: bool,
}

/// Like UpdateProductInput, but every field is optional (PATCH).
pub struct PatchProductInput {
    pub id: String,
    pub sku: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub price_cents: Option<i64>,
    pub stock: Option<i64>,
    pub active: Option<bool>,
    pub version: i64,
    pub requester_id: String,
    pub is_admin: bool,
}

pub struct DeleteProductInput {
    pub id: String,
    pub requester_id: String,
    pub is_admin: bool,
}

pub trait ProductUseCase: Send + Sync {
    fn get(&self, id: &str) -> DomainResult<Product>;
    fn search(&self, q: &str, page: i64, size: i64) -> DomainResult<Page<Product>>;
    fn create(&self, input: CreateProductInput) -> DomainResult<Product>;
    fn update(&self, input: UpdateProductInput) -> DomainResult<Product>;
    fn patch(&self, input: PatchProductInput) -> DomainResult<Product>;
    fn delete(&self, input: DeleteProductInput) -> DomainResult<()>;
}
