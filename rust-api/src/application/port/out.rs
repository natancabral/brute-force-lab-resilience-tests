//! Driven ports: traits implemented by adapter::outbound::*. Services depend
//! only on these, so adapters stay swappable and fakeable in tests.

use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::domain::{AuditEvent, DomainResult, Event, Product, RefreshToken, Role, User};

pub trait UserRepository: Send + Sync {
    fn find_by_email(&self, email: &str) -> DomainResult<Option<User>>;
    fn find_by_id(&self, id: &str) -> DomainResult<Option<User>>;
    fn create(&self, user: &User) -> DomainResult<()>;
    fn exists_by_email(&self, email: &str) -> DomainResult<bool>;
    /// Adds one failure in a single write (`UPDATE ... RETURNING`) and
    /// returns the new count, so parallel wrong-password attempts can't read
    /// the same value and lose increments.
    fn increment_failed_attempts(&self, id: &str) -> DomainResult<i64>;
    /// Writes only the lock deadline, leaving the counter untouched.
    fn set_locked_until(&self, id: &str, until: DateTime<Utc>) -> DomainResult<()>;
    /// Successful login: zero the counter and clear the lock.
    fn reset_failures(&self, id: &str) -> DomainResult<()>;
}

pub trait ProductRepository: Send + Sync {
    fn find_by_id(&self, id: &str) -> DomainResult<Option<Product>>;
    fn create(&self, product: &Product) -> DomainResult<()>;
    /// Optimistic-lock update: succeeds only if the stored version equals
    /// `expected_version`; `product.version` is the new value.
    fn update(&self, product: &Product, expected_version: i64) -> DomainResult<()>;
    fn delete(&self, id: &str) -> DomainResult<()>;
    fn search(&self, q: &str, page: i64, size: i64) -> DomainResult<(Vec<Product>, i64)>;
    fn exists_by_sku(&self, sku: &str) -> DomainResult<bool>;
}

/// Refresh-token records plus the access-token jti denylist.
pub trait TokenRepository: Send + Sync {
    fn create(&self, token: &RefreshToken) -> DomainResult<()>;
    fn find_by_hash(&self, hash: &str) -> DomainResult<Option<RefreshToken>>;
    /// Revokes the token only if it is still active, in one conditional
    /// write. Returns false when another request already revoked/rotated it,
    /// which the caller must treat as reuse.
    fn revoke_if_active(&self, id: &str, replaced_by: &str) -> DomainResult<bool>;
    fn revoke_family(&self, family_id: &str) -> DomainResult<()>;
    fn revoke_all_for_user(&self, user_id: &str) -> DomainResult<()>;
    fn denylist_jti(&self, jti: &str, expires_at: DateTime<Utc>) -> DomainResult<()>;
    fn is_jti_denylisted(&self, jti: &str) -> DomainResult<bool>;
}

pub trait AuditRepository: Send + Sync {
    fn insert(&self, event: &AuditEvent) -> DomainResult<()>;
}

pub trait PasswordHasher: Send + Sync {
    fn hash(&self, password: &str) -> DomainResult<String>;
    /// Constant-time verification; false on any malformed hash.
    fn verify(&self, password: &str, encoded_hash: &str) -> bool;
    /// A fixed, valid hash verified against when the user does not exist,
    /// so that path costs the same as a wrong password.
    fn dummy_hash(&self) -> &str;
}

/// Validated contents of an access token.
#[derive(Debug, Clone)]
pub struct Claims {
    pub subject: String,
    pub role: String,
    pub jti: String,
    pub issued_at: DateTime<Utc>,
    pub expiry: DateTime<Utc>,
}

pub struct IssuedToken {
    pub token: String,
    pub jti: String,
    pub expires_at: DateTime<Utc>,
    /// Lifetime in seconds (the `expiresIn` returned to the client).
    pub expires_in: i64,
}

/// Issues and validates EdDSA-signed access tokens.
pub trait TokenIssuer: Send + Sync {
    fn issue_access_token(&self, user_id: &str, role: Role) -> DomainResult<IssuedToken>;
    fn validate_access_token(&self, token: &str) -> DomainResult<Claims>;
}

/// Publishes domain events to the async bus. Never blocks: a full queue
/// drops the event and logs the drop.
pub trait EventPublisher: Send + Sync {
    fn publish(&self, event: Event);
}

pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// Token bucket keyed by an arbitrary string (IP, IP+email, user id...).
pub trait RateLimiter: Send + Sync {
    /// Consumes one token from `key`'s bucket (capacity `burst`, refilled
    /// continuously at `per_window / window`). On refusal returns how long
    /// until a token is available.
    fn allow(&self, key: &str, per_window: u32, window: Duration, burst: u32) -> Result<(), Duration>;
}
