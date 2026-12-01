use chrono::{DateTime, Utc};
use serde_json::{Map, Value};

/// The async domain events shared by every implementation of the contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventType {
    UserRegistered,
    LoginSucceeded,
    LoginFailed,
    AccountLocked,
    RateLimited,
    IpBanned,
    TokenReuseDetected,
    ProductCreated,
    ProductUpdated,
    ProductDeleted,
}

impl EventType {
    pub fn as_str(self) -> &'static str {
        match self {
            EventType::UserRegistered => "UserRegistered",
            EventType::LoginSucceeded => "LoginSucceeded",
            EventType::LoginFailed => "LoginFailed",
            EventType::AccountLocked => "AccountLocked",
            EventType::RateLimited => "RateLimited",
            EventType::IpBanned => "IpBanned",
            EventType::TokenReuseDetected => "TokenReuseDetected",
            EventType::ProductCreated => "ProductCreated",
            EventType::ProductUpdated => "ProductUpdated",
            EventType::ProductDeleted => "ProductDeleted",
        }
    }
}

/// Envelope published on the in-memory bus and persisted to `audit_events`
/// by the subscriber.
#[derive(Debug, Clone)]
pub struct Event {
    pub kind: EventType,
    /// User id, email, or "anonymous".
    pub actor: String,
    pub ip: String,
    pub details: Map<String, Value>,
}

impl Event {
    pub fn new(kind: EventType, actor: impl Into<String>, ip: impl Into<String>) -> Self {
        Event { kind, actor: actor.into(), ip: ip.into(), details: Map::new() }
    }

    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.details.insert(key.to_string(), value.into());
        self
    }
}

/// Mirrors the `audit_events` table (details stored as JSON text).
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub id: String,
    pub kind: String,
    pub actor: String,
    pub ip: String,
    pub details: String,
    pub created_at: DateTime<Utc>,
}
