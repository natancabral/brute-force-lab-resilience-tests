use chrono::{DateTime, Utc};

/// RBAC role assigned to a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    User,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "ADMIN",
            Role::User => "USER",
        }
    }

    pub fn parse(s: &str) -> Role {
        if s == "ADMIN" {
            Role::Admin
        } else {
            Role::User
        }
    }
}

/// Mirrors the `users` table defined in docs/CONTRACT.md.
#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    /// Stored trimmed and lower-cased; uniqueness is case-insensitive.
    pub email: String,
    pub password_hash: String,
    pub role: Role,
    pub failed_attempts: i64,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl User {
    pub fn is_locked(&self, now: DateTime<Utc>) -> bool {
        matches!(self.locked_until, Some(until) if until > now)
    }
}
