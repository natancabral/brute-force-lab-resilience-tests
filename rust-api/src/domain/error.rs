use std::fmt;

/// Domain-level errors. The web adapter translates them into RFC 7807
/// problem+json responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainError {
    EmailTaken,
    InvalidCredentials,
    /// The account is locked; carries the remaining lock time in seconds.
    AccountLocked { retry_after_secs: i64 },
    UserNotFound,
    ProductNotFound,
    SkuTaken,
    Forbidden,
    VersionConflict,
    InvalidToken,
    TokenExpired,
    TokenReuseDetected,
    Validation(&'static str),
    /// Infrastructure failure (database, crypto). Never shown to the client.
    Internal(String),
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DomainError::EmailTaken => write!(f, "email already registered"),
            DomainError::InvalidCredentials => write!(f, "invalid credentials"),
            DomainError::AccountLocked { .. } => write!(f, "account locked"),
            DomainError::UserNotFound => write!(f, "user not found"),
            DomainError::ProductNotFound => write!(f, "product not found"),
            DomainError::SkuTaken => write!(f, "sku already registered"),
            DomainError::Forbidden => write!(f, "forbidden"),
            DomainError::VersionConflict => write!(f, "version conflict"),
            DomainError::InvalidToken => write!(f, "invalid token"),
            DomainError::TokenExpired => write!(f, "token expired"),
            DomainError::TokenReuseDetected => write!(f, "refresh token reuse detected"),
            DomainError::Validation(msg) => write!(f, "validation error: {msg}"),
            DomainError::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for DomainError {}

pub type DomainResult<T> = Result<T, DomainError>;
