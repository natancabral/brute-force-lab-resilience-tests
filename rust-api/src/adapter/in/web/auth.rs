use axum::async_trait;
use axum::extract::FromRequestParts;
use axum::http::header;
use axum::http::request::Parts;

use super::{ApiError, AppState};
use crate::application::port::outbound::Claims;
use crate::domain::DomainError;

/// The authenticated caller, extracted from `Authorization: Bearer <jwt>`:
/// EdDSA signature and claims are validated and the jti is checked against
/// the denylist (logout).
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub role: String,
}

impl AuthUser {
    pub fn is_admin(&self) -> bool {
        self.role == "ADMIN"
    }
}

pub(crate) fn bearer_token(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// Validates a bearer token, including the denylist.
pub(crate) async fn authenticate(state: &AppState, token: &str) -> Result<Claims, DomainError> {
    let claims = state.issuer.validate_access_token(token)?;
    let tokens = state.tokens.clone();
    let jti = claims.jti.clone();
    let denylisted = tokio::task::spawn_blocking(move || tokens.is_jti_denylisted(&jti))
        .await
        .map_err(|e| DomainError::Internal(e.to_string()))??;
    if denylisted {
        return Err(DomainError::InvalidToken);
    }
    Ok(claims)
}

#[async_trait]
impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = bearer_token(parts).ok_or_else(|| ApiError::unauthorized("missing bearer token"))?;
        match authenticate(state, token).await {
            Ok(claims) => Ok(AuthUser { user_id: claims.subject, role: claims.role }),
            Err(DomainError::Internal(msg)) => Err(ApiError::from(DomainError::Internal(msg))),
            Err(_) => Err(ApiError::unauthorized("invalid, expired, or revoked token")),
        }
    }
}

