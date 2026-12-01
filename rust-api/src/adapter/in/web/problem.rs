//! RFC 7807 `application/problem+json` errors.
//!
//! Handlers return `ApiError`, which becomes a response carrying the problem
//! in an extension; the `render_problems` middleware then writes the body
//! with `instance` set to the request path. The same middleware turns
//! framework-generated errors (404/405/408/413 with a plain body) into
//! problems too, so every error has the same shape.

use axum::extract::Request;
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::domain::DomainError;

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub detail: String,
    pub retry_after_secs: Option<u64>,
}

#[derive(Serialize)]
struct Problem<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    title: &'a str,
    status: u16,
    detail: &'a str,
    instance: &'a str,
}

/// Marker extension: "render this response as a problem".
#[derive(Clone)]
struct ProblemDetail(String);

impl ApiError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        ApiError { status, detail: detail.into(), retry_after_secs: None }
    }

    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, detail)
    }

    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, detail)
    }

    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, detail)
    }

    pub fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "an unexpected error occurred")
    }

    pub fn too_many_requests(retry_after_secs: u64, detail: &str) -> Self {
        ApiError { retry_after_secs: Some(retry_after_secs.max(1)), ..Self::new(StatusCode::TOO_MANY_REQUESTS, detail) }
    }

    pub fn locked(retry_after_secs: i64) -> Self {
        ApiError {
            retry_after_secs: Some(retry_after_secs.max(1) as u64),
            ..Self::new(StatusCode::LOCKED, "account temporarily locked")
        }
    }
}

impl From<DomainError> for ApiError {
    fn from(err: DomainError) -> Self {
        match err {
            // Contract: the 409 never confirms that the email exists.
            DomainError::EmailTaken => Self::new(StatusCode::CONFLICT, "registration could not be completed"),
            DomainError::InvalidCredentials => Self::unauthorized("invalid email or password"),
            DomainError::AccountLocked { retry_after_secs } => Self::locked(retry_after_secs),
            DomainError::InvalidToken | DomainError::TokenExpired | DomainError::TokenReuseDetected => {
                Self::unauthorized("invalid, expired, or revoked token")
            }
            DomainError::UserNotFound | DomainError::ProductNotFound => {
                Self::new(StatusCode::NOT_FOUND, "resource not found")
            }
            DomainError::SkuTaken => Self::new(StatusCode::CONFLICT, "sku already registered"),
            DomainError::Forbidden => Self::forbidden("you do not have permission to perform this action"),
            DomainError::VersionConflict => {
                Self::new(StatusCode::CONFLICT, "product was modified concurrently; refetch and retry")
            }
            DomainError::Validation(msg) => Self::bad_request(msg),
            DomainError::Internal(msg) => {
                tracing::error!(error = %msg, "internal error");
                Self::internal()
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut res = self.status.into_response();
        if let Some(secs) = self.retry_after_secs {
            res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        res.extensions_mut().insert(ProblemDetail(self.detail));
        res
    }
}

fn is_json(res: &Response) -> bool {
    res.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json") || ct.starts_with("application/problem+json"))
}

/// Middleware: renders problem bodies (see module docs).
pub async fn render_problems(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut res = next.run(req).await;
    let status = res.status();

    let detail = match res.extensions_mut().remove::<ProblemDetail>() {
        Some(ProblemDetail(detail)) => detail,
        None if (status.is_client_error() || status.is_server_error()) && !is_json(&res) => {
            match status {
                StatusCode::NOT_FOUND => "resource not found".to_string(),
                StatusCode::METHOD_NOT_ALLOWED => "method not allowed".to_string(),
                StatusCode::PAYLOAD_TOO_LARGE => "request body exceeds 1 MB".to_string(),
                StatusCode::REQUEST_TIMEOUT => "request took too long".to_string(),
                _ => status.canonical_reason().unwrap_or("error").to_lowercase(),
            }
        }
        None => return res,
    };

    let body = serde_json::to_vec(&Problem {
        kind: "about:blank",
        title: status.canonical_reason().unwrap_or("Error"),
        status: status.as_u16(),
        detail: &detail,
        instance: &path,
    })
    .unwrap_or_default();

    let (mut parts, _) = res.into_parts();
    parts.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, axum::body::Body::from(body))
}
