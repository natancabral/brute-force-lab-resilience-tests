use axum::extract::{FromRequest, Request, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use super::auth::bearer_token;
use super::dto::{read_body, CredentialsRequest, JsonBody, RefreshRequest, RegisterResponse, TokenPairResponse};
use super::middleware::{rate_guard, PER_MINUTE};
use super::{blocking, client_ip, ApiError, AppState};
use crate::application::port::inbound::{LoginInput, RefreshInput, RegisterInput, TokenPairOutput};
use crate::domain::DomainError;

const REGISTER_PER_MIN: u32 = 3;
const REFRESH_PER_MIN: u32 = 10;

fn token_pair(pair: TokenPairOutput) -> Response {
    Json(TokenPairResponse {
        access_token: pair.access_token,
        refresh_token: pair.refresh_token,
        expires_in: pair.expires_in,
    })
    .into_response()
}

pub async fn register(State(state): State<AppState>, req: Request) -> Result<Response, ApiError> {
    let ip = client_ip(req.extensions());
    rate_guard(&state, &ip, &format!("register|ip:{ip}"), REGISTER_PER_MIN, PER_MINUTE)?;
    let JsonBody(body) = JsonBody::<CredentialsRequest>::from_request(req, &state).await?;

    let auth = state.auth.clone();
    let out = blocking(move || auth.register(RegisterInput { email: body.email, password: body.password }))
        .await
        .map_err(|e| match e.status {
            StatusCode::BAD_REQUEST => ApiError::bad_request("invalid email or password does not meet policy"),
            _ => e,
        })?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse { id: out.id, email: out.email, role: out.role.as_str().to_string() }),
    )
        .into_response())
}

pub async fn login(State(state): State<AppState>, req: Request) -> Result<Response, ApiError> {
    let ip = client_ip(req.extensions());
    // Per-IP bucket across all emails first (stops a spray), then the
    // per-IP+email bucket from the contract.
    rate_guard(&state, &ip, &format!("login|ip:{ip}"), state.cfg.rate_limit_login_ip_per_min, PER_MINUTE)?;
    let JsonBody(body) = JsonBody::<CredentialsRequest>::from_request(req, &state).await?;
    let email_key = body.email.trim().to_lowercase();
    rate_guard(
        &state,
        &ip,
        &format!("login|ip:{ip}|email:{email_key}"),
        state.cfg.rate_limit_login_per_min,
        PER_MINUTE,
    )?;

    let auth = state.auth.clone();
    let pair = blocking(move || auth.login(LoginInput { email: body.email, password: body.password, ip })).await?;
    Ok(token_pair(pair))
}

pub async fn refresh(State(state): State<AppState>, req: Request) -> Result<Response, ApiError> {
    let ip = client_ip(req.extensions());
    rate_guard(&state, &ip, &format!("refresh|ip:{ip}"), REFRESH_PER_MIN, PER_MINUTE)?;

    let cookie_token = req
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().strip_prefix("refreshToken="))
        .map(str::to_string)
        .next();

    // The body is optional when the token comes in the cookie.
    let bytes = read_body(req, &state).await?;
    let body: RefreshRequest = if bytes.iter().all(u8::is_ascii_whitespace) {
        RefreshRequest::default()
    } else {
        serde_json::from_slice(&bytes).map_err(|_| ApiError::bad_request("invalid request body"))?
    };
    let token = if body.refresh_token.is_empty() { cookie_token.unwrap_or_default() } else { body.refresh_token };
    if token.is_empty() {
        return Err(ApiError::bad_request("refreshToken is required"));
    }

    let auth = state.auth.clone();
    let pair = blocking(move || auth.refresh(RefreshInput { refresh_token: token, ip }))
        .await
        .map_err(|e| match e.status {
            StatusCode::INTERNAL_SERVER_ERROR => e,
            _ => ApiError::unauthorized("invalid, expired, or revoked refresh token"),
        })?;
    Ok(token_pair(pair))
}

pub async fn logout(State(state): State<AppState>, req: Request) -> Result<Response, ApiError> {
    let (parts, _) = req.into_parts();
    let token = bearer_token(&parts).ok_or_else(|| ApiError::unauthorized("missing bearer token"))?.to_string();

    // A token already logged out is refused like any invalid token.
    super::auth::authenticate(&state, &token).await.map_err(|e| match e {
        DomainError::Internal(_) => ApiError::from(e),
        _ => ApiError::unauthorized("invalid token"),
    })?;

    let auth = state.auth.clone();
    blocking(move || auth.logout(&token)).await.map_err(|e| match e.status {
        StatusCode::INTERNAL_SERVER_ERROR => e,
        _ => ApiError::unauthorized("invalid token"),
    })?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
