use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

use super::auth::AuthUser;
use super::dto::{JsonBody, ListQuery, PageResponse, PatchProductRequest, ProductRequest, ProductResponse};
use super::middleware::{rate_guard, PER_MINUTE};
use super::{blocking, ApiError, AppState, ClientIp};
use crate::application::port::inbound::{
    CreateProductInput, DeleteProductInput, PatchProductInput, UpdateProductInput,
};

const READ_PER_MIN: u32 = 100;
const WRITE_PER_MIN: u32 = 30;

/// Per-user buckets for product routes, reads and writes counted apart.
fn read_limit(state: &AppState, ip: &str, user: &AuthUser) -> Result<(), ApiError> {
    rate_guard(state, ip, &format!("products-read|user:{}", user.user_id), READ_PER_MIN, PER_MINUTE)
}

fn write_limit(state: &AppState, ip: &str, user: &AuthUser) -> Result<(), ApiError> {
    rate_guard(state, ip, &format!("products-write|user:{}", user.user_id), WRITE_PER_MIN, PER_MINUTE)
}

fn invalid_fields(e: ApiError) -> ApiError {
    match e.status {
        StatusCode::BAD_REQUEST => ApiError::bad_request(format!("invalid product fields: {}", e.detail)),
        StatusCode::NOT_FOUND => ApiError::new(StatusCode::NOT_FOUND, "product not found"),
        _ => e,
    }
}

pub async fn list(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    user: AuthUser,
    Query(q): Query<ListQuery>,
) -> Result<Response, ApiError> {
    read_limit(&state, &ip, &user)?;
    let page = q.page.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let size = q.size.and_then(|v| v.parse::<i64>().ok()).unwrap_or(20).min(100);
    let search = q.q.unwrap_or_default();

    let products = state.products.clone();
    let result = blocking(move || products.search(&search, page, size)).await?;
    Ok(Json(PageResponse {
        items: result.items.into_iter().map(ProductResponse::from).collect(),
        page: result.page,
        size: result.size,
        total: result.total,
    })
    .into_response())
}

pub async fn get(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    read_limit(&state, &ip, &user)?;
    let products = state.products.clone();
    let p = blocking(move || products.get(&id)).await.map_err(invalid_fields)?;
    Ok(Json(ProductResponse::from(p)).into_response())
}

pub async fn create(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    user: AuthUser,
    JsonBody(req): JsonBody<ProductRequest>,
) -> Result<Response, ApiError> {
    write_limit(&state, &ip, &user)?;
    let products = state.products.clone();
    let p = blocking(move || {
        products.create(CreateProductInput {
            sku: req.sku,
            name: req.name,
            description: req.description,
            price_cents: req.price_cents,
            stock: req.stock,
            active: req.active,
            owner_id: user.user_id,
        })
    })
    .await
    .map_err(invalid_fields)?;
    Ok((StatusCode::CREATED, Json(ProductResponse::from(p))).into_response())
}

pub async fn update(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    user: AuthUser,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<ProductRequest>,
) -> Result<Response, ApiError> {
    write_limit(&state, &ip, &user)?;
    let products = state.products.clone();
    let is_admin = user.is_admin();
    let p = blocking(move || {
        products.update(UpdateProductInput {
            id,
            sku: req.sku,
            name: req.name,
            description: req.description,
            price_cents: req.price_cents,
            stock: req.stock,
            active: req.active,
            version: req.version,
            requester_id: user.user_id,
            is_admin,
        })
    })
    .await
    .map_err(invalid_fields)?;
    Ok(Json(ProductResponse::from(p)).into_response())
}

pub async fn patch(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    user: AuthUser,
    Path(id): Path<String>,
    JsonBody(req): JsonBody<PatchProductRequest>,
) -> Result<Response, ApiError> {
    write_limit(&state, &ip, &user)?;
    let products = state.products.clone();
    let is_admin = user.is_admin();
    let p = blocking(move || {
        products.patch(PatchProductInput {
            id,
            sku: req.sku,
            name: req.name,
            description: req.description,
            price_cents: req.price_cents,
            stock: req.stock,
            active: req.active,
            version: req.version,
            requester_id: user.user_id,
            is_admin,
        })
    })
    .await
    .map_err(invalid_fields)?;
    Ok(Json(ProductResponse::from(p)).into_response())
}

pub async fn delete(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    write_limit(&state, &ip, &user)?;
    if !user.is_admin() {
        return Err(ApiError::forbidden("admin role required"));
    }
    let products = state.products.clone();
    blocking(move || products.delete(DeleteProductInput { id, requester_id: user.user_id, is_admin: true }))
        .await
        .map_err(invalid_fields)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
