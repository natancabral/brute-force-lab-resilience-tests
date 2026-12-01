//! Use-case implementations. They depend only on the ports in
//! application::port, never on concrete adapters.

mod auth_service;
mod product_service;

pub use auth_service::{lock_duration, validate_password, AuthService};
pub use product_service::ProductService;

pub(crate) fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}
