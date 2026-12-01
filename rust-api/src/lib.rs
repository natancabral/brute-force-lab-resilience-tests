//! rust-api: the shared shop contract (docs/CONTRACT.md) in Rust, with the
//! same hexagonal layout as the sibling implementations:
//!
//! - `domain`: entities, events, errors;
//! - `application::port::{inbound,outbound}`: use-case and driven-port traits;
//! - `application::service`: use cases, written only against the ports;
//! - `adapter::{inbound,outbound}`: axum HTTP, SQLite, crypto, events, limits;
//! - `bootstrap`: the composition root shared by `main` and the tests.

pub mod adapter;
pub mod application;
pub mod bootstrap;
pub mod config;
pub mod domain;
