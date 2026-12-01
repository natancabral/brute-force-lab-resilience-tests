//! Adapters. `in` (driving: HTTP) and `out` (driven: SQLite, crypto, events,
//! rate limiting) are Rust keywords, so they are exposed as `inbound` and
//! `outbound` while keeping the same directory layout as the siblings.

#[path = "in/mod.rs"]
pub mod inbound;
#[path = "out/mod.rs"]
pub mod outbound;
