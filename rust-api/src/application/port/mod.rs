//! Hexagonal ports. `in` holds the driving ports (use cases called by the
//! web adapter); `out` holds the driven ports (repositories, crypto, events)
//! implemented by adapters. `in` is a Rust keyword, so the modules are
//! exposed as `inbound` / `outbound`.

#[path = "in.rs"]
pub mod inbound;
#[path = "out.rs"]
pub mod outbound;
