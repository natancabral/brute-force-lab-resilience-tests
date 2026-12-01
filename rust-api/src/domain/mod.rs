//! Domain entities, events and errors. No I/O and no framework types: the
//! application and adapter layers depend on this module, never the reverse.

mod error;
mod event;
mod product;
mod token;
mod user;

pub use error::{DomainError, DomainResult};
pub use event::{AuditEvent, Event, EventType};
pub use product::{Page, Product};
pub use token::RefreshToken;
pub use user::{Role, User};
