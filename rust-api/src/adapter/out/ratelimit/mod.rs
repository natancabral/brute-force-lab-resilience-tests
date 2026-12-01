//! In-memory continuous token bucket (RateLimiter) and the IP ban tracker
//! used by the web adapter. State lives in this process only: a restart
//! resets the per-IP defenses, while account lockout persists in SQLite.

mod ban;
mod token_bucket;

pub use ban::BanTracker;
pub use token_bucket::TokenBucketLimiter;
