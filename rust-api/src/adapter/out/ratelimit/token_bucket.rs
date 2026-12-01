use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::application::port::outbound::RateLimiter;

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Continuous token bucket: capacity = burst, refilled at
/// `per_window / window` tokens per second. Unlike a fixed window, the full
/// limit can never be spent twice back to back across a window boundary.
#[derive(Default)]
pub struct TokenBucketLimiter {
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl TokenBucketLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drops buckets untouched for `idle` (they would be full anyway), to
    /// bound memory. Called periodically by a background task.
    pub fn evict_idle(&self, idle: Duration) {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        buckets.retain(|_, b| now.duration_since(b.last_refill) < idle);
    }

    fn allow_at(&self, key: &str, per_window: u32, window: Duration, burst: u32, now: Instant) -> Result<(), Duration> {
        let capacity = f64::from(burst.max(1));
        let rate_per_sec = f64::from(per_window.max(1)) / window.as_secs_f64();

        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let b = buckets.entry(key.to_string()).or_insert(Bucket { tokens: capacity, last_refill: now });

        let elapsed = now.saturating_duration_since(b.last_refill).as_secs_f64();
        b.tokens = (b.tokens + elapsed * rate_per_sec).min(capacity);
        b.last_refill = now;

        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            return Ok(());
        }
        Err(Duration::from_secs_f64((1.0 - b.tokens) / rate_per_sec))
    }
}

impl RateLimiter for TokenBucketLimiter {
    fn allow(&self, key: &str, per_window: u32, window: Duration, burst: u32) -> Result<(), Duration> {
        self.allow_at(key, per_window, window, burst, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn burst_then_refuse_with_retry_after() {
        let l = TokenBucketLimiter::new();
        let t0 = Instant::now();
        for _ in 0..5 {
            assert!(l.allow_at("k", 5, MIN, 5, t0).is_ok());
        }
        let wait = l.allow_at("k", 5, MIN, 5, t0).unwrap_err();
        assert!((wait.as_secs_f64() - 12.0).abs() < 0.01, "5/min refills one token every 12s, got {wait:?}");
    }

    #[test]
    fn refill_is_continuous_not_windowed() {
        let l = TokenBucketLimiter::new();
        let t0 = Instant::now();
        for _ in 0..5 {
            l.allow_at("k", 5, MIN, 5, t0).unwrap();
        }
        // 12s later exactly one token is back, not the whole window.
        let t1 = t0 + Duration::from_secs(12);
        assert!(l.allow_at("k", 5, MIN, 5, t1).is_ok());
        assert!(l.allow_at("k", 5, MIN, 5, t1).is_err());
        // A full minute later the bucket is capped at its capacity.
        let t2 = t1 + Duration::from_secs(600);
        for _ in 0..5 {
            assert!(l.allow_at("k", 5, MIN, 5, t2).is_ok());
        }
        assert!(l.allow_at("k", 5, MIN, 5, t2).is_err());
    }

    #[test]
    fn keys_are_independent() {
        let l = TokenBucketLimiter::new();
        let t0 = Instant::now();
        l.allow_at("a", 1, MIN, 1, t0).unwrap();
        assert!(l.allow_at("a", 1, MIN, 1, t0).is_err());
        assert!(l.allow_at("b", 1, MIN, 1, t0).is_ok());
    }
}
