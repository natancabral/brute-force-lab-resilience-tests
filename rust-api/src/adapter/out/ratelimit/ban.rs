use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Counts rate-limit violations per IP and bans the IP for `ban_for` once
/// `threshold` is reached ("após N violações seguidas, bloqueio temporário
/// adicional"). Allowed requests decrement the counter, so a bursty but
/// legitimate client isn't penalized forever.
pub struct BanTracker {
    state: Mutex<State>,
    threshold: u32,
    ban_for: Duration,
}

#[derive(Default)]
struct State {
    violations: HashMap<String, u32>,
    bans: HashMap<String, Instant>,
}

impl BanTracker {
    pub fn new(threshold: u32, ban_for: Duration) -> Self {
        BanTracker { state: Mutex::new(State::default()), threshold, ban_for }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remaining ban time, if `ip` is banned.
    pub fn banned_for(&self, ip: &str) -> Option<Duration> {
        let mut guard = self.lock();
        let s = &mut *guard;
        let until = *s.bans.get(ip)?;
        let now = Instant::now();
        if now >= until {
            s.bans.remove(ip);
            s.violations.remove(ip);
            return None;
        }
        Some(until - now)
    }

    /// Records a violation; returns true when this call started a new ban.
    pub fn record_violation(&self, ip: &str) -> bool {
        let mut guard = self.lock();
        let s = &mut *guard;
        let count = s.violations.entry(ip.to_string()).or_insert(0);
        *count += 1;
        if *count >= self.threshold {
            *count = 0;
            let until = Instant::now() + self.ban_for;
            s.bans.insert(ip.to_string(), until);
            return true;
        }
        false
    }

    pub fn record_success(&self, ip: &str) {
        let mut guard = self.lock();
        let s = &mut *guard;
        let cleared = match s.violations.get_mut(ip) {
            Some(count) => {
                *count = count.saturating_sub(1);
                *count == 0
            }
            None => false,
        };
        if cleared {
            s.violations.remove(ip);
        }
    }

    /// Drops expired bans, to bound memory.
    pub fn evict_expired(&self) {
        let now = Instant::now();
        self.lock().bans.retain(|_, until| *until > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bans_after_threshold() {
        let b = BanTracker::new(3, Duration::from_secs(600));
        assert!(!b.record_violation("1.2.3.4"));
        assert!(!b.record_violation("1.2.3.4"));
        assert!(b.banned_for("1.2.3.4").is_none());
        assert!(b.record_violation("1.2.3.4"));
        assert!(b.banned_for("1.2.3.4").unwrap() > Duration::from_secs(590));
        assert!(b.banned_for("5.6.7.8").is_none());
    }

    #[test]
    fn successes_pay_down_violations() {
        let b = BanTracker::new(2, Duration::from_secs(600));
        assert!(!b.record_violation("ip"));
        b.record_success("ip");
        assert!(!b.record_violation("ip"));
        assert!(b.banned_for("ip").is_none());
    }
}
