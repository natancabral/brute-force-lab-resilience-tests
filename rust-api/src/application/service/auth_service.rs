use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Duration;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use super::new_id;
use crate::application::port::inbound::{
    AuthUseCase, LoginInput, RefreshInput, RegisterInput, RegisterOutput, TokenPairOutput,
};
use crate::application::port::outbound::{
    Clock, EventPublisher, PasswordHasher, TokenIssuer, TokenRepository, UserRepository,
};
use crate::domain::{DomainError, DomainResult, Event, EventType, RefreshToken, Role, User};

const MAX_FAILURES_BEFORE_LOCK: i64 = 5;
const BASE_LOCK_MINUTES: i64 = 15;
const MAX_LOCK_MINUTES: i64 = 120;

const MIN_PASSWORD_LEN: usize = 12;
const MAX_PASSWORD_LEN: usize = 128;

/// Shared password policy from docs/CONTRACT.md: 12 to 128 characters
/// (Unicode code points), no composition rules (NIST SP 800-63B).
pub fn validate_password(password: &str) -> DomainResult<()> {
    let n = password.chars().count();
    if !(MIN_PASSWORD_LEN..=MAX_PASSWORD_LEN).contains(&n) {
        return Err(DomainError::Validation("password must be 12 to 128 characters"));
    }
    Ok(())
}

fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

fn validate_email(email: &str) -> DomainResult<()> {
    if email.is_empty() || !email.contains('@') || email.len() > 254 {
        return Err(DomainError::Validation("invalid email"));
    }
    Ok(())
}

/// Lock duration for the given failure count: 15 min at the 5th failure,
/// doubling every further 5 failures, capped at 2 h.
pub fn lock_duration(failed: i64) -> Duration {
    let cycle = (failed / MAX_FAILURES_BEFORE_LOCK).max(1);
    let mut minutes = BASE_LOCK_MINUTES;
    for _ in 1..cycle {
        minutes *= 2;
        if minutes >= MAX_LOCK_MINUTES {
            minutes = MAX_LOCK_MINUTES;
            break;
        }
    }
    Duration::minutes(minutes)
}

pub(crate) fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// 256-bit opaque refresh token (base64url) and its SHA-256 hash.
fn new_refresh_token() -> (String, String) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let plain = URL_SAFE_NO_PAD.encode(raw);
    let hashed = hash_token(&plain);
    (plain, hashed)
}

pub struct AuthService {
    users: Arc<dyn UserRepository>,
    tokens: Arc<dyn TokenRepository>,
    hasher: Arc<dyn PasswordHasher>,
    issuer: Arc<dyn TokenIssuer>,
    events: Arc<dyn EventPublisher>,
    clock: Arc<dyn Clock>,
    refresh_ttl: Duration,
}

impl AuthService {
    pub fn new(
        users: Arc<dyn UserRepository>,
        tokens: Arc<dyn TokenRepository>,
        hasher: Arc<dyn PasswordHasher>,
        issuer: Arc<dyn TokenIssuer>,
        events: Arc<dyn EventPublisher>,
        clock: Arc<dyn Clock>,
        refresh_ttl: Duration,
    ) -> Self {
        AuthService { users, tokens, hasher, issuer, events, clock, refresh_ttl }
    }

    /// Creates the admin user from ADMIN_EMAIL/ADMIN_PASSWORD if it doesn't
    /// exist yet.
    pub fn seed_admin(&self, email: &str, password: &str) -> DomainResult<bool> {
        let email = normalize_email(email);
        if email.is_empty() || password.is_empty() || self.users.exists_by_email(&email)? {
            return Ok(false);
        }
        let user = User {
            id: new_id(),
            email,
            password_hash: self.hasher.hash(password)?,
            role: Role::Admin,
            failed_attempts: 0,
            locked_until: None,
            created_at: self.clock.now(),
        };
        self.users.create(&user)?;
        Ok(true)
    }

    fn reuse_detected(&self, token: &RefreshToken, ip: &str) -> DomainError {
        if let Err(e) = self.tokens.revoke_family(&token.family_id) {
            tracing::error!(error = %e, "failed to revoke token family");
        }
        self.events.publish(
            Event::new(EventType::TokenReuseDetected, &token.user_id, ip)
                .with("family_id", token.family_id.clone()),
        );
        DomainError::TokenReuseDetected
    }

    /// Issues a new access token plus a refresh token stored under `rt_id`
    /// (the id the rotated token already points to through replaced_by).
    fn issue_token_pair(&self, user: &User, family_id: &str, rt_id: String) -> DomainResult<TokenPairOutput> {
        let access = self.issuer.issue_access_token(&user.id, user.role)?;
        let (plain, hashed) = new_refresh_token();
        let now = self.clock.now();
        self.tokens.create(&RefreshToken {
            id: rt_id,
            user_id: user.id.clone(),
            token_hash: hashed,
            family_id: family_id.to_string(),
            expires_at: now + self.refresh_ttl,
            revoked_at: None,
            replaced_by: None,
            created_at: now,
        })?;
        Ok(TokenPairOutput {
            access_token: access.token,
            refresh_token: plain,
            expires_in: access.expires_in,
        })
    }
}

impl AuthUseCase for AuthService {
    fn register(&self, input: RegisterInput) -> DomainResult<RegisterOutput> {
        let email = normalize_email(&input.email);
        validate_email(&email)?;
        validate_password(&input.password)?;

        if self.users.exists_by_email(&email)? {
            // Hash anyway so the 409 path costs the same as a 201.
            let _ = self.hasher.hash(&input.password);
            return Err(DomainError::EmailTaken);
        }

        let user = User {
            id: new_id(),
            email,
            password_hash: self.hasher.hash(&input.password)?,
            role: Role::User,
            failed_attempts: 0,
            locked_until: None,
            created_at: self.clock.now(),
        };
        // A concurrent register of the same email loses on the UNIQUE index;
        // the repository maps that to EmailTaken too.
        self.users.create(&user)?;

        self.events.publish(
            Event::new(EventType::UserRegistered, &user.id, "").with("email", user.email.clone()),
        );
        Ok(RegisterOutput { id: user.id, email: user.email, role: user.role })
    }

    fn login(&self, input: LoginInput) -> DomainResult<TokenPairOutput> {
        let now = self.clock.now();
        let email = normalize_email(&input.email);

        let Some(user) = self.users.find_by_email(&email)? else {
            // Unknown user: verify against the dummy hash so timing matches
            // the wrong-password path, then fail the same way.
            self.hasher.verify(&input.password, self.hasher.dummy_hash());
            self.events.publish(
                Event::new(EventType::LoginFailed, "anonymous", &input.ip)
                    .with("email", email)
                    .with("reason", "no_such_user"),
            );
            return Err(DomainError::InvalidCredentials);
        };

        if let Some(until) = user.locked_until.filter(|u| *u > now) {
            self.events.publish(
                Event::new(EventType::LoginFailed, &user.id, &input.ip).with("reason", "locked"),
            );
            return Err(DomainError::AccountLocked { retry_after_secs: (until - now).num_seconds() + 1 });
        }

        if !self.hasher.verify(&input.password, &user.password_hash) {
            let failed = self.users.increment_failed_attempts(&user.id)?;
            // Only the request whose increment lands exactly on a multiple of
            // the threshold applies the lock, so parallel failures lock once.
            if failed >= MAX_FAILURES_BEFORE_LOCK && failed % MAX_FAILURES_BEFORE_LOCK == 0 {
                let dur = lock_duration(failed);
                self.users.set_locked_until(&user.id, now + dur)?;
                self.events.publish(
                    Event::new(EventType::AccountLocked, &user.id, &input.ip)
                        .with("lock_duration_seconds", dur.num_seconds())
                        .with("failed_attempts", failed),
                );
                return Err(DomainError::AccountLocked { retry_after_secs: dur.num_seconds() });
            }
            self.events.publish(
                Event::new(EventType::LoginFailed, &user.id, &input.ip).with("failed_attempts", failed),
            );
            return Err(DomainError::InvalidCredentials);
        }

        self.users.reset_failures(&user.id)?;
        let pair = self.issue_token_pair(&user, &new_id(), new_id())?;
        self.events.publish(Event::new(EventType::LoginSucceeded, &user.id, &input.ip));
        Ok(pair)
    }

    fn refresh(&self, input: RefreshInput) -> DomainResult<TokenPairOutput> {
        let Some(rt) = self.tokens.find_by_hash(&hash_token(&input.refresh_token))? else {
            return Err(DomainError::InvalidToken);
        };

        if rt.revoked_at.is_some() {
            // Reuse of an already rotated/revoked token.
            return Err(self.reuse_detected(&rt, &input.ip));
        }
        if rt.expires_at <= self.clock.now() {
            return Err(DomainError::TokenExpired);
        }

        // The role comes from the database on every refresh.
        let Some(user) = self.users.find_by_id(&rt.user_id)? else {
            return Err(DomainError::InvalidToken);
        };

        // Claim the old token with one conditional write BEFORE issuing the
        // new pair. If no row changed, a concurrent request already rotated
        // it: this one lost the race and is treated exactly like reuse.
        let new_rt_id = new_id();
        if !self.tokens.revoke_if_active(&rt.id, &new_rt_id)? {
            return Err(self.reuse_detected(&rt, &input.ip));
        }

        self.issue_token_pair(&user, &rt.family_id, new_rt_id)
    }

    fn logout(&self, access_token: &str) -> DomainResult<()> {
        let claims = self
            .issuer
            .validate_access_token(access_token)
            .map_err(|_| DomainError::InvalidToken)?;
        self.tokens.denylist_jti(&claims.jti, claims.expiry)?;
        // The access token carries no refresh family, so revoke every active
        // refresh token of the user; otherwise the 7-day refresh token would
        // keep minting access tokens after logout.
        self.tokens.revoke_all_for_user(&claims.subject)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_policy_counts_code_points() {
        assert!(validate_password("abcdefghijk").is_err()); // 11
        assert!(validate_password("abcdefghijkl").is_ok()); // 12, no composition
        assert!(validate_password(&"é".repeat(12)).is_ok()); // 24 bytes, 12 chars
        assert!(validate_password(&"a".repeat(128)).is_ok());
        assert!(validate_password(&"a".repeat(129)).is_err());
    }

    #[test]
    fn lock_duration_doubles_up_to_two_hours() {
        assert_eq!(lock_duration(5), Duration::minutes(15));
        assert_eq!(lock_duration(10), Duration::minutes(30));
        assert_eq!(lock_duration(15), Duration::minutes(60));
        assert_eq!(lock_duration(20), Duration::minutes(120));
        assert_eq!(lock_duration(50), Duration::minutes(120));
    }

    #[test]
    fn refresh_token_is_256_bit_and_hashed() {
        let (plain, hashed) = new_refresh_token();
        assert_eq!(URL_SAFE_NO_PAD.decode(&plain).unwrap().len(), 32);
        assert_eq!(hashed, hash_token(&plain));
        assert_eq!(hashed.len(), 64);
    }
}
