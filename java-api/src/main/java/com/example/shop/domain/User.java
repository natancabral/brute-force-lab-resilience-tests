package com.example.shop.domain;

import java.time.Instant;

/**
 * User aggregate. Mutable fields are limited to what login/lockout flows need.
 */
public class User {

    private final String id;
    private final String email;
    private final String emailNorm;
    private String passwordHash;
    private Role role;
    private int failedAttempts;
    private Instant lockedUntil;
    private final Instant createdAt;

    public User(String id, String email, String emailNorm, String passwordHash, Role role,
                int failedAttempts, Instant lockedUntil, Instant createdAt) {
        this.id = id;
        this.email = email;
        this.emailNorm = emailNorm;
        this.passwordHash = passwordHash;
        this.role = role;
        this.failedAttempts = failedAttempts;
        this.lockedUntil = lockedUntil;
        this.createdAt = createdAt;
    }

    public static User newUser(String id, String email, String passwordHash, Role role, Instant now) {
        return new User(id, email, email.toLowerCase(), passwordHash, role, 0, null, now);
    }

    public boolean isLocked(Instant now) {
        return lockedUntil != null && lockedUntil.isAfter(now);
    }

    public long lockRemainingSeconds(Instant now) {
        if (!isLocked(now)) return 0;
        return Math.max(0, lockedUntil.getEpochSecond() - now.getEpochSecond());
    }

    public void resetFailures() {
        this.failedAttempts = 0;
        this.lockedUntil = null;
    }

    public void registerFailure(Instant now, int threshold, long initialSeconds, long maxSeconds) {
        this.failedAttempts++;
        if (this.failedAttempts >= threshold) {
            int cyclesOver = (this.failedAttempts - threshold) / threshold;
            long seconds = initialSeconds;
            for (int i = 0; i < cyclesOver; i++) {
                seconds = Math.min(maxSeconds, seconds * 2);
            }
            seconds = Math.min(maxSeconds, seconds);
            this.lockedUntil = now.plusSeconds(seconds);
        }
    }

    public String getId() { return id; }
    public String getEmail() { return email; }
    public String getEmailNorm() { return emailNorm; }
    public String getPasswordHash() { return passwordHash; }
    public Role getRole() { return role; }
    public int getFailedAttempts() { return failedAttempts; }
    public Instant getLockedUntil() { return lockedUntil; }
    public Instant getCreatedAt() { return createdAt; }
}
