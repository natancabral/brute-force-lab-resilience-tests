package com.example.shop.domain;

import java.time.Instant;

public class RefreshToken {

    private final String id;
    private final String userId;
    private final String tokenHash;
    private final String familyId;
    private final Instant expiresAt;
    private Instant revokedAt;
    private String replacedBy;
    private final Instant createdAt;

    public RefreshToken(String id, String userId, String tokenHash, String familyId, Instant expiresAt,
                         Instant revokedAt, String replacedBy, Instant createdAt) {
        this.id = id;
        this.userId = userId;
        this.tokenHash = tokenHash;
        this.familyId = familyId;
        this.expiresAt = expiresAt;
        this.revokedAt = revokedAt;
        this.replacedBy = replacedBy;
        this.createdAt = createdAt;
    }

    public boolean isExpired(Instant now) {
        return now.isAfter(expiresAt);
    }

    public boolean isRevoked() {
        return revokedAt != null;
    }

    public boolean isUsable(Instant now) {
        return !isExpired(now) && !isRevoked();
    }

    public String getId() { return id; }
    public String getUserId() { return userId; }
    public String getTokenHash() { return tokenHash; }
    public String getFamilyId() { return familyId; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getRevokedAt() { return revokedAt; }
    public String getReplacedBy() { return replacedBy; }
    public Instant getCreatedAt() { return createdAt; }
}
