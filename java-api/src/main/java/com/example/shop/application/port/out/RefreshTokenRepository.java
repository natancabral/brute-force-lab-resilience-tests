package com.example.shop.application.port.out;

import com.example.shop.domain.RefreshToken;

import java.util.Optional;

public interface RefreshTokenRepository {
    RefreshToken insert(RefreshToken token);

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    /**
     * Revokes the token only if it is still active, in one conditional write. Returns false when
     * a concurrent request already rotated it, which the caller must treat as reuse.
     */
    boolean tryMarkRotated(String id, String replacedByTokenId, java.time.Instant revokedAt);

    void revokeFamily(String familyId, java.time.Instant revokedAt);

    void revokeAllForUser(String userId, java.time.Instant revokedAt);
}
