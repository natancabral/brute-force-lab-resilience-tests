package com.example.shop.application.port.out;

import com.example.shop.domain.Role;

import java.time.Instant;

public interface TokenIssuer {

    record IssuedAccessToken(String token, String jti, Instant expiresAt) {}

    IssuedAccessToken issueAccessToken(String userId, Role role);

    /**
     * Validates signature, algorithm, issuer, audience, expiry (with clock skew) and returns the
     * decoded claims. Throws if invalid, expired, or if the token's jti is denylisted.
     */
    DecodedAccessToken parseAndValidate(String token);

    record DecodedAccessToken(String userId, Role role, String jti, Instant expiresAt) {}
}
