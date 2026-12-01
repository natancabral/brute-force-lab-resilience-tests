package com.example.shop.adapter.out.security;

import com.example.shop.application.port.out.ClockPort;
import com.example.shop.application.port.out.TokenIssuer;
import com.example.shop.config.AppProperties;
import com.example.shop.domain.Role;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

/**
 * Issues and validates EdDSA (Ed25519) access tokens via jjwt. The algorithm is pinned to EdDSA:
 * jjwt's typed {@code verifyWith(PublicKey)} API derives the expected algorithm from the key type
 * and refuses to verify a token signed with a different algorithm (defeats alg=none / HS/RS
 * confusion attacks, since an attacker-chosen HMAC/RSA token will simply fail signature
 * verification against our Ed25519 public key).
 */
@Component
public class JwtTokenIssuerAdapter implements TokenIssuer {

    private final KeyManager keyManager;
    private final AppProperties props;
    private final ClockPort clock;

    public JwtTokenIssuerAdapter(KeyManager keyManager, AppProperties props, ClockPort clock) {
        this.keyManager = keyManager;
        this.props = props;
        this.clock = clock;
    }

    @Override
    public IssuedAccessToken issueAccessToken(String userId, Role role) {
        Instant now = clock.now();
        Instant exp = now.plus(Duration.ofMinutes(props.getJwt().getAccessTtlMinutes()));
        String jti = UUID.randomUUID().toString();

        String token = Jwts.builder()
                .header().keyId(keyManager.kid()).and()
                .issuer(props.getJwt().getIssuer())
                .audience().add(props.getJwt().getAudience()).and()
                .subject(userId)
                .claim("role", role.name())
                .id(jti)
                .issuedAt(Date.from(now))
                .notBefore(Date.from(now))
                .expiration(Date.from(exp))
                .signWith(keyManager.privateKey())
                .compact();

        return new IssuedAccessToken(token, jti, exp);
    }

    @Override
    public DecodedAccessToken parseAndValidate(String token) {
        try {
            Claims claims = Jwts.parser()
                    .verifyWith(keyManager.publicKey())
                    .requireIssuer(props.getJwt().getIssuer())
                    .requireAudience(props.getJwt().getAudience())
                    .clockSkewSeconds(props.getJwt().getClockSkewSeconds())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();

            String role = claims.get("role", String.class);
            return new DecodedAccessToken(claims.getSubject(), Role.valueOf(role), claims.getId(),
                    claims.getExpiration().toInstant());
        } catch (JwtException | IllegalArgumentException e) {
            throw new InvalidAccessTokenException(e);
        }
    }

    public static class InvalidAccessTokenException extends RuntimeException {
        public InvalidAccessTokenException(Throwable cause) {
            super("invalid access token", cause);
        }
    }
}
