package com.example.shop.adapter.out.persistence;

import com.example.shop.application.port.out.RefreshTokenRepository;
import com.example.shop.domain.RefreshToken;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Optional;

@Repository
public class JdbcRefreshTokenRepository implements RefreshTokenRepository {

    private final JdbcTemplate jdbc;

    public JdbcRefreshTokenRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    private static final RowMapper<RefreshToken> MAPPER = (rs, rowNum) -> new RefreshToken(
            rs.getString("id"),
            rs.getString("user_id"),
            rs.getString("token_hash"),
            rs.getString("family_id"),
            Instant.parse(rs.getString("expires_at")),
            rs.getString("revoked_at") == null ? null : Instant.parse(rs.getString("revoked_at")),
            rs.getString("replaced_by"),
            Instant.parse(rs.getString("created_at")));

    @Override
    public RefreshToken insert(RefreshToken token) {
        jdbc.update("INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, revoked_at, " +
                        "replaced_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                token.getId(), token.getUserId(), token.getTokenHash(), token.getFamilyId(),
                token.getExpiresAt().toString(),
                token.getRevokedAt() == null ? null : token.getRevokedAt().toString(),
                token.getReplacedBy(), token.getCreatedAt().toString());
        return token;
    }

    @Override
    public Optional<RefreshToken> findByTokenHash(String tokenHash) {
        return jdbc.query("SELECT * FROM refresh_tokens WHERE token_hash = ?", MAPPER, tokenHash)
                .stream().findFirst();
    }

    @Override
    public boolean tryMarkRotated(String id, String replacedByTokenId, Instant revokedAt) {
        return jdbc.update("UPDATE refresh_tokens SET revoked_at = ?, replaced_by = ? WHERE id = ? AND revoked_at IS NULL",
                revokedAt.toString(), replacedByTokenId, id) == 1;
    }

    @Override
    public void revokeFamily(String familyId, Instant revokedAt) {
        jdbc.update("UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL",
                revokedAt.toString(), familyId);
    }

    @Override
    public void revokeAllForUser(String userId, Instant revokedAt) {
        jdbc.update("UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                revokedAt.toString(), userId);
    }
}
