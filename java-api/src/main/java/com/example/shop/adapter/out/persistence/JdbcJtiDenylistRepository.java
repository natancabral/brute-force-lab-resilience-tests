package com.example.shop.adapter.out.persistence;

import com.example.shop.application.port.out.JtiDenylistRepository;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.time.Instant;

@Repository
public class JdbcJtiDenylistRepository implements JtiDenylistRepository {

    private final JdbcTemplate jdbc;

    public JdbcJtiDenylistRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void deny(String jti, Instant expiresAt) {
        try {
            jdbc.update("INSERT INTO jwt_denylist (jti, expires_at) VALUES (?, ?)", jti, expiresAt.toString());
        } catch (DuplicateKeyException e) {
            // already denied - idempotent
        }
    }

    @Override
    public boolean isDenied(String jti) {
        Integer count = jdbc.queryForObject("SELECT COUNT(*) FROM jwt_denylist WHERE jti = ?", Integer.class, jti);
        return count != null && count > 0;
    }
}
