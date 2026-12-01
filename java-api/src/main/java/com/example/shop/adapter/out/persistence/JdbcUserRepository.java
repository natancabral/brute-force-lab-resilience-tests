package com.example.shop.adapter.out.persistence;

import com.example.shop.application.port.out.UserRepository;
import com.example.shop.domain.Role;
import com.example.shop.domain.User;
import com.example.shop.domain.exception.EmailAlreadyExistsException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Repository
public class JdbcUserRepository implements UserRepository {

    private final JdbcTemplate jdbc;

    public JdbcUserRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    private static final RowMapper<User> MAPPER = (rs, rowNum) -> new User(
            rs.getString("id"),
            rs.getString("email"),
            rs.getString("email_norm"),
            rs.getString("password_hash"),
            Role.valueOf(rs.getString("role")),
            rs.getInt("failed_attempts"),
            rs.getString("locked_until") == null ? null : Instant.parse(rs.getString("locked_until")),
            Instant.parse(rs.getString("created_at")));

    @Override
    public Optional<User> findById(String id) {
        List<User> results = jdbc.query("SELECT * FROM users WHERE id = ?", MAPPER, id);
        return results.stream().findFirst();
    }

    @Override
    public Optional<User> findByEmailNorm(String emailNorm) {
        List<User> results = jdbc.query("SELECT * FROM users WHERE email_norm = ?", MAPPER, emailNorm);
        return results.stream().findFirst();
    }

    @Override
    public boolean existsByEmailNorm(String emailNorm) {
        Integer count = jdbc.queryForObject("SELECT COUNT(*) FROM users WHERE email_norm = ?", Integer.class, emailNorm);
        return count != null && count > 0;
    }

    @Override
    public User insert(User user) {
        try {
            jdbc.update("INSERT INTO users (id, email, email_norm, password_hash, role, failed_attempts, " +
                            "locked_until, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    user.getId(), user.getEmail(), user.getEmailNorm(), user.getPasswordHash(),
                    user.getRole().name(), user.getFailedAttempts(),
                    user.getLockedUntil() == null ? null : user.getLockedUntil().toString(),
                    user.getCreatedAt().toString());
            return user;
        } catch (DataIntegrityViolationException e) {
            throw new EmailAlreadyExistsException();
        }
    }

    @Override
    public void update(User user) {
        jdbc.update("UPDATE users SET password_hash = ?, role = ?, failed_attempts = ?, locked_until = ? WHERE id = ?",
                user.getPasswordHash(), user.getRole().name(), user.getFailedAttempts(),
                user.getLockedUntil() == null ? null : user.getLockedUntil().toString(),
                user.getId());
    }
}
