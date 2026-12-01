package com.example.shop.adapter.out.persistence;

import com.example.shop.application.port.out.AuditEventRepository;
import com.example.shop.domain.AuditEvent;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class JdbcAuditEventRepository implements AuditEventRepository {

    private final JdbcTemplate jdbc;

    public JdbcAuditEventRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void insert(AuditEvent event) {
        jdbc.update("INSERT INTO audit_events (id, type, actor, ip, details, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                event.getId(), event.getType(), event.getActor(), event.getIp(), event.getDetails(),
                event.getCreatedAt().toString());
    }
}
