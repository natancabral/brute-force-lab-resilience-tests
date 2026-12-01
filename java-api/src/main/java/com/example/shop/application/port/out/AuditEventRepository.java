package com.example.shop.application.port.out;

import com.example.shop.domain.AuditEvent;

public interface AuditEventRepository {
    void insert(AuditEvent event);
}
