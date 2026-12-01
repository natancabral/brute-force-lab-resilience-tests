package com.example.shop.adapter.out.events;

import com.example.shop.application.port.out.AuditEventRepository;
import com.example.shop.domain.AuditEvent;
import com.example.shop.domain.event.DomainEvent;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.UUID;

/**
 * Subscribes to all domain events. Never blocks the request thread: runs on the {@code @Async}
 * executor and never throws back into the publisher - persistence/logging failures are caught
 * and logged, never propagated (an audit-trail hiccup must not break the request that triggered it).
 */
@Component
public class AuditEventListener {

    private static final Logger log = LoggerFactory.getLogger("AUDIT");

    private final AuditEventRepository auditEventRepository;
    private final ObjectMapper objectMapper;

    public AuditEventListener(AuditEventRepository auditEventRepository, ObjectMapper objectMapper) {
        this.auditEventRepository = auditEventRepository;
        this.objectMapper = objectMapper;
    }

    @Async
    @EventListener
    public void onDomainEvent(DomainEvent event) {
        try {
            String detailsJson = objectMapper.writeValueAsString(event.details());
            AuditEvent auditEvent = new AuditEvent(
                    UUID.randomUUID().toString(),
                    event.type(),
                    event.actor(),
                    event.ip(),
                    detailsJson,
                    event.occurredAt());
            auditEventRepository.insert(auditEvent);

            log.info("{}", objectMapper.writeValueAsString(Map.of(
                    "event", event.type(),
                    "actor", event.actor() == null ? "" : event.actor(),
                    "ip", event.ip() == null ? "" : event.ip(),
                    "occurredAt", event.occurredAt().toString(),
                    "details", event.details())));
        } catch (Exception e) {
            log.warn("Failed to persist/log audit event type={}: {}", event.type(), e.toString());
        }
    }
}
