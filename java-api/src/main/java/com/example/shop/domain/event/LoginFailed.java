package com.example.shop.domain.event;

import java.time.Instant;
import java.util.Map;

public record LoginFailed(String email, String ip, int failedAttempts, Instant occurredAt) implements DomainEvent {
    @Override public String type() { return "LoginFailed"; }
    @Override public String actor() { return email; }
    @Override public Map<String, Object> details() { return Map.of("email", email, "failedAttempts", failedAttempts); }
}
