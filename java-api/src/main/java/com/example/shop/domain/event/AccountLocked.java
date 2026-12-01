package com.example.shop.domain.event;

import java.time.Instant;
import java.util.Map;

public record AccountLocked(String email, String ip, long lockSeconds, Instant occurredAt) implements DomainEvent {
    @Override public String type() { return "AccountLocked"; }
    @Override public String actor() { return email; }
    @Override public Map<String, Object> details() { return Map.of("email", email, "lockSeconds", lockSeconds); }
}
