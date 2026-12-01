package com.example.shop.domain.event;

import java.time.Instant;
import java.util.Map;

public record UserRegistered(String userId, String email, String ip, Instant occurredAt) implements DomainEvent {
    @Override public String type() { return "UserRegistered"; }
    @Override public String actor() { return email; }
    @Override public Map<String, Object> details() { return Map.of("userId", userId, "email", email); }
}
