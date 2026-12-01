package com.example.shop.domain.event;

import java.time.Instant;
import java.util.Map;

public record TokenReuseDetected(String userId, String familyId, String ip, Instant occurredAt) implements DomainEvent {
    @Override public String type() { return "TokenReuseDetected"; }
    @Override public String actor() { return userId; }
    @Override public Map<String, Object> details() { return Map.of("userId", userId, "familyId", familyId); }
}
