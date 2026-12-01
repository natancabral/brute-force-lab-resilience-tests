package com.example.shop.domain.event;

import java.time.Instant;
import java.util.Map;

public record ProductUpdated(String productId, String actorId, String ip, Instant occurredAt) implements DomainEvent {
    @Override public String type() { return "ProductUpdated"; }
    @Override public String actor() { return actorId; }
    @Override public Map<String, Object> details() { return Map.of("productId", productId, "actorId", actorId); }
}
