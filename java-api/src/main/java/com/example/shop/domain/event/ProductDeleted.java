package com.example.shop.domain.event;

import java.time.Instant;
import java.util.Map;

public record ProductDeleted(String productId, String actorId, String ip, Instant occurredAt) implements DomainEvent {
    @Override public String type() { return "ProductDeleted"; }
    @Override public String actor() { return actorId; }
    @Override public Map<String, Object> details() { return Map.of("productId", productId, "actorId", actorId); }
}
