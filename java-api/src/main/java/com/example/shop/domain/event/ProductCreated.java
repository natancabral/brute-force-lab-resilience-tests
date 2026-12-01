package com.example.shop.domain.event;

import java.time.Instant;
import java.util.Map;

public record ProductCreated(String productId, String ownerId, String ip, Instant occurredAt) implements DomainEvent {
    @Override public String type() { return "ProductCreated"; }
    @Override public String actor() { return ownerId; }
    @Override public Map<String, Object> details() { return Map.of("productId", productId, "ownerId", ownerId); }
}
