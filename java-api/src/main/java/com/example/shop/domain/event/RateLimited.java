package com.example.shop.domain.event;

import java.time.Instant;
import java.util.Map;

public record RateLimited(String ip, String route, Instant occurredAt) implements DomainEvent {
    @Override public String type() { return "RateLimited"; }
    @Override public String actor() { return null; }
    @Override public Map<String, Object> details() { return Map.of("route", route, "ip", ip); }
}
