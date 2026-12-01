package com.example.shop.domain.event;

import java.time.Instant;
import java.util.Map;

public record IpBanned(String ip, long banSeconds, Instant occurredAt) implements DomainEvent {
    @Override public String type() { return "IpBanned"; }
    @Override public String actor() { return null; }
    @Override public Map<String, Object> details() { return Map.of("ip", ip, "banSeconds", banSeconds); }
}
