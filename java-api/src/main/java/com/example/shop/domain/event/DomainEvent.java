package com.example.shop.domain.event;

import java.time.Instant;
import java.util.Map;

public interface DomainEvent {
    String type();

    String actor();

    String ip();

    Map<String, Object> details();

    Instant occurredAt();
}
