package com.example.shop.adapter.in.web;

import org.springframework.stereotype.Component;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Minimal in-memory counters exposed at {@code GET /metrics} (loopback/ADMIN only). Not wired
 * through Micrometer/Actuator to keep the surface small and dependency-light; good enough for
 * this comparison project's purposes.
 */
@Component
public class MetricsRegistry {
    public final AtomicLong totalRequests = new AtomicLong();
    public final AtomicLong rateLimited429 = new AtomicLong();
    public final AtomicLong unauthorized401 = new AtomicLong();
    public final AtomicLong accountLocked423 = new AtomicLong();
    public final AtomicLong ipBanned = new AtomicLong();
    public final AtomicLong forbidden403 = new AtomicLong();
}
