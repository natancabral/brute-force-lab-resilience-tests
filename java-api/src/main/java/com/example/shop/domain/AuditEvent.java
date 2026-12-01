package com.example.shop.domain;

import java.time.Instant;

public class AuditEvent {
    private final String id;
    private final String type;
    private final String actor;
    private final String ip;
    private final String details;
    private final Instant createdAt;

    public AuditEvent(String id, String type, String actor, String ip, String details, Instant createdAt) {
        this.id = id;
        this.type = type;
        this.actor = actor;
        this.ip = ip;
        this.details = details;
        this.createdAt = createdAt;
    }

    public String getId() { return id; }
    public String getType() { return type; }
    public String getActor() { return actor; }
    public String getIp() { return ip; }
    public String getDetails() { return details; }
    public Instant getCreatedAt() { return createdAt; }
}
