package com.example.shop.domain;

import java.time.Instant;

public class Product {

    private final String id;
    private String sku;
    private String name;
    private String description;
    private long priceCents;
    private int stock;
    private boolean active;
    private final String ownerId;
    private final Instant createdAt;
    private Instant updatedAt;
    private int version;

    public Product(String id, String sku, String name, String description, long priceCents, int stock,
                    boolean active, String ownerId, Instant createdAt, Instant updatedAt, int version) {
        this.id = id;
        this.sku = sku;
        this.name = name;
        this.description = description;
        this.priceCents = priceCents;
        this.stock = stock;
        this.active = active;
        this.ownerId = ownerId;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
        this.version = version;
    }

    public boolean isOwnedBy(String userId) {
        return ownerId != null && ownerId.equals(userId);
    }

    public void applyUpdate(String name, String description, Long priceCents, Integer stock, Boolean active,
                             Instant now) {
        if (name != null) this.name = name;
        if (description != null) this.description = description;
        if (priceCents != null) this.priceCents = priceCents;
        if (stock != null) this.stock = stock;
        if (active != null) this.active = active;
        this.updatedAt = now;
        this.version++;
    }

    public String getId() { return id; }
    public String getSku() { return sku; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public long getPriceCents() { return priceCents; }
    public int getStock() { return stock; }
    public boolean isActive() { return active; }
    public String getOwnerId() { return ownerId; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public int getVersion() { return version; }
}
