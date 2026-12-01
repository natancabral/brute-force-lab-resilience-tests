package com.example.shop.adapter.in.web.dto;

import com.example.shop.domain.Product;

public record ProductResponse(
        String id, String sku, String name, String description, long priceCents, int stock, boolean active,
        String ownerId, String createdAt, String updatedAt, int version) {

    public static ProductResponse from(Product p) {
        return new ProductResponse(p.getId(), p.getSku(), p.getName(), p.getDescription(), p.getPriceCents(),
                p.getStock(), p.isActive(), p.getOwnerId(), p.getCreatedAt().toString(), p.getUpdatedAt().toString(),
                p.getVersion());
    }
}
