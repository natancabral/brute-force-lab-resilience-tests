package com.example.shop.application.port.in;

import com.example.shop.domain.Product;

import java.util.List;

public interface ProductUseCase {

    record Page(List<Product> items, int page, int size, long total) {}

    record CallerContext(String userId, boolean admin, String ip) {}

    Product create(String sku, String name, String description, long priceCents, int stock, boolean active,
                    CallerContext caller);

    Product get(String id, CallerContext caller);

    Page list(String query, int page, int size);

    Product replace(String id, String sku, String name, String description, long priceCents, int stock,
                     boolean active, int expectedVersion, CallerContext caller);

    Product patch(String id, String name, String description, Long priceCents, Integer stock, Boolean active,
                   int expectedVersion, CallerContext caller);

    void delete(String id, CallerContext caller);
}
