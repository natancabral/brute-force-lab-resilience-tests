package com.example.shop.application.port.out;

import com.example.shop.domain.Product;

import java.util.List;
import java.util.Optional;

public interface ProductRepository {
    Optional<Product> findById(String id);

    boolean existsBySku(String sku);

    Product insert(Product product);

    /**
     * Updates the product using optimistic locking: the update only succeeds if the stored
     * version equals {@code expectedVersion}. Returns true if a row was updated.
     */
    boolean updateWithVersionCheck(Product product, int expectedVersion);

    boolean deleteById(String id);

    List<Product> findPage(String query, int page, int size);

    long countPage(String query);
}
