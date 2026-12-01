package com.example.shop.application.service;

import com.example.shop.application.port.in.ProductUseCase;
import com.example.shop.application.port.out.ClockPort;
import com.example.shop.application.port.out.DomainEventPublisherPort;
import com.example.shop.application.port.out.ProductRepository;
import com.example.shop.domain.Product;
import com.example.shop.domain.event.ProductCreated;
import com.example.shop.domain.event.ProductDeleted;
import com.example.shop.domain.event.ProductUpdated;
import com.example.shop.domain.exception.ForbiddenException;
import com.example.shop.domain.exception.NotFoundException;
import com.example.shop.domain.exception.OptimisticLockException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

@Service
public class ProductService implements ProductUseCase {

    private final ProductRepository productRepository;
    private final DomainEventPublisherPort events;
    private final ClockPort clock;

    public ProductService(ProductRepository productRepository, DomainEventPublisherPort events, ClockPort clock) {
        this.productRepository = productRepository;
        this.events = events;
        this.clock = clock;
    }

    @Override
    @Transactional
    public Product create(String sku, String name, String description, long priceCents, int stock, boolean active,
                           CallerContext caller) {
        Instant now = clock.now();
        Product product = new Product(UUID.randomUUID().toString(), sku, name, description, priceCents, stock,
                active, caller.userId(), now, now, 0);
        productRepository.insert(product);
        events.publish(new ProductCreated(product.getId(), caller.userId(), caller.ip(), now));
        return product;
    }

    @Override
    public Product get(String id, CallerContext caller) {
        return productRepository.findById(id).orElseThrow(() -> new NotFoundException("product not found"));
    }

    @Override
    public Page list(String query, int page, int size) {
        var items = productRepository.findPage(query, page, size);
        long total = productRepository.countPage(query);
        return new Page(items, page, size, total);
    }

    @Override
    @Transactional
    public Product replace(String id, String sku, String name, String description, long priceCents, int stock,
                            boolean active, int expectedVersion, CallerContext caller) {
        Product product = productRepository.findById(id).orElseThrow(() -> new NotFoundException("product not found"));
        requireOwnerOrAdmin(product, caller);

        Instant now = clock.now();
        Product updated = new Product(product.getId(), sku, name, description, priceCents, stock, active,
                product.getOwnerId(), product.getCreatedAt(), now, product.getVersion() + 1);
        boolean ok = productRepository.updateWithVersionCheck(updated, expectedVersion);
        if (!ok) {
            throw new OptimisticLockException();
        }
        events.publish(new ProductUpdated(product.getId(), caller.userId(), caller.ip(), now));
        return updated;
    }

    @Override
    @Transactional
    public Product patch(String id, String name, String description, Long priceCents, Integer stock, Boolean active,
                          int expectedVersion, CallerContext caller) {
        Product product = productRepository.findById(id).orElseThrow(() -> new NotFoundException("product not found"));
        requireOwnerOrAdmin(product, caller);

        Instant now = clock.now();
        product.applyUpdate(name, description, priceCents, stock, active, now);
        boolean ok = productRepository.updateWithVersionCheck(product, expectedVersion);
        if (!ok) {
            throw new OptimisticLockException();
        }
        events.publish(new ProductUpdated(product.getId(), caller.userId(), caller.ip(), now));
        return product;
    }

    @Override
    @Transactional
    public void delete(String id, CallerContext caller) {
        if (!caller.admin()) {
            throw new ForbiddenException("admin role required");
        }
        Product product = productRepository.findById(id).orElseThrow(() -> new NotFoundException("product not found"));
        boolean ok = productRepository.deleteById(id);
        if (!ok) {
            throw new NotFoundException("product not found");
        }
        events.publish(new ProductDeleted(product.getId(), caller.userId(), caller.ip(), clock.now()));
    }

    private void requireOwnerOrAdmin(Product product, CallerContext caller) {
        if (!caller.admin() && !product.isOwnedBy(caller.userId())) {
            throw new ForbiddenException("not the owner of this product");
        }
    }
}
