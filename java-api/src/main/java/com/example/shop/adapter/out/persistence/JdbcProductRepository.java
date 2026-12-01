package com.example.shop.adapter.out.persistence;

import com.example.shop.application.port.out.ProductRepository;
import com.example.shop.domain.Product;
import com.example.shop.domain.exception.SkuAlreadyExistsException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Repository
public class JdbcProductRepository implements ProductRepository {

    private final JdbcTemplate jdbc;

    public JdbcProductRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    private static final RowMapper<Product> MAPPER = (rs, rowNum) -> new Product(
            rs.getString("id"),
            rs.getString("sku"),
            rs.getString("name"),
            rs.getString("description"),
            rs.getLong("price_cents"),
            rs.getInt("stock"),
            rs.getInt("active") != 0,
            rs.getString("owner_id"),
            Instant.parse(rs.getString("created_at")),
            Instant.parse(rs.getString("updated_at")),
            rs.getInt("version"));

    @Override
    public Optional<Product> findById(String id) {
        return jdbc.query("SELECT * FROM products WHERE id = ?", MAPPER, id).stream().findFirst();
    }

    @Override
    public boolean existsBySku(String sku) {
        Integer count = jdbc.queryForObject("SELECT COUNT(*) FROM products WHERE sku = ?", Integer.class, sku);
        return count != null && count > 0;
    }

    @Override
    public Product insert(Product product) {
        try {
            jdbc.update("INSERT INTO products (id, sku, name, description, price_cents, stock, active, owner_id, " +
                            "created_at, updated_at, version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    product.getId(), product.getSku(), product.getName(), product.getDescription(),
                    product.getPriceCents(), product.getStock(), product.isActive() ? 1 : 0, product.getOwnerId(),
                    product.getCreatedAt().toString(), product.getUpdatedAt().toString(), product.getVersion());
            return product;
        } catch (DataIntegrityViolationException e) {
            throw new SkuAlreadyExistsException();
        }
    }

    @Override
    public boolean updateWithVersionCheck(Product product, int expectedVersion) {
        int updated = jdbc.update("UPDATE products SET sku = ?, name = ?, description = ?, price_cents = ?, " +
                        "stock = ?, active = ?, updated_at = ?, version = ? WHERE id = ? AND version = ?",
                product.getSku(), product.getName(), product.getDescription(), product.getPriceCents(),
                product.getStock(), product.isActive() ? 1 : 0, product.getUpdatedAt().toString(),
                product.getVersion(), product.getId(), expectedVersion);
        return updated > 0;
    }

    @Override
    public boolean deleteById(String id) {
        return jdbc.update("DELETE FROM products WHERE id = ?", id) > 0;
    }

    @Override
    public List<Product> findPage(String query, int page, int size) {
        int offset = page * size;
        if (query == null || query.isBlank()) {
            return jdbc.query("SELECT * FROM products ORDER BY created_at DESC LIMIT ? OFFSET ?",
                    MAPPER, size, offset);
        }
        String like = "%" + escapeLike(query) + "%";
        return jdbc.query("SELECT * FROM products WHERE name LIKE ? ESCAPE '\\' OR sku LIKE ? ESCAPE '\\' " +
                        "ORDER BY created_at DESC LIMIT ? OFFSET ?",
                MAPPER, like, like, size, offset);
    }

    @Override
    public long countPage(String query) {
        if (query == null || query.isBlank()) {
            Long count = jdbc.queryForObject("SELECT COUNT(*) FROM products", Long.class);
            return count == null ? 0 : count;
        }
        String like = "%" + escapeLike(query) + "%";
        Long count = jdbc.queryForObject(
                "SELECT COUNT(*) FROM products WHERE name LIKE ? ESCAPE '\\' OR sku LIKE ? ESCAPE '\\'",
                Long.class, like, like);
        return count == null ? 0 : count;
    }

    private String escapeLike(String s) {
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
