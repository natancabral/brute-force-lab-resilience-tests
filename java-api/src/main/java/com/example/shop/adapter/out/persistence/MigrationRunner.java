package com.example.shop.adapter.out.persistence;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.core.io.Resource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/**
 * Hand-rolled SQL migration runner, run once on startup. Chosen over Flyway: Flyway's SQLite
 * support requires the (less battle-tested, version-sensitive) community "flyway-community-db-support"
 * module, which adds dependency-resolution risk for a project this size; a small idempotent
 * runner that executes versioned {@code classpath:db/migration/V*.sql} files in order and
 * records applied versions in a {@code schema_migrations} table is simpler and has no extra
 * runtime dependency.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class MigrationRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(MigrationRunner.class);

    private final JdbcTemplate jdbcTemplate;

    public MigrationRunner(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void run(ApplicationArguments args) throws IOException {
        jdbcTemplate.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL)");

        PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
        Resource[] resources = resolver.getResources("classpath:db/migration/V*.sql");
        List<Resource> sorted = Arrays.stream(resources)
                .sorted(Comparator.comparing(Resource::getFilename))
                .toList();

        for (Resource resource : sorted) {
            String filename = resource.getFilename();
            String version = filename.substring(0, filename.indexOf("__"));
            Integer already = jdbcTemplate.queryForObject(
                    "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", Integer.class, version);
            if (already != null && already > 0) {
                continue;
            }

            String sql = new String(resource.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            log.info("Applying migration {}", filename);
            for (String statement : sql.split(";")) {
                String trimmed = statement.trim();
                if (!trimmed.isEmpty()) {
                    jdbcTemplate.execute(trimmed);
                }
            }
            jdbcTemplate.update("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    version, Instant.now().toString());
        }
    }
}
