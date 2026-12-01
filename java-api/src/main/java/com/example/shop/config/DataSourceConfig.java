package com.example.shop.config;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.sql.DataSource;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

/**
 * SQLite datasource. The pool is intentionally capped at a single connection: SQLite only
 * supports one writer at a time, and WAL mode plus a single shared connection is a simpler and
 * safer default for this project's scope than the plan's "1 writer + N readers" split (avoids
 * SQLITE_BUSY under concurrent writes without needing a custom routing datasource). Pragmas are
 * (re-)applied on every {@code getConnection()} rather than via Hikari's single-statement
 * {@code connectionInitSql}, since the SQLite JDBC driver does not reliably execute multiple
 * ';'-separated statements in one call - cheap and idempotent given the pool has one connection.
 */
@Configuration
public class DataSourceConfig {

    private static final String[] PRAGMAS = {
            "PRAGMA journal_mode=WAL",
            "PRAGMA busy_timeout=5000",
            "PRAGMA foreign_keys=ON",
            "PRAGMA synchronous=NORMAL"
    };

    @Bean
    public DataSource dataSource(AppProperties props) throws IOException {
        Path dataDir = Path.of(props.getDataDir());
        Files.createDirectories(dataDir);
        Path dbFile = dataDir.resolve("shop.db");

        HikariConfig config = new HikariConfig();
        config.setJdbcUrl("jdbc:sqlite:" + dbFile.toAbsolutePath());
        config.setDriverClassName("org.sqlite.JDBC");
        config.setMaximumPoolSize(1);
        config.setMinimumIdle(1);
        config.setPoolName("sqlite-pool");

        return new PragmaApplyingDataSource(new HikariDataSource(config));
    }

    /** Delegating DataSource that applies SQLite PRAGMAs to every connection handed out. */
    static class PragmaApplyingDataSource extends org.springframework.jdbc.datasource.DelegatingDataSource {

        PragmaApplyingDataSource(DataSource targetDataSource) {
            super(targetDataSource);
        }

        @Override
        public Connection getConnection() throws SQLException {
            Connection connection = super.getConnection();
            applyPragmas(connection);
            return connection;
        }

        private void applyPragmas(Connection connection) throws SQLException {
            try (Statement statement = connection.createStatement()) {
                for (String pragma : PRAGMAS) {
                    statement.execute(pragma);
                }
            }
        }
    }
}
