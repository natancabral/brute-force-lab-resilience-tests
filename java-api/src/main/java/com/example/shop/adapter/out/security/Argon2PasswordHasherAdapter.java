package com.example.shop.adapter.out.security;

import com.example.shop.application.port.out.PasswordHasher;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Argon2id password hashing via Spring Security's built-in {@link Argon2PasswordEncoder}
 * (no BouncyCastle dependency needed - Spring Security ships its own Argon2 implementation).
 * Parameters: salt=16 bytes, hash=32 bytes, parallelism=2, memory=64MB, iterations=3 - matching
 * the contract's suggested cost parameters.
 */
@Component
public class Argon2PasswordHasherAdapter implements PasswordHasher {

    private static final int SALT_LENGTH = 16;
    private static final int HASH_LENGTH = 32;
    private static final int PARALLELISM = 2;
    private static final int MEMORY_KB = 65536; // 64 MB
    private static final int ITERATIONS = 3;

    private final Argon2PasswordEncoder encoder =
            new Argon2PasswordEncoder(SALT_LENGTH, HASH_LENGTH, PARALLELISM, MEMORY_KB, ITERATIONS);

    /** Precomputed so {@link #dummyCheck} pays the same Argon2 cost as a real verification. */
    private final String dummyHash = encoder.encode("dummy-password-for-constant-time-comparison");

    @Override
    public String hash(String rawPassword) {
        return encoder.encode(rawPassword);
    }

    @Override
    public boolean matches(String rawPassword, String hash) {
        return encoder.matches(rawPassword, hash);
    }

    @Override
    public void dummyCheck(String rawPassword) {
        encoder.matches(rawPassword, dummyHash);
    }
}
