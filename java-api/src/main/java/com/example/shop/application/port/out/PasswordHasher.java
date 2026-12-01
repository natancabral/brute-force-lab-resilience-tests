package com.example.shop.application.port.out;

public interface PasswordHasher {
    String hash(String rawPassword);

    boolean matches(String rawPassword, String hash);

    /**
     * Performs a dummy hash comparison (same cost as a real one) so that the response time for a
     * login attempt against a non-existent user is indistinguishable from a real one. This defends
     * against user-enumeration via timing side-channels.
     */
    void dummyCheck(String rawPassword);
}
