package com.example.shop.application.port.out;

public interface RateLimiterPort {

    record Result(boolean allowed, long retryAfterSeconds) {
        public static Result allow() {
            return new Result(true, 0);
        }

        public static Result deny(long retryAfterSeconds) {
            return new Result(false, retryAfterSeconds);
        }
    }

    /**
     * Attempts to consume one token from the bucket identified by {@code key}, which allows
     * {@code limit} operations per {@code windowSeconds}.
     */
    Result tryConsume(String key, int limit, int windowSeconds);

    /** Records a rate-limit violation for the given IP; used to drive the IP-ban escalation. */
    void recordViolation(String ip);

    boolean isBanned(String ip);

    long banRetryAfterSeconds(String ip);
}
