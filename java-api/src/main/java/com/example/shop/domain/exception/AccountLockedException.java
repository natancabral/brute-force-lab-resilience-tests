package com.example.shop.domain.exception;

public class AccountLockedException extends DomainException {
    private final long retryAfterSeconds;

    public AccountLockedException(long retryAfterSeconds) {
        super("account locked");
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public long getRetryAfterSeconds() {
        return retryAfterSeconds;
    }
}
