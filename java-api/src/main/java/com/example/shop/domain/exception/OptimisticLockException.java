package com.example.shop.domain.exception;

public class OptimisticLockException extends DomainException {
    public OptimisticLockException() {
        super("resource was modified concurrently");
    }
}
