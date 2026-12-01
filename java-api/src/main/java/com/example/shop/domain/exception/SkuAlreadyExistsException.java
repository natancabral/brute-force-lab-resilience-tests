package com.example.shop.domain.exception;

public class SkuAlreadyExistsException extends DomainException {
    public SkuAlreadyExistsException() {
        super("sku already exists");
    }
}
