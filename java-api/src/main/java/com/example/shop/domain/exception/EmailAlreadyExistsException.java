package com.example.shop.domain.exception;

public class EmailAlreadyExistsException extends DomainException {
    public EmailAlreadyExistsException() {
        super("registration could not be completed");
    }
}
