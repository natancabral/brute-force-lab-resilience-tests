package com.example.shop.domain.exception;

public class InvalidCredentialsException extends DomainException {
    public InvalidCredentialsException() {
        super("invalid credentials");
    }
}
