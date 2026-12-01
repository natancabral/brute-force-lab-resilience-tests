package com.example.shop.domain.exception;

public class InvalidRefreshTokenException extends DomainException {
    public InvalidRefreshTokenException() {
        super("invalid refresh token");
    }
}
