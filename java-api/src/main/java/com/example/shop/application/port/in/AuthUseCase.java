package com.example.shop.application.port.in;

import com.example.shop.domain.User;

public interface AuthUseCase {

    record TokenPair(String accessToken, String refreshToken, long expiresIn) {}

    User register(String email, String rawPassword, String ip);

    TokenPair login(String email, String rawPassword, String ip);

    TokenPair refresh(String rawRefreshToken, String ip);

    void logout(String accessToken, String ip);
}
