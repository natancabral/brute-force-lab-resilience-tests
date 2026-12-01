package com.example.shop.application.port.out;

import java.time.Instant;

public interface JtiDenylistRepository {
    void deny(String jti, Instant expiresAt);

    boolean isDenied(String jti);
}
