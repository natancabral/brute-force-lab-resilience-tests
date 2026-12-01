package com.example.shop.application.port.out;

import com.example.shop.domain.User;

import java.util.Optional;

public interface UserRepository {
    Optional<User> findById(String id);

    Optional<User> findByEmailNorm(String emailNorm);

    boolean existsByEmailNorm(String emailNorm);

    User insert(User user);

    void update(User user);
}
