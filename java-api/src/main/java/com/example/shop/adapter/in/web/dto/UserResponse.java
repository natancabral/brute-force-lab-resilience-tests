package com.example.shop.adapter.in.web.dto;

import com.example.shop.domain.User;

public record UserResponse(String id, String email, String role) {
    public static UserResponse from(User user) {
        return new UserResponse(user.getId(), user.getEmail(), user.getRole().name());
    }
}
