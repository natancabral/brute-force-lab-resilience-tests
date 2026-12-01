package com.example.shop.adapter.in.web.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record RegisterRequest(
        @NotBlank @Email @Size(max = 254) String email,
        // Shared policy (docs-and-reports/CONTRACT.md): 12 to 128 characters, no composition rules.
        @NotBlank @Size(min = 12, max = 128) String password) {
}
