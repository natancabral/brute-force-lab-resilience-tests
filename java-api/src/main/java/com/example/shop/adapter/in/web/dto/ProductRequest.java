package com.example.shop.adapter.in.web.dto;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/** Used for POST (create) - no version field, since a new product always starts at version 0. */
public record ProductRequest(
        @NotBlank @Size(max = 64) String sku,
        @NotBlank @Size(min = 1, max = 120) String name,
        @Size(max = 2000) String description,
        @NotNull @Min(0) Long priceCents,
        @NotNull @Min(0) Integer stock,
        Boolean active) {
}
