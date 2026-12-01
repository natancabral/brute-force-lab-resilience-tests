package com.example.shop.adapter.in.web.dto;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

/** Used for PUT (full replace) - requires the caller-known {@code version} for optimistic locking. */
public record ProductReplaceRequest(
        @NotBlank @Size(max = 64) String sku,
        @NotBlank @Size(min = 1, max = 120) String name,
        @Size(max = 2000) String description,
        @NotNull @Min(0) Long priceCents,
        @NotNull @Min(0) Integer stock,
        Boolean active,
        @NotNull @Min(0) Integer version) {
}
