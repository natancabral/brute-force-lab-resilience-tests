package com.example.shop.adapter.in.web.dto;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record ProductPatchRequest(
        @Size(min = 1, max = 120) String name,
        @Size(max = 2000) String description,
        @Min(0) Long priceCents,
        @Min(0) Integer stock,
        Boolean active,
        @NotNull @Min(0) Integer version) {
}
