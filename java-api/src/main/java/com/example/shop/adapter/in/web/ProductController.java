package com.example.shop.adapter.in.web;

import com.example.shop.adapter.in.web.dto.PageResponse;
import com.example.shop.adapter.in.web.dto.ProductPatchRequest;
import com.example.shop.adapter.in.web.dto.ProductRequest;
import com.example.shop.adapter.in.web.dto.ProductReplaceRequest;
import com.example.shop.adapter.in.web.dto.ProductResponse;
import com.example.shop.application.port.in.ProductUseCase;
import com.example.shop.domain.Product;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/products")
public class ProductController {

    private final ProductUseCase productUseCase;

    public ProductController(ProductUseCase productUseCase) {
        this.productUseCase = productUseCase;
    }

    @GetMapping
    public PageResponse<ProductResponse> list(@RequestParam(defaultValue = "0") int page,
                                                @RequestParam(defaultValue = "20") int size,
                                                @RequestParam(required = false) String q) {
        int safeSize = Math.min(Math.max(size, 1), 100);
        int safePage = Math.max(page, 0);
        ProductUseCase.Page result = productUseCase.list(q, safePage, safeSize);
        List<ProductResponse> items = result.items().stream().map(ProductResponse::from).toList();
        return new PageResponse<>(items, result.page(), result.size(), result.total());
    }

    @GetMapping("/{id}")
    public ProductResponse get(@PathVariable String id, HttpServletRequest httpRequest) {
        Product product = productUseCase.get(id, callerContext(httpRequest));
        return ProductResponse.from(product);
    }

    @PostMapping
    public ResponseEntity<ProductResponse> create(@Valid @RequestBody ProductRequest request,
                                                    HttpServletRequest httpRequest) {
        Product product = productUseCase.create(request.sku(), request.name(), request.description(),
                request.priceCents(), request.stock(), request.active() == null || request.active(),
                callerContext(httpRequest));
        return ResponseEntity.status(HttpStatus.CREATED).body(ProductResponse.from(product));
    }

    @PutMapping("/{id}")
    public ProductResponse replace(@PathVariable String id, @Valid @RequestBody ProductReplaceRequest request,
                                     HttpServletRequest httpRequest) {
        Product product = productUseCase.replace(id, request.sku(), request.name(), request.description(),
                request.priceCents(), request.stock(), request.active() == null || request.active(),
                request.version(), callerContext(httpRequest));
        return ProductResponse.from(product);
    }

    @PatchMapping("/{id}")
    public ProductResponse patch(@PathVariable String id, @Valid @RequestBody ProductPatchRequest request,
                                   HttpServletRequest httpRequest) {
        Product product = productUseCase.patch(id, request.name(), request.description(), request.priceCents(),
                request.stock(), request.active(), request.version(), callerContext(httpRequest));
        return ProductResponse.from(product);
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable String id, HttpServletRequest httpRequest) {
        productUseCase.delete(id, callerContext(httpRequest));
        return ResponseEntity.noContent().build();
    }

    private ProductUseCase.CallerContext callerContext(HttpServletRequest httpRequest) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String userId = auth.getName();
        boolean admin = auth.getAuthorities().stream().anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));
        return new ProductUseCase.CallerContext(userId, admin, httpRequest.getRemoteAddr());
    }
}
