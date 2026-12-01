package com.example.shop.adapter.in.web;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * Applies the security headers required on every response, and strips the {@code Server} header
 * (Tomcat does not send {@code X-Powered-By}; {@code Server} is removed here as a precaution
 * since some environments/proxies re-add it).
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SecurityHeadersFilter implements Filter {

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest request = (HttpServletRequest) req;
        HttpServletResponse response = (HttpServletResponse) res;

        String path = request.getRequestURI();
        boolean isSwaggerUi = "/swagger-ui.html".equals(path) || path.startsWith("/swagger-ui/")
                || path.startsWith("/v3/api-docs");

        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        // The API itself serves no HTML/JS, so every other response keeps the strictest CSP
        // ("default-src 'none'"). Swagger UI is an actual browser page that needs to load its
        // own same-origin CSS/JS (served by springdoc from the swagger-ui webjar) plus the small
        // inline bootstrap script springdoc's index.html ships, so it gets a relaxed, still
        // same-origin-only policy instead of being exempted from CSP entirely.
        response.setHeader("Content-Security-Policy", isSwaggerUi
                ? "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:"
                : "default-src 'none'");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        response.setHeader("Server", "");

        if (path.startsWith("/api/v1/auth")) {
            response.setHeader("Cache-Control", "no-store");
        }

        chain.doFilter(req, res);
    }
}
