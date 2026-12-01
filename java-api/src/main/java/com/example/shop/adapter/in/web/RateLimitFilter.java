package com.example.shop.adapter.in.web;

import com.example.shop.application.port.out.ClockPort;
import com.example.shop.application.port.out.DomainEventPublisherPort;
import com.example.shop.application.port.out.RateLimiterPort;
import com.example.shop.config.AppProperties;
import com.example.shop.domain.event.IpBanned;
import com.example.shop.domain.event.RateLimited;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Map;

/**
 * Token-bucket rate limiting per IP (global + sensitive routes) and per authenticated user
 * (products routes). Runs after {@link JwtAuthFilter} so it can key product-route buckets by
 * user id when a token was presented. Repeated violations from the same IP escalate to a
 * temporary IP ban (429 for the whole ban duration) - see {@link RateLimiterPort}.
 */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private final RateLimiterPort rateLimiter;
    private final AppProperties props;
    private final DomainEventPublisherPort events;
    private final ClockPort clock;
    private final MetricsRegistry metrics;
    private final ObjectMapper objectMapper;

    public RateLimitFilter(RateLimiterPort rateLimiter, AppProperties props, DomainEventPublisherPort events,
                            ClockPort clock, MetricsRegistry metrics, ObjectMapper objectMapper) {
        this.rateLimiter = rateLimiter;
        this.props = props;
        this.events = events;
        this.clock = clock;
        this.metrics = metrics;
        this.objectMapper = objectMapper;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        metrics.totalRequests.incrementAndGet();
        String ip = request.getRemoteAddr();
        String path = request.getRequestURI();
        String method = request.getMethod();

        // /health, /ready and /metrics are never subject to rate limiting or IP bans: per the
        // shared contract they must stay reachable (e.g. for orchestration/liveness probes and
        // for resilience testing to confirm the service hasn't gone down) even while an abusive
        // IP is being throttled or banned for every other route.
        if (isExempt(path)) {
            chain.doFilter(request, response);
            return;
        }

        if (rateLimiter.isBanned(ip)) {
            deny(response, rateLimiter.banRetryAfterSeconds(ip), "ip temporarily banned", request.getRequestURI());
            return;
        }

        RateLimiterPort.Result result = checkRoute(method, path, ip, request);
        if (result != null && !result.allowed()) {
            rateLimiter.recordViolation(ip);
            events.publish(new RateLimited(ip, path, clock.now()));
            metrics.rateLimited429.incrementAndGet();
            if (rateLimiter.isBanned(ip)) {
                events.publish(new IpBanned(ip, props.getRateLimit().getBanDurationSeconds(), clock.now()));
                metrics.ipBanned.incrementAndGet();
            }
            deny(response, result.retryAfterSeconds(), "rate limit exceeded", request.getRequestURI());
            return;
        }

        chain.doFilter(request, response);
    }

    private boolean isExempt(String path) {
        return "/health".equals(path) || "/ready".equals(path) || "/metrics".equals(path)
                || "/swagger-ui.html".equals(path) || path.startsWith("/swagger-ui/")
                || path.startsWith("/v3/api-docs");
    }

    private RateLimiterPort.Result checkRoute(String method, String path, String ip, HttpServletRequest request) {
        int window = props.getRateLimit().getWindowSeconds();

        if (path.equals("/api/v1/auth/register") && "POST".equals(method)) {
            return rateLimiter.tryConsume("register:" + ip, props.getRateLimit().getRegisterPerMin(), window);
        }
        if (path.equals("/api/v1/auth/login") && "POST".equals(method)) {
            // Per-IP ceiling across all emails; the per IP+email bucket from the contract is
            // applied in AuthController once the body has been parsed.
            return rateLimiter.tryConsume("login:" + ip, props.getRateLimit().getLoginIpPerMin(), window);
        }
        if (path.equals("/api/v1/auth/refresh") && "POST".equals(method)) {
            return rateLimiter.tryConsume("refresh:" + ip, props.getRateLimit().getRefreshPerMin(), window);
        }
        if (path.startsWith("/api/v1/products")) {
            String principal = currentPrincipalOr(ip);
            boolean read = "GET".equals(method);
            int limit = read ? props.getRateLimit().getProductsReadPerMin() : props.getRateLimit().getProductsWritePerMin();
            return rateLimiter.tryConsume("products:" + (read ? "r" : "w") + ":" + principal, limit, window);
        }
        // Global per-IP budget for everything else.
        return rateLimiter.tryConsume("global:" + ip, props.getRateLimit().getGlobalPerSec() * window, window);
    }

    private String currentPrincipalOr(String fallbackIp) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth != null ? auth.getName() : fallbackIp;
    }

    private void deny(HttpServletResponse response, long retryAfterSeconds, String detail, String instance)
            throws IOException {
        response.setStatus(429);
        response.setHeader("Retry-After", String.valueOf(retryAfterSeconds));
        response.setContentType("application/problem+json");
        response.getWriter().write(objectMapper.writeValueAsString(Map.of(
                "type", "about:blank",
                "title", "Too Many Requests",
                "status", 429,
                "detail", detail,
                "instance", instance)));
    }
}
