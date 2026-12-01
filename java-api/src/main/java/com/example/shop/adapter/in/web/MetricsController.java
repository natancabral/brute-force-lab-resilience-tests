package com.example.shop.adapter.in.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Map;

/**
 * Exposed to loopback callers unconditionally, or to any caller presenting a valid ADMIN bearer
 * token - enforced here rather than in the security filter chain so loopback access does not
 * require authentication at all (matching the contract: "loopback ou ADMIN").
 */
@RestController
public class MetricsController {

    private final MetricsRegistry metrics;

    public MetricsController(MetricsRegistry metrics) {
        this.metrics = metrics;
    }

    @GetMapping("/metrics")
    public ResponseEntity<?> metrics(HttpServletRequest request) {
        if (!isLoopback(request) && !isAdmin()) {
            ProblemDetail pd = ProblemDetail.forStatus(HttpStatus.FORBIDDEN);
            pd.setTitle("Forbidden");
            pd.setDetail("metrics is restricted to loopback callers or ADMIN role");
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(pd);
        }
        return ResponseEntity.ok(Map.of(
                "totalRequests", metrics.totalRequests.get(),
                "rateLimited429", metrics.rateLimited429.get(),
                "unauthorized401", metrics.unauthorized401.get(),
                "accountLocked423", metrics.accountLocked423.get(),
                "forbidden403", metrics.forbidden403.get(),
                "ipBanned", metrics.ipBanned.get()));
    }

    private boolean isAdmin() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth != null && auth.getAuthorities().stream().anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));
    }

    private boolean isLoopback(HttpServletRequest request) {
        String remote = request.getRemoteAddr();
        if ("127.0.0.1".equals(remote) || "0:0:0:0:0:0:0:1".equals(remote) || "::1".equals(remote)) {
            return true;
        }
        try {
            return InetAddress.getByName(remote).isLoopbackAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }
}
