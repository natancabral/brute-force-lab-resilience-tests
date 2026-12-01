package com.example.shop.adapter.in.web;

import com.example.shop.domain.exception.AccountLockedException;
import com.example.shop.domain.exception.EmailAlreadyExistsException;
import com.example.shop.domain.exception.ForbiddenException;
import com.example.shop.domain.exception.InvalidCredentialsException;
import com.example.shop.domain.exception.InvalidRefreshTokenException;
import com.example.shop.domain.exception.NotFoundException;
import com.example.shop.domain.exception.OptimisticLockException;
import com.example.shop.domain.exception.RateLimitedException;
import com.example.shop.domain.exception.SkuAlreadyExistsException;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;

/**
 * Translates every exception into an RFC 7807 {@code application/problem+json} body. Never
 * exposes a stack trace, SQL, or other internal detail in {@code detail}.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    private final MetricsRegistry metrics;

    public GlobalExceptionHandler(MetricsRegistry metrics) {
        this.metrics = metrics;
    }

    @ExceptionHandler(EmailAlreadyExistsException.class)
    public ResponseEntity<ProblemDetail> conflict(RuntimeException e, HttpServletRequest req) {
        // Generic on purpose: must not confirm the email exists (anti-enumeration, docs-and-reports/CONTRACT.md).
        return problem(HttpStatus.CONFLICT, "Conflict", "registration could not be completed", req);
    }

    @ExceptionHandler(SkuAlreadyExistsException.class)
    public ResponseEntity<ProblemDetail> skuConflict(RuntimeException e, HttpServletRequest req) {
        return problem(HttpStatus.CONFLICT, "Conflict", "sku already in use", req);
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    public ResponseEntity<ProblemDetail> invalidCredentials(RuntimeException e, HttpServletRequest req) {
        metrics.unauthorized401.incrementAndGet();
        return problem(HttpStatus.UNAUTHORIZED, "Unauthorized", "invalid credentials", req);
    }

    @ExceptionHandler(InvalidRefreshTokenException.class)
    public ResponseEntity<ProblemDetail> invalidRefresh(RuntimeException e, HttpServletRequest req) {
        metrics.unauthorized401.incrementAndGet();
        return problem(HttpStatus.UNAUTHORIZED, "Unauthorized", "invalid refresh token", req);
    }

    @ExceptionHandler(AccountLockedException.class)
    public ResponseEntity<ProblemDetail> locked(AccountLockedException e, HttpServletRequest req) {
        metrics.accountLocked423.incrementAndGet();
        ProblemDetail pd = buildProblem(HttpStatus.LOCKED, "Locked",
                "account temporarily locked due to repeated failed logins", req);
        return ResponseEntity.status(HttpStatus.LOCKED)
                .header("Retry-After", String.valueOf(e.getRetryAfterSeconds()))
                .body(pd);
    }

    @ExceptionHandler(RateLimitedException.class)
    public ResponseEntity<ProblemDetail> rateLimited(RateLimitedException e, HttpServletRequest req) {
        metrics.rateLimited429.incrementAndGet();
        ProblemDetail pd = buildProblem(HttpStatus.TOO_MANY_REQUESTS, "Too Many Requests",
                "rate limit exceeded", req);
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header("Retry-After", String.valueOf(e.getRetryAfterSeconds()))
                .body(pd);
    }

    @ExceptionHandler(NotFoundException.class)
    public ResponseEntity<ProblemDetail> notFound(NotFoundException e, HttpServletRequest req) {
        return problem(HttpStatus.NOT_FOUND, "Not Found", e.getMessage(), req);
    }

    /**
     * Thrown by Spring's static resource resolver (e.g. an unmapped path under /swagger-ui/
     * such as "/swagger-ui/" itself, which has no index resource registered there - the correct
     * entry point is /swagger-ui.html). This is a client-side "wrong URL", not a server fault,
     * so it must map to 404, not to the generic 500 fallback below.
     */
    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<ProblemDetail> noStaticResource(NoResourceFoundException e, HttpServletRequest req) {
        return problem(HttpStatus.NOT_FOUND, "Not Found", "no resource at this path", req);
    }

    @ExceptionHandler({ForbiddenException.class, AccessDeniedException.class})
    public ResponseEntity<ProblemDetail> forbidden(RuntimeException e, HttpServletRequest req) {
        metrics.forbidden403.incrementAndGet();
        return problem(HttpStatus.FORBIDDEN, "Forbidden", "insufficient permissions", req);
    }

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ProblemDetail> unauthenticated(AuthenticationException e, HttpServletRequest req) {
        metrics.unauthorized401.incrementAndGet();
        return problem(HttpStatus.UNAUTHORIZED, "Unauthorized", "authentication required", req);
    }

    @ExceptionHandler(OptimisticLockException.class)
    public ResponseEntity<ProblemDetail> conflictVersion(OptimisticLockException e, HttpServletRequest req) {
        return problem(HttpStatus.CONFLICT, "Conflict", e.getMessage(), req);
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ProblemDetail> validation(MethodArgumentNotValidException e, HttpServletRequest req) {
        return problem(HttpStatus.BAD_REQUEST, "Bad Request", "validation failed", req);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ProblemDetail> badRequest(IllegalArgumentException e, HttpServletRequest req) {
        return problem(HttpStatus.BAD_REQUEST, "Bad Request", "invalid request", req);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ProblemDetail> fallback(Exception e, HttpServletRequest req) {
        log.error("Unhandled exception on {} {}", req.getMethod(), req.getRequestURI(), e);
        return problem(HttpStatus.INTERNAL_SERVER_ERROR, "Internal Server Error",
                "an unexpected error occurred", req);
    }

    private ResponseEntity<ProblemDetail> problem(HttpStatus status, String title, String detail,
                                                     HttpServletRequest req) {
        return ResponseEntity.status(status).body(buildProblem(status, title, detail, req));
    }

    private ProblemDetail buildProblem(HttpStatus status, String title, String detail, HttpServletRequest req) {
        ProblemDetail pd = ProblemDetail.forStatus(status);
        pd.setTitle(title);
        pd.setDetail(detail);
        pd.setInstance(java.net.URI.create(req.getRequestURI()));
        return pd;
    }
}
