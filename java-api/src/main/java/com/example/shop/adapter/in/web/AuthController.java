package com.example.shop.adapter.in.web;

import com.example.shop.adapter.in.web.dto.LoginRequest;
import com.example.shop.adapter.in.web.dto.RefreshRequest;
import com.example.shop.adapter.in.web.dto.RegisterRequest;
import com.example.shop.adapter.in.web.dto.TokenResponse;
import com.example.shop.adapter.in.web.dto.UserResponse;
import com.example.shop.application.port.in.AuthUseCase;
import com.example.shop.application.port.out.ClockPort;
import com.example.shop.application.port.out.DomainEventPublisherPort;
import com.example.shop.application.port.out.RateLimiterPort;
import com.example.shop.config.AppProperties;
import com.example.shop.domain.User;
import com.example.shop.domain.event.RateLimited;
import com.example.shop.domain.exception.RateLimitedException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final AuthUseCase authUseCase;
    private final RateLimiterPort rateLimiter;
    private final AppProperties props;
    private final DomainEventPublisherPort events;
    private final ClockPort clock;

    public AuthController(AuthUseCase authUseCase, RateLimiterPort rateLimiter, AppProperties props,
                          DomainEventPublisherPort events, ClockPort clock) {
        this.authUseCase = authUseCase;
        this.rateLimiter = rateLimiter;
        this.props = props;
        this.events = events;
        this.clock = clock;
    }

    @PostMapping("/register")
    public ResponseEntity<UserResponse> register(@Valid @RequestBody RegisterRequest request,
                                                   HttpServletRequest httpRequest) {
        User user = authUseCase.register(request.email(), request.password(), clientIp(httpRequest));
        return ResponseEntity.status(HttpStatus.CREATED).body(UserResponse.from(user));
    }

    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest request,
                                                 HttpServletRequest httpRequest) {
        String ip = clientIp(httpRequest);
        enforceLoginPerIpAndEmail(ip, request.email(), httpRequest.getRequestURI());
        AuthUseCase.TokenPair pair = authUseCase.login(request.email(), request.password(), ip);
        return ResponseEntity.ok(new TokenResponse(pair.accessToken(), pair.refreshToken(), pair.expiresIn()));
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refresh(@Valid @RequestBody RefreshRequest request,
                                                   HttpServletRequest httpRequest) {
        AuthUseCase.TokenPair pair = authUseCase.refresh(request.refreshToken(), clientIp(httpRequest));
        return ResponseEntity.ok(new TokenResponse(pair.accessToken(), pair.refreshToken(), pair.expiresIn()));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@RequestHeader("Authorization") String authorizationHeader,
                                         HttpServletRequest httpRequest) {
        String token = authorizationHeader.startsWith("Bearer ") ? authorizationHeader.substring(7) : authorizationHeader;
        authUseCase.logout(token, clientIp(httpRequest));
        return ResponseEntity.noContent().build();
    }

    /** Contract's "5/min por IP+email" bucket; the per-IP ceiling runs earlier in RateLimitFilter. */
    private void enforceLoginPerIpAndEmail(String ip, String email, String path) {
        String key = "login:" + ip + ":" + email.trim().toLowerCase();
        RateLimiterPort.Result result = rateLimiter.tryConsume(key, props.getRateLimit().getLoginPerMin(),
                props.getRateLimit().getWindowSeconds());
        if (!result.allowed()) {
            rateLimiter.recordViolation(ip);
            events.publish(new RateLimited(ip, path, clock.now()));
            throw new RateLimitedException(result.retryAfterSeconds());
        }
    }

    private String clientIp(HttpServletRequest request) {
        return request.getRemoteAddr();
    }
}
