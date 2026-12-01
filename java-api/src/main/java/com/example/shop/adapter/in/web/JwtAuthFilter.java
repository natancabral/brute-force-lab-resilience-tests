package com.example.shop.adapter.in.web;

import com.example.shop.application.port.out.JtiDenylistRepository;
import com.example.shop.application.port.out.TokenIssuer;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * Parses an {@code Authorization: Bearer <token>} header, if present, validates it (signature,
 * algorithm, issuer, audience, expiry) and checks the jti denylist (tokens revoked by logout).
 * On success, populates the SecurityContext; on any failure it simply leaves the request
 * unauthenticated (protected endpoints then get a 401 from the entry point; public endpoints
 * such as /metrics can still inspect an optional, successfully-parsed authentication).
 */
@Component
public class JwtAuthFilter extends OncePerRequestFilter {

    private final TokenIssuer tokenIssuer;
    private final JtiDenylistRepository jtiDenylistRepository;

    public JwtAuthFilter(TokenIssuer tokenIssuer, JtiDenylistRepository jtiDenylistRepository) {
        this.tokenIssuer = tokenIssuer;
        this.jtiDenylistRepository = jtiDenylistRepository;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            String token = header.substring(7);
            try {
                TokenIssuer.DecodedAccessToken decoded = tokenIssuer.parseAndValidate(token);
                if (!jtiDenylistRepository.isDenied(decoded.jti())) {
                    List<GrantedAuthority> authorities = List.of(
                            new SimpleGrantedAuthority("ROLE_" + decoded.role().name()));
                    var authentication = new UsernamePasswordAuthenticationToken(decoded.userId(), null, authorities);
                    SecurityContextHolder.getContext().setAuthentication(authentication);
                }
            } catch (RuntimeException e) {
                // Invalid/expired/malformed token: leave unauthenticated.
                SecurityContextHolder.clearContext();
            }
        }
        chain.doFilter(request, response);
    }
}
