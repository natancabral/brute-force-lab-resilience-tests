package com.example.shop.application.service;

import com.example.shop.application.port.in.AuthUseCase;
import com.example.shop.application.port.out.ClockPort;
import com.example.shop.application.port.out.DomainEventPublisherPort;
import com.example.shop.application.port.out.JtiDenylistRepository;
import com.example.shop.application.port.out.PasswordHasher;
import com.example.shop.application.port.out.RefreshTokenRepository;
import com.example.shop.application.port.out.TokenIssuer;
import com.example.shop.application.port.out.UserRepository;
import com.example.shop.config.AppProperties;
import com.example.shop.domain.RefreshToken;
import com.example.shop.domain.Role;
import com.example.shop.domain.User;
import com.example.shop.domain.event.AccountLocked;
import com.example.shop.domain.event.LoginFailed;
import com.example.shop.domain.event.LoginSucceeded;
import com.example.shop.domain.event.TokenReuseDetected;
import com.example.shop.domain.event.UserRegistered;
import com.example.shop.domain.exception.AccountLockedException;
import com.example.shop.domain.exception.InvalidCredentialsException;
import com.example.shop.domain.exception.InvalidRefreshTokenException;
import com.example.shop.domain.exception.DomainException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

@Service
public class AuthService implements AuthUseCase {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JtiDenylistRepository jtiDenylistRepository;
    private final PasswordHasher passwordHasher;
    private final TokenIssuer tokenIssuer;
    private final DomainEventPublisherPort events;
    private final ClockPort clock;
    private final AppProperties props;
    private final SecureRandom secureRandom = new SecureRandom();

    public AuthService(UserRepository userRepository, RefreshTokenRepository refreshTokenRepository,
                        JtiDenylistRepository jtiDenylistRepository, PasswordHasher passwordHasher,
                        TokenIssuer tokenIssuer, DomainEventPublisherPort events, ClockPort clock,
                        AppProperties props) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.jtiDenylistRepository = jtiDenylistRepository;
        this.passwordHasher = passwordHasher;
        this.tokenIssuer = tokenIssuer;
        this.events = events;
        this.clock = clock;
        this.props = props;
    }

    @Override
    @Transactional(noRollbackFor = DomainException.class)
    public User register(String email, String rawPassword, String ip) {
        String hash = passwordHasher.hash(rawPassword);
        String emailNorm = email.toLowerCase();
        if (userRepository.existsByEmailNorm(emailNorm)) {
            throw new com.example.shop.domain.exception.EmailAlreadyExistsException();
        }
        User user = User.newUser(UUID.randomUUID().toString(), email, hash, Role.USER, clock.now());
        userRepository.insert(user);
        events.publish(new UserRegistered(user.getId(), user.getEmail(), ip, clock.now()));
        return user;
    }

    @Override
    @Transactional(noRollbackFor = DomainException.class)
    public TokenPair login(String email, String rawPassword, String ip) {
        String emailNorm = email.toLowerCase();
        Instant now = clock.now();
        var userOpt = userRepository.findByEmailNorm(emailNorm);

        if (userOpt.isEmpty()) {
            passwordHasher.dummyCheck(rawPassword);
            events.publish(new LoginFailed(email, ip, 0, now));
            throw new InvalidCredentialsException();
        }

        User user = userOpt.get();

        if (user.isLocked(now)) {
            passwordHasher.dummyCheck(rawPassword);
            throw new AccountLockedException(user.lockRemainingSeconds(now));
        }

        boolean matches = passwordHasher.matches(rawPassword, user.getPasswordHash());
        if (!matches) {
            user.registerFailure(now, props.getLockout().getThreshold(), props.getLockout().getInitialSeconds(),
                    props.getLockout().getMaxSeconds());
            userRepository.update(user);
            events.publish(new LoginFailed(email, ip, user.getFailedAttempts(), now));
            if (user.isLocked(now)) {
                events.publish(new AccountLocked(email, ip, user.lockRemainingSeconds(now), now));
                throw new AccountLockedException(user.lockRemainingSeconds(now));
            }
            throw new InvalidCredentialsException();
        }

        user.resetFailures();
        userRepository.update(user);
        events.publish(new LoginSucceeded(user.getId(), user.getEmail(), ip, now));

        return issueTokenPair(user, UUID.randomUUID().toString(), now);
    }

    @Override
    @Transactional(noRollbackFor = DomainException.class)
    public TokenPair refresh(String rawRefreshToken, String ip) {
        Instant now = clock.now();
        String hash = sha256Base64Url(rawRefreshToken);
        RefreshToken existing = refreshTokenRepository.findByTokenHash(hash)
                .orElseThrow(InvalidRefreshTokenException::new);

        if (existing.isRevoked()) {
            // Reuse of an already-rotated/revoked token: revoke the whole family.
            events.publish(new TokenReuseDetected(existing.getUserId(), existing.getFamilyId(), ip, now));
            refreshTokenRepository.revokeFamily(existing.getFamilyId(), now);
            throw new InvalidRefreshTokenException();
        }
        if (existing.isExpired(now)) {
            throw new InvalidRefreshTokenException();
        }

        User user = userRepository.findById(existing.getUserId()).orElseThrow(InvalidRefreshTokenException::new);

        // Rotate: claim the old token with a conditional revoke first. If a concurrent request
        // already rotated it, this one lost the race and is treated exactly like reuse.
        String newId = UUID.randomUUID().toString();
        if (!refreshTokenRepository.tryMarkRotated(existing.getId(), newId, now)) {
            events.publish(new TokenReuseDetected(existing.getUserId(), existing.getFamilyId(), ip, now));
            refreshTokenRepository.revokeFamily(existing.getFamilyId(), now);
            throw new InvalidRefreshTokenException();
        }

        String newRawToken = generateOpaqueToken();
        String newHash = sha256Base64Url(newRawToken);
        RefreshToken newToken = new RefreshToken(newId, user.getId(), newHash, existing.getFamilyId(),
                now.plus(Duration.ofDays(props.getJwt().getRefreshTtlDays())), null, null, now);
        refreshTokenRepository.insert(newToken);

        TokenIssuer.IssuedAccessToken access = tokenIssuer.issueAccessToken(user.getId(), user.getRole());
        return new TokenPair(access.token(), newRawToken,
                Duration.between(now, access.expiresAt()).getSeconds());
    }

    @Override
    @Transactional(noRollbackFor = DomainException.class)
    public void logout(String accessToken, String ip) {
        TokenIssuer.DecodedAccessToken decoded = tokenIssuer.parseAndValidate(accessToken);
        jtiDenylistRepository.deny(decoded.jti(), decoded.expiresAt());
        refreshTokenRepository.revokeAllForUser(decoded.userId(), clock.now());
    }

    private TokenPair issueTokenPair(User user, String familyId, Instant now) {
        TokenIssuer.IssuedAccessToken access = tokenIssuer.issueAccessToken(user.getId(), user.getRole());

        String rawRefresh = generateOpaqueToken();
        String hash = sha256Base64Url(rawRefresh);
        RefreshToken refreshToken = new RefreshToken(UUID.randomUUID().toString(), user.getId(), hash, familyId,
                now.plus(Duration.ofDays(props.getJwt().getRefreshTtlDays())), null, null, now);
        refreshTokenRepository.insert(refreshToken);

        return new TokenPair(access.token(), rawRefresh, Duration.between(now, access.expiresAt()).getSeconds());
    }

    private String generateOpaqueToken() {
        byte[] bytes = new byte[32]; // 256 bits
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String sha256Base64Url(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hashed);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
