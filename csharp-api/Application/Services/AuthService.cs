using System.Security.Cryptography;
using System.Text;
using ShopApi.Application.Ports.In;
using ShopApi.Application.Ports.Out;
using ShopApi.Config;
using ShopApi.Domain;
using ShopApi.Domain.Events;
using ShopApi.Domain.Exceptions;

namespace ShopApi.Application.Services;

public class AuthService : IAuthUseCase
{
    private readonly IUserRepository _users;
    private readonly ITokenRepository _tokens;
    private readonly IJtiDenylistRepository _jtiDenylist;
    private readonly IPasswordHasher _hasher;
    private readonly ITokenIssuer _tokenIssuer;
    private readonly IEventPublisher _events;
    private readonly IClock _clock;
    private readonly AppOptions _options;

    public AuthService(IUserRepository users, ITokenRepository tokens, IJtiDenylistRepository jtiDenylist,
        IPasswordHasher hasher, ITokenIssuer tokenIssuer, IEventPublisher events, IClock clock, AppOptions options)
    {
        _users = users;
        _tokens = tokens;
        _jtiDenylist = jtiDenylist;
        _hasher = hasher;
        _tokenIssuer = tokenIssuer;
        _events = events;
        _clock = clock;
        _options = options;
    }

    public async Task<User> RegisterAsync(string email, string rawPassword, string? ip)
    {
        var hash = _hasher.Hash(rawPassword);
        var emailNorm = email.ToLowerInvariant();
        if (await _users.ExistsByEmailNormAsync(emailNorm))
            throw new EmailAlreadyExistsException();

        var user = User.NewUser(Guid.NewGuid().ToString(), email, hash, Role.USER, _clock.Now());
        await _users.InsertAsync(user);
        _events.Publish(new UserRegistered(user.Id, user.Email, ip, _clock.Now()));
        return user;
    }

    public async Task<TokenPair> LoginAsync(string email, string rawPassword, string? ip)
    {
        var emailNorm = email.ToLowerInvariant();
        var now = _clock.Now();
        var user = await _users.FindByEmailNormAsync(emailNorm);

        if (user is null)
        {
            _hasher.DummyCheck(rawPassword);
            _events.Publish(new LoginFailed(email, ip, 0, now));
            throw new InvalidCredentialsException();
        }

        if (user.IsLocked(now))
        {
            _hasher.DummyCheck(rawPassword);
            throw new AccountLockedException(user.LockRemainingSeconds(now));
        }

        var matches = _hasher.Matches(rawPassword, user.PasswordHash);
        if (!matches)
        {
            var failed = await _users.IncrementFailedAttemptsAsync(user.Id);
            user.ApplyFailureCount(failed, now, _options.Lockout.Threshold, _options.Lockout.InitialSeconds, _options.Lockout.MaxSeconds);
            if (user.LockedUntil is { } lockedUntil)
                await _users.SetLockedUntilAsync(user.Id, lockedUntil);
            _events.Publish(new LoginFailed(email, ip, user.FailedAttempts, now));
            if (user.IsLocked(now))
            {
                _events.Publish(new AccountLocked(email, ip, user.LockRemainingSeconds(now), now));
                throw new AccountLockedException(user.LockRemainingSeconds(now));
            }
            throw new InvalidCredentialsException();
        }

        user.ResetFailures();
        await _users.UpdateAsync(user);
        _events.Publish(new LoginSucceeded(user.Id, user.Email, ip, now));

        return await IssueTokenPairAsync(user, Guid.NewGuid().ToString(), now);
    }

    public async Task<TokenPair> RefreshAsync(string rawRefreshToken, string? ip)
    {
        var now = _clock.Now();
        var hash = Sha256Base64Url(rawRefreshToken);
        var existing = await _tokens.FindByTokenHashAsync(hash) ?? throw new InvalidRefreshTokenException();

        if (existing.IsRevoked())
        {
            _events.Publish(new TokenReuseDetected(existing.UserId, existing.FamilyId, ip, now));
            await _tokens.RevokeFamilyAsync(existing.FamilyId, now);
            throw new InvalidRefreshTokenException();
        }
        if (existing.IsExpired(now))
            throw new InvalidRefreshTokenException();

        var user = await _users.FindByIdAsync(existing.UserId) ?? throw new InvalidRefreshTokenException();

        // Rotate: claim the old token with a conditional revoke first. If a concurrent
        // request already rotated it, this one lost the race and is treated as reuse.
        var newId = Guid.NewGuid().ToString();
        if (!await _tokens.TryMarkRotatedAsync(existing.Id, newId, now))
        {
            _events.Publish(new TokenReuseDetected(existing.UserId, existing.FamilyId, ip, now));
            await _tokens.RevokeFamilyAsync(existing.FamilyId, now);
            throw new InvalidRefreshTokenException();
        }

        var newRaw = GenerateOpaqueToken();
        var newHash = Sha256Base64Url(newRaw);
        var newToken = new RefreshToken
        {
            Id = newId,
            UserId = user.Id,
            TokenHash = newHash,
            FamilyId = existing.FamilyId,
            ExpiresAt = now.AddDays(_options.Jwt.RefreshTtlDays),
            CreatedAt = now
        };
        await _tokens.InsertAsync(newToken);

        var access = _tokenIssuer.IssueAccessToken(user.Id, user.Role);
        return new TokenPair(access.Token, newRaw, (long)(access.ExpiresAt - now).TotalSeconds);
    }

    public async Task LogoutAsync(string accessToken, string? ip)
    {
        var decoded = _tokenIssuer.ParseAndValidate(accessToken);
        await _jtiDenylist.DenyAsync(decoded.Jti, decoded.ExpiresAt);
        await _tokens.RevokeAllForUserAsync(decoded.UserId, _clock.Now());
    }

    private async Task<TokenPair> IssueTokenPairAsync(User user, string familyId, DateTimeOffset now)
    {
        var access = _tokenIssuer.IssueAccessToken(user.Id, user.Role);
        var rawRefresh = GenerateOpaqueToken();
        var hash = Sha256Base64Url(rawRefresh);
        var refreshToken = new RefreshToken
        {
            Id = Guid.NewGuid().ToString(),
            UserId = user.Id,
            TokenHash = hash,
            FamilyId = familyId,
            ExpiresAt = now.AddDays(_options.Jwt.RefreshTtlDays),
            CreatedAt = now
        };
        await _tokens.InsertAsync(refreshToken);
        return new TokenPair(access.Token, rawRefresh, (long)(access.ExpiresAt - now).TotalSeconds);
    }

    private static string GenerateOpaqueToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32); // 256 bits
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static string Sha256Base64Url(string value)
    {
        var hashed = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToBase64String(hashed).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
