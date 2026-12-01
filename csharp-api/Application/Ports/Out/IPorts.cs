using ShopApi.Domain;
using ShopApi.Domain.Events;

namespace ShopApi.Application.Ports.Out;

public interface IUserRepository
{
    Task InsertAsync(User user);
    Task UpdateAsync(User user);
    Task<User?> FindByIdAsync(string id);
    Task<User?> FindByEmailNormAsync(string emailNorm);
    Task<bool> ExistsByEmailNormAsync(string emailNorm);
    /// <summary>Adds one failure in a single conditional write and returns the new count, so parallel wrong-password attempts can't lose increments.</summary>
    Task<int> IncrementFailedAttemptsAsync(string id);
    /// <summary>Writes only the lock deadline, leaving the atomically-maintained counter untouched.</summary>
    Task SetLockedUntilAsync(string id, DateTimeOffset until);
}

public interface IProductRepository
{
    Task InsertAsync(Product product);
    Task<Product?> FindByIdAsync(string id);
    Task<bool> ExistsBySkuAsync(string sku);
    Task<(List<Product> items, long total)> ListAsync(int page, int size, string? q);
    /// <summary>Updates the product, enforcing optimistic locking on Version. Returns false on version mismatch.</summary>
    Task<bool> UpdateWithVersionAsync(Product product, long expectedVersion);
    Task DeleteAsync(string id);
}

public interface ITokenRepository
{
    Task InsertAsync(RefreshToken token);
    Task<RefreshToken?> FindByTokenHashAsync(string tokenHash);
    /// <summary>Revokes the token only if still active, in one conditional write. Returns false when a concurrent request already rotated it.</summary>
    Task<bool> TryMarkRotatedAsync(string id, string replacedById, DateTimeOffset now);
    Task RevokeFamilyAsync(string familyId, DateTimeOffset now);
    Task RevokeAllForUserAsync(string userId, DateTimeOffset now);
}

public interface IJtiDenylistRepository
{
    Task DenyAsync(string jti, DateTimeOffset expiresAt);
    Task<bool> IsDeniedAsync(string jti);
}

public interface IAuditEventRepository
{
    Task InsertAsync(AuditEvent evt);
}

public interface IPasswordHasher
{
    string Hash(string rawPassword);
    bool Matches(string rawPassword, string hash);
    /// <summary>Performs a dummy hash comparison taking roughly the same time as a real check, to avoid user-enumeration via timing.</summary>
    void DummyCheck(string rawPassword);
}

public record IssuedAccessToken(string Token, string Jti, DateTimeOffset ExpiresAt);
public record DecodedAccessToken(string UserId, Role Role, string Jti, DateTimeOffset ExpiresAt);

public interface ITokenIssuer
{
    IssuedAccessToken IssueAccessToken(string userId, Role role);
    DecodedAccessToken ParseAndValidate(string token);
}

public interface IClock
{
    DateTimeOffset Now();
}

public interface IRateLimiter
{
    /// <summary>Returns null if allowed, or the Retry-After seconds if rate limited.</summary>
    long? CheckAndConsume(string bucketKey, int limit, TimeSpan window);
    bool IsIpBanned(string ip);
    void RecordViolation(string ip);
}

public interface IEventPublisher
{
    void Publish(DomainEvent evt);
}
