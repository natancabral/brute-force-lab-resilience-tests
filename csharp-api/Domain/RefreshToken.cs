namespace ShopApi.Domain;

public class RefreshToken
{
    public string Id { get; set; } = "";
    public string UserId { get; set; } = "";
    public string TokenHash { get; set; } = "";
    public string FamilyId { get; set; } = "";
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
    public string? ReplacedBy { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    public bool IsRevoked() => RevokedAt.HasValue;
    public bool IsExpired(DateTimeOffset now) => ExpiresAt <= now;
}
