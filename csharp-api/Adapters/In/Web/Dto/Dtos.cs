using System.ComponentModel.DataAnnotations;

namespace ShopApi.Adapters.In.Web.Dto;

public record RegisterRequest(
    [Required, EmailAddress, MaxLength(255)] string Email,
    // Shared policy (docs-and-reports/CONTRACT.md): 12 to 128 characters, no composition rules.
    [Required, MinLength(12), MaxLength(128)] string Password);

public record LoginRequest(
    [Required] string Email,
    [Required] string Password);

public record RefreshRequest([Required] string RefreshToken);

public record UserResponse(string Id, string Email, string Role);

public record TokenResponse(string AccessToken, string RefreshToken, long ExpiresIn);

public record ProductRequest(
    [Required, MaxLength(64)] string Sku,
    [Required, MinLength(1), MaxLength(120)] string Name,
    [MaxLength(2000)] string? Description,
    [Range(0, long.MaxValue)] long PriceCents,
    [Range(0, int.MaxValue)] int Stock,
    bool Active);

public record ProductReplaceRequest(
    [Required, MinLength(1), MaxLength(120)] string Name,
    [MaxLength(2000)] string? Description,
    [Range(0, long.MaxValue)] long PriceCents,
    [Range(0, int.MaxValue)] int Stock,
    bool Active,
    [Required] long Version);

public record ProductPatchRequest(
    string? Name,
    string? Description,
    long? PriceCents,
    int? Stock,
    bool? Active,
    [Required] long Version);

public record ProductResponse(
    string Id, string Sku, string Name, string Description, long PriceCents,
    int Stock, bool Active, string OwnerId, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt, long Version);

public record PageResponse<T>(List<T> Items, int Page, int Size, long Total);
