using ShopApi.Domain;

namespace ShopApi.Application.Ports.In;

public record PagedResult<T>(List<T> Items, int Page, int Size, long Total);

public record ProductCreateCommand(string Sku, string Name, string Description, long PriceCents, int Stock, bool Active);

public record ProductReplaceCommand(string Name, string Description, long PriceCents, int Stock, bool Active, long Version);

public record ProductPatchCommand(string? Name, string? Description, long? PriceCents, int? Stock, bool? Active, long Version);

public interface IProductUseCase
{
    Task<Product> CreateAsync(ProductCreateCommand cmd, string ownerId);
    Task<Product> GetAsync(string id);
    Task<PagedResult<Product>> ListAsync(int page, int size, string? q);
    Task<Product> ReplaceAsync(string id, ProductReplaceCommand cmd, string actorId, Role actorRole);
    Task<Product> PatchAsync(string id, ProductPatchCommand cmd, string actorId, Role actorRole);
    Task DeleteAsync(string id, Role actorRole);
}
