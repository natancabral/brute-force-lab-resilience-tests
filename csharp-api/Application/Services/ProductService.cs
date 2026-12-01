using ShopApi.Application.Ports.In;
using ShopApi.Application.Ports.Out;
using ShopApi.Domain;
using ShopApi.Domain.Events;
using ShopApi.Domain.Exceptions;

namespace ShopApi.Application.Services;

public class ProductService : IProductUseCase
{
    private readonly IProductRepository _products;
    private readonly IEventPublisher _events;
    private readonly IClock _clock;

    public ProductService(IProductRepository products, IEventPublisher events, IClock clock)
    {
        _products = products;
        _events = events;
        _clock = clock;
    }

    public async Task<Product> CreateAsync(ProductCreateCommand cmd, string ownerId)
    {
        if (await _products.ExistsBySkuAsync(cmd.Sku))
            throw new SkuAlreadyExistsException();

        var now = _clock.Now();
        var product = new Product
        {
            Id = Guid.NewGuid().ToString(),
            Sku = cmd.Sku,
            Name = cmd.Name,
            Description = cmd.Description,
            PriceCents = cmd.PriceCents,
            Stock = cmd.Stock,
            Active = cmd.Active,
            OwnerId = ownerId,
            CreatedAt = now,
            UpdatedAt = now,
            Version = 1
        };
        await _products.InsertAsync(product);
        _events.Publish(new ProductCreated(product.Id, ownerId, now));
        return product;
    }

    public async Task<Product> GetAsync(string id) =>
        await _products.FindByIdAsync(id) ?? throw new NotFoundException("product not found");

    public async Task<PagedResult<Product>> ListAsync(int page, int size, string? q)
    {
        var (items, total) = await _products.ListAsync(page, size, q);
        return new PagedResult<Product>(items, page, size, total);
    }

    public async Task<Product> ReplaceAsync(string id, ProductReplaceCommand cmd, string actorId, Role actorRole)
    {
        var product = await GetAsync(id);
        EnsureOwnerOrAdmin(product, actorId, actorRole);

        product.Name = cmd.Name;
        product.Description = cmd.Description;
        product.PriceCents = cmd.PriceCents;
        product.Stock = cmd.Stock;
        product.Active = cmd.Active;
        product.UpdatedAt = _clock.Now();

        var ok = await _products.UpdateWithVersionAsync(product, cmd.Version);
        if (!ok) throw new OptimisticLockException();

        _events.Publish(new ProductUpdated(product.Id, actorId, product.UpdatedAt));
        return await GetAsync(id);
    }

    public async Task<Product> PatchAsync(string id, ProductPatchCommand cmd, string actorId, Role actorRole)
    {
        var product = await GetAsync(id);
        EnsureOwnerOrAdmin(product, actorId, actorRole);

        if (cmd.Name is not null) product.Name = cmd.Name;
        if (cmd.Description is not null) product.Description = cmd.Description;
        if (cmd.PriceCents is not null) product.PriceCents = cmd.PriceCents.Value;
        if (cmd.Stock is not null) product.Stock = cmd.Stock.Value;
        if (cmd.Active is not null) product.Active = cmd.Active.Value;
        product.UpdatedAt = _clock.Now();

        var ok = await _products.UpdateWithVersionAsync(product, cmd.Version);
        if (!ok) throw new OptimisticLockException();

        _events.Publish(new ProductUpdated(product.Id, actorId, product.UpdatedAt));
        return await GetAsync(id);
    }

    public async Task DeleteAsync(string id, Role actorRole)
    {
        if (actorRole != Role.ADMIN) throw new ForbiddenException("admin role required");
        var product = await GetAsync(id);
        await _products.DeleteAsync(id);
        _events.Publish(new ProductDeleted(product.Id, product.OwnerId, _clock.Now()));
    }

    private static void EnsureOwnerOrAdmin(Product product, string actorId, Role actorRole)
    {
        if (actorRole != Role.ADMIN && product.OwnerId != actorId)
            throw new ForbiddenException("not the owner of this product");
    }
}
