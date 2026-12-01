using Microsoft.AspNetCore.Mvc;
using ShopApi.Adapters.In.Web.Dto;
using ShopApi.Application.Ports.In;
using ShopApi.Domain;
using ShopApi.Domain.Exceptions;

namespace ShopApi.Adapters.In.Web;

[ApiController]
[Route("/api/v1/products")]
public class ProductController : ControllerBase
{
    private readonly IProductUseCase _products;

    public ProductController(IProductUseCase products) => _products = products;

    private void RequireAuth()
    {
        if (!HttpContext.IsAuthenticated()) throw new InvalidCredentialsException();
    }

    [HttpGet]
    public async Task<IActionResult> List([FromQuery] int page = 0, [FromQuery] int size = 20, [FromQuery] string? q = null)
    {
        RequireAuth();
        if (size > 100) size = 100;
        if (size < 1) size = 1;
        if (page < 0) page = 0;

        var result = await _products.ListAsync(page, size, q);
        var items = result.Items.Select(ToResponse).ToList();
        return Ok(new PageResponse<ProductResponse>(items, result.Page, result.Size, result.Total));
    }

    [HttpGet("{id}")]
    public async Task<IActionResult> Get(string id)
    {
        RequireAuth();
        var product = await _products.GetAsync(id);
        return Ok(ToResponse(product));
    }

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] ProductRequest req)
    {
        RequireAuth();
        var cmd = new ProductCreateCommand(req.Sku, req.Name, req.Description ?? "", req.PriceCents, req.Stock, req.Active);
        var product = await _products.CreateAsync(cmd, HttpContext.UserId()!);
        MetricsRegistry.Increment("product_created_total");
        return StatusCode(201, ToResponse(product));
    }

    [HttpPut("{id}")]
    public async Task<IActionResult> Replace(string id, [FromBody] ProductReplaceRequest req)
    {
        RequireAuth();
        var cmd = new ProductReplaceCommand(req.Name, req.Description ?? "", req.PriceCents, req.Stock, req.Active, req.Version);
        var product = await _products.ReplaceAsync(id, cmd, HttpContext.UserId()!, HttpContext.Role());
        return Ok(ToResponse(product));
    }

    [HttpPatch("{id}")]
    public async Task<IActionResult> Patch(string id, [FromBody] ProductPatchRequest req)
    {
        RequireAuth();
        var cmd = new ProductPatchCommand(req.Name, req.Description, req.PriceCents, req.Stock, req.Active, req.Version);
        var product = await _products.PatchAsync(id, cmd, HttpContext.UserId()!, HttpContext.Role());
        return Ok(ToResponse(product));
    }

    [HttpDelete("{id}")]
    public async Task<IActionResult> Delete(string id)
    {
        RequireAuth();
        if (HttpContext.Role() != Role.ADMIN) throw new ForbiddenException("admin role required");
        await _products.DeleteAsync(id, HttpContext.Role());
        return NoContent();
    }

    private static ProductResponse ToResponse(Domain.Product p) => new(
        p.Id, p.Sku, p.Name, p.Description, p.PriceCents, p.Stock, p.Active, p.OwnerId, p.CreatedAt, p.UpdatedAt, p.Version);
}
