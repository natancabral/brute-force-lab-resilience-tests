using Microsoft.AspNetCore.Http.Features;

namespace ShopApi.Adapters.In.Web;

/// <summary>Caps request bodies at 1 MB, returning 413 for anything larger.</summary>
public class BodySizeLimitMiddleware
{
    private const long MaxBodyBytes = 1 * 1024 * 1024;
    private readonly RequestDelegate _next;

    public BodySizeLimitMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context)
    {
        var feature = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
        if (feature is { IsReadOnly: false })
        {
            feature.MaxRequestBodySize = MaxBodyBytes;
        }

        if (context.Request.ContentLength is { } len && len > MaxBodyBytes)
        {
            context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            context.Response.ContentType = "application/problem+json";
            await context.Response.WriteAsync(
                $"{{\"type\":\"https://httpstatuses.io/413\",\"title\":\"Payload Too Large\",\"status\":413,\"detail\":\"request body exceeds 1MB limit\",\"instance\":\"{context.Request.Path}\"}}");
            return;
        }

        await _next(context);
    }
}
