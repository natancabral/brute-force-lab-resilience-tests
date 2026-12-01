namespace ShopApi.Adapters.In.Web;

/// <summary>
/// Caps the number of requests processed concurrently; once the cap is reached, new
/// requests fail fast with 503 instead of queuing indefinitely (protects against
/// resource exhaustion under load). Health/ready checks are exempt so orchestrators
/// can always tell the process is alive even while saturated.
/// </summary>
public class ConcurrencyLimitMiddleware
{
    private const int MaxConcurrentRequests = 200;
    private static readonly SemaphoreSlim Semaphore = new(MaxConcurrentRequests, MaxConcurrentRequests);
    private readonly RequestDelegate _next;

    public ConcurrencyLimitMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value ?? "";
        if (path.StartsWith("/health", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/ready", StringComparison.OrdinalIgnoreCase))
        {
            await _next(context);
            return;
        }

        if (!await Semaphore.WaitAsync(TimeSpan.Zero))
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            context.Response.ContentType = "application/problem+json";
            await context.Response.WriteAsync(
                "{\"type\":\"https://httpstatuses.io/503\",\"title\":\"Service Unavailable\",\"status\":503,\"detail\":\"server is at capacity\"}");
            return;
        }

        try
        {
            await _next(context);
        }
        finally
        {
            Semaphore.Release();
        }
    }
}
