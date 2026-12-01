using System.Text.Json;
using ShopApi.Application.Ports.Out;
using ShopApi.Config;
using ShopApi.Domain.Events;

namespace ShopApi.Adapters.In.Web;

/// <summary>
/// Per-route + per-IP/user token-bucket rate limiting, with IP-ban escalation after
/// repeated violations. Health/ready/metrics/swagger routes are exempt entirely -
/// they must stay reachable even while an IP is banned, so monitoring and the API
/// docs never go dark because of abusive traffic elsewhere.
/// </summary>
public class RateLimitMiddleware
{
    private static readonly string[] ExemptPrefixes =
    {
        "/health", "/ready", "/metrics", "/swagger", "/v3/api-docs"
    };

    private readonly RequestDelegate _next;
    private readonly IRateLimiter _limiter;
    private readonly AppOptions _options;
    private readonly IEventPublisher _events;
    private readonly IClock _clock;
    private readonly ILogger<RateLimitMiddleware>? _logger;

    public RateLimitMiddleware(RequestDelegate next, IRateLimiter limiter, AppOptions options, IEventPublisher events,
        IClock clock, ILogger<RateLimitMiddleware> logger)
    {
        _next = next;
        _limiter = limiter;
        _options = options;
        _events = events;
        _clock = clock;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value ?? "";
        if (ExemptPrefixes.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase))
            || path.Equals("/swagger-ui.html", StringComparison.OrdinalIgnoreCase))
        {
            await _next(context);
            return;
        }

        var ip = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        if (_limiter.IsIpBanned(ip))
        {
            await Reject(context, _options.RateLimit.BanSeconds, "ip temporarily banned", ip, path);
            return;
        }

        // Global per-IP limit across all non-exempt routes.
        var globalRetry = _limiter.CheckAndConsume($"global:{ip}", _options.RateLimit.GlobalPerSec, TimeSpan.FromSeconds(1));
        if (globalRetry is { } gr)
        {
            RecordViolationAndMaybeBan(ip);
            await Reject(context, gr, "global rate limit exceeded", ip, path);
            return;
        }

        // Login has two buckets per contract: per IP (stops a spray across many emails)
        // and per IP+email (resolved below).
        if (IsLogin(context, path))
        {
            var ipRetry = _limiter.CheckAndConsume($"login-ip:{ip}", _options.RateLimit.LoginIpPerMin, TimeSpan.FromMinutes(1));
            if (ipRetry is { } ir)
            {
                RecordViolationAndMaybeBan(ip);
                await Reject(context, ir, "rate limit exceeded for this route", ip, path);
                return;
            }
        }

        var (bucketKey, limit, window) = await ResolveRouteBucket(context, ip, path);
        if (bucketKey is not null)
        {
            var retry = _limiter.CheckAndConsume(bucketKey, limit, window);
            if (retry is { } r)
            {
                RecordViolationAndMaybeBan(ip);
                await Reject(context, r, "rate limit exceeded for this route", ip, path);
                return;
            }
        }

        await _next(context);
    }

    private static bool IsLogin(HttpContext context, string path) =>
        path.Equals("/api/v1/auth/login", StringComparison.OrdinalIgnoreCase) && context.Request.Method == "POST";

    private void RecordViolationAndMaybeBan(string ip)
    {
        _limiter.RecordViolation(ip);
    }

    private async Task<(string? key, int limit, TimeSpan window)> ResolveRouteBucket(HttpContext context, string ip, string path)
    {
        var method = context.Request.Method;
        var rl = _options.RateLimit;

        if (path.Equals("/api/v1/auth/register", StringComparison.OrdinalIgnoreCase) && method == "POST")
            return ($"register:{ip}", rl.RegisterPerMin, TimeSpan.FromMinutes(1));

        if (path.Equals("/api/v1/auth/login", StringComparison.OrdinalIgnoreCase) && method == "POST")
        {
            var email = await PeekLoginEmail(context);
            var key = $"login:{ip}:{email?.Trim().ToLowerInvariant() ?? "?"}";
            return (key, rl.LoginPerMin, TimeSpan.FromMinutes(1));
        }

        if (path.Equals("/api/v1/auth/refresh", StringComparison.OrdinalIgnoreCase) && method == "POST")
            return ($"refresh:{ip}", rl.RefreshPerMin, TimeSpan.FromMinutes(1));

        if (path.StartsWith("/api/v1/products", StringComparison.OrdinalIgnoreCase))
        {
            var userId = context.UserId() ?? ip;
            if (method == "GET")
                return ($"products-read:{userId}", rl.ProductsReadPerMin, TimeSpan.FromMinutes(1));
            return ($"products-write:{userId}", rl.ProductsWritePerMin, TimeSpan.FromMinutes(1));
        }

        return (null, 0, TimeSpan.Zero);
    }

    private async Task<string?> PeekLoginEmail(HttpContext context)
    {
        try
        {
            context.Request.EnableBuffering();
            if (context.Request.Body.CanSeek) context.Request.Body.Position = 0;

            using var ms = new MemoryStream();
            await context.Request.Body.CopyToAsync(ms);
            ms.Position = 0;
            context.Request.Body.Position = 0;

            var body = System.Text.Encoding.UTF8.GetString(ms.ToArray());
            if (string.IsNullOrWhiteSpace(body)) return null;

            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("email", out var emailProp))
                return emailProp.GetString();
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Failed to peek login email for rate-limit keying");
        }
        return null;
    }

    private async Task Reject(HttpContext context, long retryAfterSeconds, string detail, string ip, string path)
    {
        _events.Publish(new RateLimited(ip, path, ip, _clock.Now()));
        context.Response.Clear();
        context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        context.Response.Headers["Retry-After"] = retryAfterSeconds.ToString();
        context.Response.ContentType = "application/problem+json";
        await context.Response.WriteAsync(
            $"{{\"type\":\"https://httpstatuses.io/429\",\"title\":\"Too Many Requests\",\"status\":429,\"detail\":\"{detail}\",\"instance\":\"{path}\"}}");
    }
}
