namespace ShopApi.Adapters.In.Web;

/// <summary>
/// Adds security headers to every response. Swagger UI / OpenAPI spec routes get a
/// relaxed CSP so the UI's own same-origin assets can load; every other route keeps
/// the strict default-src 'none'. Auth routes also get Cache-Control: no-store.
/// </summary>
public class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;

    private static readonly string[] SwaggerPrefixes = { "/swagger", "/v3/api-docs" };

    public SecurityHeadersMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context)
    {
        context.Response.OnStarting(() =>
        {
            var headers = context.Response.Headers;
            headers["X-Content-Type-Options"] = "nosniff";
            headers["X-Frame-Options"] = "DENY";
            headers["Referrer-Policy"] = "no-referrer";
            headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains";
            headers.Remove("Server");
            headers.Remove("X-Powered-By");

            var path = context.Request.Path.Value ?? "";
            bool isSwagger = SwaggerPrefixes.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase))
                || path.Equals("/swagger-ui.html", StringComparison.OrdinalIgnoreCase);

            headers["Content-Security-Policy"] = isSwagger
                ? "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:"
                : "default-src 'none'";

            if (path.StartsWith("/api/v1/auth", StringComparison.OrdinalIgnoreCase))
            {
                headers["Cache-Control"] = "no-store";
            }

            return Task.CompletedTask;
        });

        await _next(context);
    }
}
