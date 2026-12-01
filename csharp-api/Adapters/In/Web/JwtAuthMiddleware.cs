using System.Security.Claims;
using ShopApi.Adapters.Out.Security;
using ShopApi.Application.Ports.Out;

namespace ShopApi.Adapters.In.Web;

/// <summary>
/// Parses a Bearer access token (if present), validates it (pinned EdDSA algorithm, issuer,
/// audience, expiry, jti not denylisted) and populates HttpContext.User. Does not itself
/// reject unauthenticated requests - that's left to each endpoint, since some routes
/// (register/login/refresh/health) are intentionally public.
/// </summary>
public class JwtAuthMiddleware
{
    private readonly RequestDelegate _next;

    public JwtAuthMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context, ITokenIssuer tokenIssuer, IJtiDenylistRepository denylist)
    {
        var header = context.Request.Headers.Authorization.ToString();
        if (!string.IsNullOrEmpty(header) && header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            var token = header["Bearer ".Length..].Trim();
            try
            {
                var decoded = tokenIssuer.ParseAndValidate(token);
                if (!await denylist.IsDeniedAsync(decoded.Jti))
                {
                    var identity = new ClaimsIdentity("Bearer");
                    identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, decoded.UserId));
                    identity.AddClaim(new Claim(ClaimTypes.Role, decoded.Role.ToString()));
                    identity.AddClaim(new Claim("jti", decoded.Jti));
                    context.User = new ClaimsPrincipal(identity);
                    context.Items["AccessToken"] = token;
                }
            }
            catch (SecurityTokenException)
            {
                // Leave context.User unauthenticated; endpoints that require auth will reject.
            }
        }

        await _next(context);
    }
}

public static class HttpContextAuthExtensions
{
    public static bool IsAuthenticated(this HttpContext ctx) => ctx.User.Identity?.IsAuthenticated == true;

    public static string? UserId(this HttpContext ctx) =>
        ctx.User.FindFirst(ClaimTypes.NameIdentifier)?.Value;

    public static ShopApi.Domain.Role Role(this HttpContext ctx)
    {
        var roleStr = ctx.User.FindFirst(ClaimTypes.Role)?.Value ?? "USER";
        return Enum.TryParse<ShopApi.Domain.Role>(roleStr, out var r) ? r : ShopApi.Domain.Role.USER;
    }

    public static string? BearerToken(this HttpContext ctx) =>
        ctx.Items.TryGetValue("AccessToken", out var t) ? t as string : null;
}
