using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Xunit;

namespace ShopApi.Tests;

/// <summary>
/// Uses its own factory (not the shared one) so it can set a very low
/// RATE_LIMIT_LOGIN_PER_MIN without affecting the other test classes.
/// </summary>
public class RateLimitTests : IDisposable
{
    private class LowLimitFactory : TestApiFactory
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            base.ConfigureWebHost(builder);
            Environment.SetEnvironmentVariable("RATE_LIMIT_LOGIN_PER_MIN", "2");
        }
    }

    private readonly LowLimitFactory _factory = new();

    [Fact]
    public async Task Login_ExceedingPerMinuteLimit_Returns429WithRetryAfter()
    {
        var client = _factory.CreateClient();
        var email = $"ratelimit-{Guid.NewGuid():N}@example.com";
        await client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });

        HttpResponseMessage? limited = null;
        for (var i = 0; i < 6; i++)
        {
            var resp = await client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "WrongPassword!" });
            if (resp.StatusCode == HttpStatusCode.TooManyRequests)
            {
                limited = resp;
                break;
            }
        }

        Assert.NotNull(limited);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited!.StatusCode);
        Assert.True(limited.Headers.TryGetValues("Retry-After", out _));
    }

    public void Dispose() => _factory.Dispose();
}
