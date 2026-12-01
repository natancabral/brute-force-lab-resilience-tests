using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using ShopApi.Application.Ports.Out;

namespace ShopApi.Tests;

/// <summary>
/// Spins up the full app against a throwaway temp-file SQLite db (never the real
/// data/shop.db) and swaps in a FakeClock so lockout/expiry scenarios are deterministic.
/// </summary>
public class TestApiFactory : WebApplicationFactory<Program>
{
    public readonly FakeClock Clock = new();
    public readonly string DataDir = Path.Combine(Path.GetTempPath(), "shopapi-tests-" + Guid.NewGuid());

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        Environment.SetEnvironmentVariable("DATA_DIR", DataDir);
        Environment.SetEnvironmentVariable("PORT", "0");
        Environment.SetEnvironmentVariable("ADMIN_EMAIL", "admin@test.local");
        Environment.SetEnvironmentVariable("ADMIN_PASSWORD", "AdminPass123!");
        // Deliberately higher than the account-lockout threshold (5) so lockout tests can
        // drive several login attempts without the route-level rate limiter interfering;
        // RateLimitTests exercises the 429 behavior itself with its own tighter factory.
        Environment.SetEnvironmentVariable("RATE_LIMIT_LOGIN_PER_MIN", "50");
        Environment.SetEnvironmentVariable("RATE_LIMIT_LOGIN_IP_PER_MIN", "1000");
        Environment.SetEnvironmentVariable("RATE_LIMIT_GLOBAL_PER_SEC", "1000");
        // Raised well above anything a test run could trigger incidentally; RateLimitTests
        // exercises the actual 429 behavior itself with its own tightly-scoped factory.
        Environment.SetEnvironmentVariable("RATE_LIMIT_REGISTER_PER_MIN", "1000");
        Environment.SetEnvironmentVariable("RATE_LIMIT_REFRESH_PER_MIN", "1000");
        Environment.SetEnvironmentVariable("RATE_LIMIT_PRODUCTS_READ_PER_MIN", "1000");
        Environment.SetEnvironmentVariable("RATE_LIMIT_PRODUCTS_WRITE_PER_MIN", "1000");

        builder.UseEnvironment("Testing");
        builder.ConfigureTestServices(services =>
        {
            services.RemoveAll<IClock>();
            services.AddSingleton<IClock>(Clock);
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        try { Directory.Delete(DataDir, recursive: true); } catch { /* best effort cleanup */ }
    }
}
