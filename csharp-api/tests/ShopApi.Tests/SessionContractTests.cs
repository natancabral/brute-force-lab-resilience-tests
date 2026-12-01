using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Xunit;

namespace ShopApi.Tests;

/// <summary>Race-free refresh rotation, race-free lockout, generic 409 and the length-only password policy (docs-and-reports/CONTRACT.md).</summary>
public class SessionContractTests : IClassFixture<TestApiFactory>
{
    private const string Password = "Password123!";
    private readonly HttpClient _client;

    public SessionContractTests(TestApiFactory factory) => _client = factory.CreateClient();

    private static string Email(string prefix) => $"{prefix}-{Guid.NewGuid():N}@example.com";

    private async Task<JsonElement> RegisterAndLogin(string email)
    {
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = Password });
        var resp = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = Password });
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return await resp.Content.ReadFromJsonAsync<JsonElement>();
    }

    [Fact]
    public async Task Logout_RevokesRefreshToken()
    {
        var pair = await RegisterAndLogin(Email("logout"));
        var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/logout");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pair.GetProperty("accessToken").GetString());
        Assert.Equal(HttpStatusCode.NoContent, (await _client.SendAsync(req)).StatusCode);

        var resp = await _client.PostAsJsonAsync("/api/v1/auth/refresh", new { refreshToken = pair.GetProperty("refreshToken").GetString() });
        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    [Fact]
    public async Task ConcurrentRefresh_OnlyOneWins()
    {
        var pair = await RegisterAndLogin(Email("race"));
        var refresh = pair.GetProperty("refreshToken").GetString();

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ =>
            _client.PostAsJsonAsync("/api/v1/auth/refresh", new { refreshToken = refresh })));

        Assert.Equal(1, results.Count(r => r.StatusCode == HttpStatusCode.OK));
    }

    [Fact]
    public async Task ParallelWrongPasswords_StillLock()
    {
        var email = Email("par");
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = Password });

        await Task.WhenAll(Enumerable.Range(0, 5).Select(_ =>
            _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "wrong-password-123" })));

        var resp = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = Password });
        Assert.Equal(HttpStatusCode.Locked, resp.StatusCode);
    }

    [Fact]
    public async Task DuplicateRegister_DoesNotConfirmEmail()
    {
        var email = Email("dup");
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = Password });
        var resp = await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = Password });

        Assert.Equal(HttpStatusCode.Conflict, resp.StatusCode);
        var body = await resp.Content.ReadAsStringAsync();
        Assert.DoesNotContain("already", body);
    }

    [Theory]
    [InlineData("correct horse battery", HttpStatusCode.Created)]
    [InlineData("Sh0rt!pass1", HttpStatusCode.BadRequest)]
    public async Task PasswordPolicy_IsLengthOnly(string password, HttpStatusCode expected)
    {
        var resp = await _client.PostAsJsonAsync("/api/v1/auth/register", new { email = Email("pw"), password });
        Assert.Equal(expected, resp.StatusCode);
    }
}
