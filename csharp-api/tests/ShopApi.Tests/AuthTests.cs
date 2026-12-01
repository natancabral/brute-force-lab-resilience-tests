using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Xunit;

namespace ShopApi.Tests;

public class AuthTests : IClassFixture<TestApiFactory>
{
    private readonly TestApiFactory _factory;
    private readonly HttpClient _client;

    public AuthTests(TestApiFactory factory)
    {
        _factory = factory;
        _client = factory.CreateClient();
    }

    private static string Email(string prefix) => $"{prefix}-{Guid.NewGuid():N}@example.com";

    [Fact]
    public async Task Register_ReturnsCreated_WithUserInfo()
    {
        var email = Email("reg");
        var resp = await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });

        Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(email, body.GetProperty("email").GetString());
        Assert.Equal("USER", body.GetProperty("role").GetString());
    }

    [Fact]
    public async Task Register_DuplicateEmail_Returns409()
    {
        var email = Email("dup");
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });
        var resp = await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });

        Assert.Equal(HttpStatusCode.Conflict, resp.StatusCode);
        Assert.Equal("application/problem+json", resp.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task Login_Success_ReturnsTokenPair()
    {
        var email = Email("login-ok");
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });

        var resp = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Password123!" });

        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var body = await resp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(string.IsNullOrEmpty(body.GetProperty("accessToken").GetString()));
        Assert.False(string.IsNullOrEmpty(body.GetProperty("refreshToken").GetString()));
        Assert.True(body.GetProperty("expiresIn").GetInt64() > 0);
    }

    [Fact]
    public async Task Login_WrongPassword_Returns401()
    {
        var email = Email("login-bad");
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });

        var resp = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "WrongPassword!" });

        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    [Fact]
    public async Task Login_NonexistentUser_Returns401_SameAsWrongPassword()
    {
        var resp = await _client.PostAsJsonAsync("/api/v1/auth/login",
            new { email = Email("ghost"), password = "whatever123" });

        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }

    [Fact]
    public async Task Login_RepeatedFailures_LocksAccount_Then401sTurnTo423()
    {
        var email = Email("lockout");
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });

        HttpResponseMessage last = null!;
        for (var i = 0; i < 5; i++)
        {
            last = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "WrongPassword!" });
        }

        // The 5th failure should trip the lockout threshold.
        Assert.Equal(HttpStatusCode.Locked, last.StatusCode);
        Assert.True(last.Headers.TryGetValues("Retry-After", out _));

        // Even the correct password is rejected while locked.
        var lockedAttempt = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Password123!" });
        Assert.Equal(HttpStatusCode.Locked, lockedAttempt.StatusCode);

        // Advance the fake clock past the lockout window; login should succeed again.
        _factory.Clock.Advance(TimeSpan.FromMinutes(16));
        var afterUnlock = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Password123!" });
        Assert.Equal(HttpStatusCode.OK, afterUnlock.StatusCode);
    }

    [Fact]
    public async Task Refresh_RotatesToken_AndOldTokenReuseIsRejected()
    {
        var email = Email("refresh");
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });
        var loginResp = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Password123!" });
        var loginBody = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
        var oldRefresh = loginBody.GetProperty("refreshToken").GetString();

        var refreshResp = await _client.PostAsJsonAsync("/api/v1/auth/refresh", new { refreshToken = oldRefresh });
        Assert.Equal(HttpStatusCode.OK, refreshResp.StatusCode);
        var refreshBody = await refreshResp.Content.ReadFromJsonAsync<JsonElement>();
        var newRefresh = refreshBody.GetProperty("refreshToken").GetString();
        Assert.NotEqual(oldRefresh, newRefresh);

        // Reusing the already-rotated old token must fail and revoke the whole family.
        var reuseResp = await _client.PostAsJsonAsync("/api/v1/auth/refresh", new { refreshToken = oldRefresh });
        Assert.Equal(HttpStatusCode.Unauthorized, reuseResp.StatusCode);

        // The new token (same family) should now be revoked too.
        var newTokenAfterReuse = await _client.PostAsJsonAsync("/api/v1/auth/refresh", new { refreshToken = newRefresh });
        Assert.Equal(HttpStatusCode.Unauthorized, newTokenAfterReuse.StatusCode);
    }

    [Fact]
    public async Task Logout_RevokesAccessToken_SoItCannotBeUsedAgain()
    {
        var email = Email("logout");
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });
        var loginResp = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Password123!" });
        var body = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
        var accessToken = body.GetProperty("accessToken").GetString();

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/logout");
        request.Headers.Add("Authorization", $"Bearer {accessToken}");
        var logoutResp = await _client.SendAsync(request);
        Assert.Equal(HttpStatusCode.NoContent, logoutResp.StatusCode);

        using var afterLogout = new HttpRequestMessage(HttpMethod.Get, "/api/v1/products");
        afterLogout.Headers.Add("Authorization", $"Bearer {accessToken}");
        var listResp = await _client.SendAsync(afterLogout);
        Assert.Equal(HttpStatusCode.Unauthorized, listResp.StatusCode);
    }
}
