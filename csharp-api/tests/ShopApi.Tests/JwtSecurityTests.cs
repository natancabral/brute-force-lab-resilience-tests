using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace ShopApi.Tests;

public class JwtSecurityTests : IClassFixture<TestApiFactory>
{
    private readonly HttpClient _client;

    public JwtSecurityTests(TestApiFactory factory)
    {
        _client = factory.CreateClient();
    }

    private static string B64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string B64UrlJson(object obj) => B64Url(JsonSerializer.SerializeToUtf8Bytes(obj));

    private async Task<string> GetValidTokenAsync()
    {
        var email = $"jwt-{Guid.NewGuid():N}@example.com";
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });
        var loginResp = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Password123!" });
        var body = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
        return body.GetProperty("accessToken").GetString()!;
    }

    private async Task<HttpStatusCode> TryProductsWithToken(string token)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, "/api/v1/products");
        req.Headers.Add("Authorization", $"Bearer {token}");
        var resp = await _client.SendAsync(req);
        return resp.StatusCode;
    }

    [Fact]
    public async Task Token_AlgNone_IsRejected()
    {
        var validToken = await GetValidTokenAsync();
        var parts = validToken.Split('.');

        var forgedHeader = B64UrlJson(new { alg = "none", typ = "JWT" });
        var forgedPayload = parts[1];
        var forged = $"{forgedHeader}.{forgedPayload}.";

        Assert.Equal(HttpStatusCode.Unauthorized, await TryProductsWithToken(forged));
    }

    [Fact]
    public async Task Token_HmacAlgorithmConfusion_IsRejected()
    {
        var validToken = await GetValidTokenAsync();
        var parts = validToken.Split('.');

        // Attempt classic alg-confusion: re-sign with HS256 using the (attacker-guessed) public
        // key material as the HMAC secret. Must be rejected purely because alg != "EdDSA" -
        // the server should never even reach signature verification for a non-EdDSA header.
        var forgedHeader = B64UrlJson(new { alg = "HS256", typ = "JWT" });
        var signingInput = Encoding.ASCII.GetBytes($"{forgedHeader}.{parts[1]}");
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes("any-guessed-secret"));
        var sig = B64Url(hmac.ComputeHash(signingInput));
        var forged = $"{forgedHeader}.{parts[1]}.{sig}";

        Assert.Equal(HttpStatusCode.Unauthorized, await TryProductsWithToken(forged));
    }

    [Fact]
    public async Task Token_TamperedPayload_IsRejected()
    {
        var validToken = await GetValidTokenAsync();
        var parts = validToken.Split('.');

        var tamperedPayload = B64UrlJson(new { sub = "someone-else", role = "ADMIN", iss = "shop-api", aud = "shop-clients",
            jti = Guid.NewGuid().ToString(), iat = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            nbf = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), exp = DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds() });
        var tampered = $"{parts[0]}.{tamperedPayload}.{parts[2]}";

        Assert.Equal(HttpStatusCode.Unauthorized, await TryProductsWithToken(tampered));
    }

    [Fact]
    public async Task Token_Valid_IsAccepted()
    {
        var token = await GetValidTokenAsync();
        Assert.Equal(HttpStatusCode.OK, await TryProductsWithToken(token));
    }
}
