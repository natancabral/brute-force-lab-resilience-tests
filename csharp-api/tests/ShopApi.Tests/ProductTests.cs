using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Xunit;

namespace ShopApi.Tests;

public class ProductTests : IClassFixture<TestApiFactory>
{
    private readonly TestApiFactory _factory;
    private readonly HttpClient _client;

    public ProductTests(TestApiFactory factory)
    {
        _factory = factory;
        _client = factory.CreateClient();
    }

    private static string Email(string prefix) => $"{prefix}-{Guid.NewGuid():N}@example.com";

    private async Task<string> RegisterAndLoginAsync(string prefix)
    {
        var email = Email(prefix);
        await _client.PostAsJsonAsync("/api/v1/auth/register", new { email, password = "Password123!" });
        var loginResp = await _client.PostAsJsonAsync("/api/v1/auth/login", new { email, password = "Password123!" });
        var body = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
        return body.GetProperty("accessToken").GetString()!;
    }

    private async Task<string> AdminTokenAsync()
    {
        var loginResp = await _client.PostAsJsonAsync("/api/v1/auth/login",
            new { email = "admin@test.local", password = "AdminPass123!" });
        var body = await loginResp.Content.ReadFromJsonAsync<JsonElement>();
        return body.GetProperty("accessToken").GetString()!;
    }

    private HttpRequestMessage Authed(HttpMethod method, string path, string token, object? body = null)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Add("Authorization", $"Bearer {token}");
        if (body is not null) req.Content = JsonContent.Create(body);
        return req;
    }

    [Fact]
    public async Task Create_List_Get_RoundTrip()
    {
        var token = await RegisterAndLoginAsync("prod-crud");
        var sku = "SKU-" + Guid.NewGuid().ToString("N")[..8];

        var createResp = await _client.SendAsync(Authed(HttpMethod.Post, "/api/v1/products", token,
            new { sku, name = "Widget", description = "desc", priceCents = 1000, stock = 5, active = true }));
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
        var created = await createResp.Content.ReadFromJsonAsync<JsonElement>();
        var id = created.GetProperty("id").GetString();

        var listResp = await _client.SendAsync(Authed(HttpMethod.Get, "/api/v1/products?page=0&size=20", token));
        Assert.Equal(HttpStatusCode.OK, listResp.StatusCode);
        var list = await listResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.True(list.GetProperty("total").GetInt64() >= 1);

        var getResp = await _client.SendAsync(Authed(HttpMethod.Get, $"/api/v1/products/{id}", token));
        Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
    }

    [Fact]
    public async Task Create_DuplicateSku_Returns409()
    {
        var token = await RegisterAndLoginAsync("prod-dupsku");
        var sku = "SKU-" + Guid.NewGuid().ToString("N")[..8];
        var payload = new { sku, name = "Widget", description = "d", priceCents = 100, stock = 1, active = true };

        await _client.SendAsync(Authed(HttpMethod.Post, "/api/v1/products", token, payload));
        var dupResp = await _client.SendAsync(Authed(HttpMethod.Post, "/api/v1/products", token, payload));

        Assert.Equal(HttpStatusCode.Conflict, dupResp.StatusCode);
    }

    [Fact]
    public async Task Put_ByNonOwner_NonAdmin_Returns403_Idor()
    {
        var ownerToken = await RegisterAndLoginAsync("owner");
        var otherToken = await RegisterAndLoginAsync("intruder");
        var sku = "SKU-" + Guid.NewGuid().ToString("N")[..8];

        var createResp = await _client.SendAsync(Authed(HttpMethod.Post, "/api/v1/products", ownerToken,
            new { sku, name = "Widget", description = "d", priceCents = 100, stock = 1, active = true }));
        var created = await createResp.Content.ReadFromJsonAsync<JsonElement>();
        var id = created.GetProperty("id").GetString();
        var version = created.GetProperty("version").GetInt64();

        var putResp = await _client.SendAsync(Authed(HttpMethod.Put, $"/api/v1/products/{id}", otherToken,
            new { name = "Hacked", description = "d", priceCents = 1, stock = 0, active = false, version }));

        Assert.Equal(HttpStatusCode.Forbidden, putResp.StatusCode);
    }

    [Fact]
    public async Task Put_StaleVersion_Returns409_OptimisticLock()
    {
        var token = await RegisterAndLoginAsync("prod-oplock");
        var sku = "SKU-" + Guid.NewGuid().ToString("N")[..8];
        var createResp = await _client.SendAsync(Authed(HttpMethod.Post, "/api/v1/products", token,
            new { sku, name = "Widget", description = "d", priceCents = 100, stock = 1, active = true }));
        var created = await createResp.Content.ReadFromJsonAsync<JsonElement>();
        var id = created.GetProperty("id").GetString();

        var staleResp = await _client.SendAsync(Authed(HttpMethod.Put, $"/api/v1/products/{id}", token,
            new { name = "New", description = "d", priceCents = 999, stock = 2, active = true, version = 999 }));

        Assert.Equal(HttpStatusCode.Conflict, staleResp.StatusCode);
    }

    [Fact]
    public async Task Delete_RequiresAdminRole()
    {
        var userToken = await RegisterAndLoginAsync("prod-del-user");
        var adminToken = await AdminTokenAsync();
        var sku = "SKU-" + Guid.NewGuid().ToString("N")[..8];

        var createResp = await _client.SendAsync(Authed(HttpMethod.Post, "/api/v1/products", userToken,
            new { sku, name = "Widget", description = "d", priceCents = 100, stock = 1, active = true }));
        var created = await createResp.Content.ReadFromJsonAsync<JsonElement>();
        var id = created.GetProperty("id").GetString();

        var forbiddenDelete = await _client.SendAsync(Authed(HttpMethod.Delete, $"/api/v1/products/{id}", userToken));
        Assert.Equal(HttpStatusCode.Forbidden, forbiddenDelete.StatusCode);

        var adminDelete = await _client.SendAsync(Authed(HttpMethod.Delete, $"/api/v1/products/{id}", adminToken));
        Assert.Equal(HttpStatusCode.NoContent, adminDelete.StatusCode);
    }

    [Fact]
    public async Task Endpoints_RequireAuthentication()
    {
        var resp = await _client.GetAsync("/api/v1/products");
        Assert.Equal(HttpStatusCode.Unauthorized, resp.StatusCode);
    }
}
