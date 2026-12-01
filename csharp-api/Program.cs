using Konscious.Security.Cryptography;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.OpenApi.Models;
using Swashbuckle.AspNetCore.Swagger;
using ShopApi.Adapters.In.Web;
using ShopApi.Adapters.Out.Events;
using ShopApi.Adapters.Out.Persistence;
using ShopApi.Adapters.Out.RateLimit;
using ShopApi.Adapters.Out.Security;
using ShopApi.Application.Ports.In;
using ShopApi.Application.Ports.Out;
using ShopApi.Application.Services;
using ShopApi.Config;
using ShopApi.Domain;
using ShopApi.Domain.Events;

var appOptions = AppOptions.FromEnvironment();

var builder = WebApplication.CreateBuilder(args);

builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
});
builder.Logging.SetMinimumLevel(Enum.TryParse<LogLevel>(appOptions.LogLevel, true, out var lvl) ? lvl : LogLevel.Information);

builder.WebHost.ConfigureKestrel(options =>
{
    options.ListenAnyIP(appOptions.Port);
    options.Limits.MaxRequestBodySize = 1 * 1024 * 1024; // 1MB, mitigates oversized payload attacks
    options.Limits.MaxRequestHeadersTotalSize = 32 * 1024;
    options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10); // mitigates slowloris
    options.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(60);
    options.Limits.MinRequestBodyDataRate = new MinDataRate(bytesPerSecond: 240, gracePeriod: TimeSpan.FromSeconds(10));
    options.Limits.MaxConcurrentConnections = 5000;
    options.AddServerHeader = false;
});

// ---- DI registrations (composition root) -----------------------------------------

builder.Services.AddSingleton(appOptions);
builder.Services.AddSingleton<IClock, SystemClock>();
builder.Services.AddSingleton<Database>();
builder.Services.AddSingleton<KeyManager>();

builder.Services.AddScoped<IUserRepository, SqliteUserRepository>();
builder.Services.AddScoped<IProductRepository, SqliteProductRepository>();
builder.Services.AddScoped<ITokenRepository, SqliteTokenRepository>();
builder.Services.AddScoped<IJtiDenylistRepository, SqliteJtiDenylistRepository>();
builder.Services.AddScoped<IAuditEventRepository, SqliteAuditEventRepository>();

builder.Services.AddSingleton<IPasswordHasher, Argon2PasswordHasher>();
builder.Services.AddSingleton<ITokenIssuer, JwtTokenIssuer>();
builder.Services.AddSingleton<IRateLimiter, TokenBucketRateLimiter>();

builder.Services.AddSingleton<ChannelEventBus>();
builder.Services.AddSingleton<IEventPublisher>(sp => sp.GetRequiredService<ChannelEventBus>());
builder.Services.AddHostedService<AuditEventSubscriber>();

builder.Services.AddScoped<IAuthUseCase, AuthService>();
builder.Services.AddScoped<IProductUseCase, ProductService>();

builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo { Title = "csharp-api", Version = "v1", Description = "ASP.NET Core 8 / C# implementation of the shared shop-api contract" });
    c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Name = "Authorization",
        Type = SecuritySchemeType.ApiKey,
        Scheme = "Bearer",
        BearerFormat = "JWT",
        In = ParameterLocation.Header,
        Description = "Enter the accessToken returned by /api/v1/auth/login, prefixed with \"Bearer \""
    });
    c.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        {
            new OpenApiSecurityScheme { Reference = new OpenApiReference { Type = ReferenceType.SecurityScheme, Id = "Bearer" } },
            Array.Empty<string>()
        }
    });
});

if (appOptions.CorsAllowedOrigins.Length > 0)
{
    builder.Services.AddCors(options =>
    {
        options.AddPolicy("configured", policy =>
            policy.WithOrigins(appOptions.CorsAllowedOrigins)
                  .AllowAnyHeader()
                  .AllowAnyMethod());
    });
}

var app = builder.Build();

// Wire IpBanned event publishing from the rate limiter's ban escalation.
{
    var limiter = (TokenBucketRateLimiter)app.Services.GetRequiredService<IRateLimiter>();
    var events = app.Services.GetRequiredService<IEventPublisher>();
    var clock = app.Services.GetRequiredService<IClock>();
    limiter.JustBanned += (ip, banSeconds) => events.Publish(new IpBanned(ip, banSeconds, clock.Now()));
}

// ---- Admin seeding -----------------------------------------------------------------

if (!string.IsNullOrWhiteSpace(appOptions.AdminEmail) && !string.IsNullOrWhiteSpace(appOptions.AdminPassword))
{
    using var scope = app.Services.CreateScope();
    var users = scope.ServiceProvider.GetRequiredService<IUserRepository>();
    var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
    var clock = scope.ServiceProvider.GetRequiredService<IClock>();

    var emailNorm = appOptions.AdminEmail.ToLowerInvariant();
    if (!await users.ExistsByEmailNormAsync(emailNorm))
    {
        var admin = User.NewUser(Guid.NewGuid().ToString(), appOptions.AdminEmail,
            hasher.Hash(appOptions.AdminPassword), Role.ADMIN, clock.Now());
        await users.InsertAsync(admin);
        app.Logger.LogInformation("Seeded ADMIN user {Email}", appOptions.AdminEmail);
    }
}

// ---- Middleware pipeline ------------------------------------------------------------
// Order matters: exceptions wrap everything, then headers/body-limit/concurrency guard
// the whole pipeline, then rate limiting and auth run before routing to controllers.

app.UseMiddleware<GlobalExceptionMiddleware>();
app.UseMiddleware<SecurityHeadersMiddleware>();
app.UseMiddleware<ConcurrencyLimitMiddleware>();
app.UseMiddleware<BodySizeLimitMiddleware>();

if (appOptions.CorsAllowedOrigins.Length > 0)
{
    app.UseCors("configured");
}

app.UseMiddleware<JwtAuthMiddleware>();
app.UseMiddleware<RateLimitMiddleware>();

app.MapGet("/v3/api-docs", (ISwaggerProvider provider) =>
{
    var doc = provider.GetSwagger("v1");
    using var writer = new StringWriter();
    doc.SerializeAsV3(new Microsoft.OpenApi.Writers.OpenApiJsonWriter(writer));
    return Results.Content(writer.ToString(), "application/json");
});

app.UseSwaggerUI(c =>
{
    c.SwaggerEndpoint("/v3/api-docs", "csharp-api v1");
    c.RoutePrefix = "swagger-ui";
});

app.MapGet("/swagger-ui.html", context =>
{
    context.Response.Redirect("/swagger-ui/index.html");
    return Task.CompletedTask;
});

app.MapControllers();

app.Run();

public partial class Program { }
