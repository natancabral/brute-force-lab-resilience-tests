namespace ShopApi.Config;

public class LockoutOptions
{
    public int Threshold { get; set; } = 5;
    public int InitialSeconds { get; set; } = 900; // 15 min
    public int MaxSeconds { get; set; } = 7200; // 2h
}

public class JwtOptions
{
    public string Issuer { get; set; } = "shop-api";
    public string Audience { get; set; } = "shop-clients";
    public int AccessTtlMinutes { get; set; } = 10;
    public int RefreshTtlDays { get; set; } = 7;
}

public class RateLimitOptions
{
    public int LoginPerMin { get; set; } = 5;
    /// <summary>Logins per IP across all emails, so a spray (one attempt per email) can't get a fresh bucket per address.</summary>
    public int LoginIpPerMin { get; set; } = 20;
    public int RegisterPerMin { get; set; } = 3;
    public int RefreshPerMin { get; set; } = 10;
    public int ProductsReadPerMin { get; set; } = 100;
    public int ProductsWritePerMin { get; set; } = 30;
    public int GlobalPerSec { get; set; } = 50;
    public int ViolationsBeforeBan { get; set; } = 5;
    public int BanSeconds { get; set; } = 600; // 10 min
}

public class AppOptions
{
    public int Port { get; set; } = 8883;
    public string? AdminEmail { get; set; }
    public string? AdminPassword { get; set; }
    public string DataDir { get; set; } = "data";
    public string[] CorsAllowedOrigins { get; set; } = Array.Empty<string>();
    public string LogLevel { get; set; } = "Information";

    public JwtOptions Jwt { get; set; } = new();
    public LockoutOptions Lockout { get; set; } = new();
    public RateLimitOptions RateLimit { get; set; } = new();

    public static AppOptions FromEnvironment()
    {
        var o = new AppOptions();
        o.Port = GetInt("PORT", o.Port);
        o.AdminEmail = Environment.GetEnvironmentVariable("ADMIN_EMAIL");
        o.AdminPassword = Environment.GetEnvironmentVariable("ADMIN_PASSWORD");
        o.LogLevel = Environment.GetEnvironmentVariable("LOG_LEVEL") ?? o.LogLevel;

        o.Jwt.Issuer = Environment.GetEnvironmentVariable("JWT_ISSUER") ?? o.Jwt.Issuer;
        o.Jwt.Audience = Environment.GetEnvironmentVariable("JWT_AUDIENCE") ?? o.Jwt.Audience;
        o.Jwt.AccessTtlMinutes = GetInt("ACCESS_TOKEN_TTL_MIN", o.Jwt.AccessTtlMinutes);
        o.Jwt.RefreshTtlDays = GetInt("REFRESH_TOKEN_TTL_DAYS", o.Jwt.RefreshTtlDays);

        o.RateLimit.LoginPerMin = GetInt("RATE_LIMIT_LOGIN_PER_MIN", o.RateLimit.LoginPerMin);
        o.RateLimit.LoginIpPerMin = GetInt("RATE_LIMIT_LOGIN_IP_PER_MIN", o.RateLimit.LoginIpPerMin);
        o.RateLimit.GlobalPerSec = GetInt("RATE_LIMIT_GLOBAL_PER_SEC", o.RateLimit.GlobalPerSec);
        // Not part of the shared contract's required env var list, but exposed for completeness
        // and so integration tests can raise these limits well above what a short test run
        // would otherwise trip (the contract only mandates LOGIN_PER_MIN/GLOBAL_PER_SEC be
        // configurable; these follow the same convention for the other dedicated buckets).
        o.RateLimit.RegisterPerMin = GetInt("RATE_LIMIT_REGISTER_PER_MIN", o.RateLimit.RegisterPerMin);
        o.RateLimit.RefreshPerMin = GetInt("RATE_LIMIT_REFRESH_PER_MIN", o.RateLimit.RefreshPerMin);
        o.RateLimit.ProductsReadPerMin = GetInt("RATE_LIMIT_PRODUCTS_READ_PER_MIN", o.RateLimit.ProductsReadPerMin);
        o.RateLimit.ProductsWritePerMin = GetInt("RATE_LIMIT_PRODUCTS_WRITE_PER_MIN", o.RateLimit.ProductsWritePerMin);

        var cors = Environment.GetEnvironmentVariable("CORS_ALLOWED_ORIGINS");
        o.CorsAllowedOrigins = string.IsNullOrWhiteSpace(cors)
            ? Array.Empty<string>()
            : cors.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

        var dataDir = Environment.GetEnvironmentVariable("DATA_DIR");
        if (!string.IsNullOrWhiteSpace(dataDir)) o.DataDir = dataDir;

        return o;
    }

    private static int GetInt(string name, int fallback)
    {
        var v = Environment.GetEnvironmentVariable(name);
        return int.TryParse(v, out var parsed) ? parsed : fallback;
    }
}
