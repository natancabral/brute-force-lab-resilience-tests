using System.Text;
using System.Text.Json;
using NSec.Cryptography;
using ShopApi.Application.Ports.Out;
using ShopApi.Config;
using ShopApi.Domain;

namespace ShopApi.Adapters.Out.Security;

/// <summary>
/// Hand-rolled EdDSA (Ed25519) JWT issuer/validator. Deliberately does NOT use a generic
/// JWT library's "auto-detect algorithm from header" behavior: the algorithm is pinned to
/// "EdDSA" and anything else (including "none" or HS/RS algorithm-confusion attempts) is
/// rejected outright, before any signature bytes are even looked at.
/// </summary>
public class JwtTokenIssuer : ITokenIssuer
{
    private readonly KeyManager _keys;
    private readonly AppOptions _options;
    private readonly IClock _clock;

    public JwtTokenIssuer(KeyManager keys, AppOptions options, IClock clock)
    {
        _keys = keys;
        _options = options;
        _clock = clock;
    }

    public IssuedAccessToken IssueAccessToken(string userId, Role role)
    {
        var now = _clock.Now();
        var exp = now.AddMinutes(_options.Jwt.AccessTtlMinutes);
        var jti = Guid.NewGuid().ToString();

        var header = new Dictionary<string, object?>
        {
            ["alg"] = "EdDSA",
            ["typ"] = "JWT",
            ["kid"] = _keys.Kid
        };
        var payload = new Dictionary<string, object?>
        {
            ["iss"] = _options.Jwt.Issuer,
            ["aud"] = _options.Jwt.Audience,
            ["sub"] = userId,
            ["role"] = role.ToString(),
            ["jti"] = jti,
            ["iat"] = now.ToUnixTimeSeconds(),
            ["nbf"] = now.ToUnixTimeSeconds(),
            ["exp"] = exp.ToUnixTimeSeconds()
        };

        var headerB64 = Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(header));
        var payloadB64 = Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(payload));
        var signingInput = Encoding.ASCII.GetBytes($"{headerB64}.{payloadB64}");

        var signature = KeyManager.Algorithm.Sign(_keys.SigningKey, signingInput);
        var sigB64 = Base64UrlEncode(signature);

        var token = $"{headerB64}.{payloadB64}.{sigB64}";
        return new IssuedAccessToken(token, jti, exp);
    }

    public DecodedAccessToken ParseAndValidate(string token)
    {
        var parts = token.Split('.');
        if (parts.Length != 3)
            throw new SecurityTokenException("malformed token");

        byte[] headerBytes, payloadBytes, signature;
        try
        {
            headerBytes = Base64UrlDecode(parts[0]);
            payloadBytes = Base64UrlDecode(parts[1]);
            signature = Base64UrlDecode(parts[2]);
        }
        catch
        {
            throw new SecurityTokenException("malformed token encoding");
        }

        JsonElement header, payload;
        try
        {
            header = JsonSerializer.Deserialize<JsonElement>(headerBytes);
            payload = JsonSerializer.Deserialize<JsonElement>(payloadBytes);
        }
        catch
        {
            throw new SecurityTokenException("malformed token json");
        }

        // Pin algorithm: reject "none" and any algorithm other than EdDSA outright.
        if (!header.TryGetProperty("alg", out var algProp) || algProp.GetString() != "EdDSA")
            throw new SecurityTokenException("unsupported or missing algorithm");

        // kid must match our active signing key (no multi-key trust store here, by design).
        if (header.TryGetProperty("kid", out var kidProp) && kidProp.GetString() != _keys.Kid)
            throw new SecurityTokenException("unknown key id");

        var signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        if (!KeyManager.Algorithm.Verify(_keys.PublicKey, signingInput, signature))
            throw new SecurityTokenException("invalid signature");

        var now = _clock.Now();
        const int clockSkewSeconds = 30;

        long iat = payload.GetProperty("iat").GetInt64();
        long nbf = payload.GetProperty("nbf").GetInt64();
        long exp = payload.GetProperty("exp").GetInt64();
        string iss = payload.GetProperty("iss").GetString() ?? "";
        string aud = payload.GetProperty("aud").GetString() ?? "";
        string sub = payload.GetProperty("sub").GetString() ?? "";
        string jti = payload.GetProperty("jti").GetString() ?? "";
        string roleStr = payload.GetProperty("role").GetString() ?? "USER";

        if (iss != _options.Jwt.Issuer) throw new SecurityTokenException("invalid issuer");
        if (aud != _options.Jwt.Audience) throw new SecurityTokenException("invalid audience");

        var nowUnix = now.ToUnixTimeSeconds();
        if (nowUnix + clockSkewSeconds < nbf) throw new SecurityTokenException("token not yet valid");
        if (nowUnix - clockSkewSeconds > exp) throw new SecurityTokenException("token expired");

        if (!Enum.TryParse<Role>(roleStr, out var role)) role = Role.USER;

        return new DecodedAccessToken(sub, role, jti, DateTimeOffset.FromUnixTimeSeconds(exp));
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string input)
    {
        var s = input.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }
}

public class SecurityTokenException : Exception
{
    public SecurityTokenException(string message) : base(message) { }
}
