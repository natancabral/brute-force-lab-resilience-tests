using Microsoft.Data.Sqlite;
using ShopApi.Application.Ports.Out;
using ShopApi.Domain;

namespace ShopApi.Adapters.Out.Persistence;

public class SqliteTokenRepository : ITokenRepository
{
    private readonly Database _db;
    public SqliteTokenRepository(Database db) => _db = db;

    public async Task InsertAsync(RefreshToken t)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, revoked_at, replaced_by, created_at)
            VALUES ($id, $userId, $hash, $family, $expires, $revoked, $replaced, $created)
        """;
        cmd.Parameters.AddWithValue("$id", t.Id);
        cmd.Parameters.AddWithValue("$userId", t.UserId);
        cmd.Parameters.AddWithValue("$hash", t.TokenHash);
        cmd.Parameters.AddWithValue("$family", t.FamilyId);
        cmd.Parameters.AddWithValue("$expires", t.ExpiresAt.ToString("O"));
        cmd.Parameters.AddWithValue("$revoked", t.RevokedAt?.ToString("O") ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$replaced", t.ReplacedBy ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$created", t.CreatedAt.ToString("O"));
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<RefreshToken?> FindByTokenHashAsync(string hash)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT * FROM refresh_tokens WHERE token_hash = $h";
        cmd.Parameters.AddWithValue("$h", hash);
        using var reader = await cmd.ExecuteReaderAsync();
        return await reader.ReadAsync() ? Map(reader) : null;
    }

    public async Task<bool> TryMarkRotatedAsync(string id, string replacedById, DateTimeOffset now)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE refresh_tokens SET revoked_at = $now, replaced_by = $replaced WHERE id = $id AND revoked_at IS NULL";
        cmd.Parameters.AddWithValue("$now", now.ToString("O"));
        cmd.Parameters.AddWithValue("$replaced", replacedById);
        cmd.Parameters.AddWithValue("$id", id);
        return await cmd.ExecuteNonQueryAsync() == 1;
    }

    public async Task RevokeFamilyAsync(string familyId, DateTimeOffset now)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE refresh_tokens SET revoked_at = $now WHERE family_id = $family AND revoked_at IS NULL";
        cmd.Parameters.AddWithValue("$now", now.ToString("O"));
        cmd.Parameters.AddWithValue("$family", familyId);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task RevokeAllForUserAsync(string userId, DateTimeOffset now)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE refresh_tokens SET revoked_at = $now WHERE user_id = $userId AND revoked_at IS NULL";
        cmd.Parameters.AddWithValue("$now", now.ToString("O"));
        cmd.Parameters.AddWithValue("$userId", userId);
        await cmd.ExecuteNonQueryAsync();
    }

    private static RefreshToken Map(SqliteDataReader r) => new()
    {
        Id = r.GetString(r.GetOrdinal("id")),
        UserId = r.GetString(r.GetOrdinal("user_id")),
        TokenHash = r.GetString(r.GetOrdinal("token_hash")),
        FamilyId = r.GetString(r.GetOrdinal("family_id")),
        ExpiresAt = DateTimeOffset.Parse(r.GetString(r.GetOrdinal("expires_at"))),
        RevokedAt = r.IsDBNull(r.GetOrdinal("revoked_at")) ? null : DateTimeOffset.Parse(r.GetString(r.GetOrdinal("revoked_at"))),
        ReplacedBy = r.IsDBNull(r.GetOrdinal("replaced_by")) ? null : r.GetString(r.GetOrdinal("replaced_by")),
        CreatedAt = DateTimeOffset.Parse(r.GetString(r.GetOrdinal("created_at")))
    };
}

public class SqliteJtiDenylistRepository : IJtiDenylistRepository
{
    private readonly Database _db;
    public SqliteJtiDenylistRepository(Database db) => _db = db;

    public async Task DenyAsync(string jti, DateTimeOffset expiresAt)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO jti_denylist (jti, expires_at) VALUES ($jti, $exp)";
        cmd.Parameters.AddWithValue("$jti", jti);
        cmd.Parameters.AddWithValue("$exp", expiresAt.ToString("O"));
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<bool> IsDeniedAsync(string jti)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM jti_denylist WHERE jti = $jti AND expires_at > $now";
        cmd.Parameters.AddWithValue("$jti", jti);
        cmd.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
        using var reader = await cmd.ExecuteReaderAsync();
        return await reader.ReadAsync();
    }
}

public class SqliteAuditEventRepository : IAuditEventRepository
{
    private readonly Database _db;
    public SqliteAuditEventRepository(Database db) => _db = db;

    public async Task InsertAsync(Domain.AuditEvent evt)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO audit_events (id, type, actor, ip, details, created_at)
            VALUES ($id, $type, $actor, $ip, $details, $created)
        """;
        cmd.Parameters.AddWithValue("$id", evt.Id);
        cmd.Parameters.AddWithValue("$type", evt.Type);
        cmd.Parameters.AddWithValue("$actor", evt.Actor ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$ip", evt.Ip ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$details", evt.DetailsJson);
        cmd.Parameters.AddWithValue("$created", evt.CreatedAt.ToString("O"));
        await cmd.ExecuteNonQueryAsync();
    }
}
