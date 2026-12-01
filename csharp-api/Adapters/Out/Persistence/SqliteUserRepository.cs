using Microsoft.Data.Sqlite;
using ShopApi.Application.Ports.Out;
using ShopApi.Domain;

namespace ShopApi.Adapters.Out.Persistence;

public class SqliteUserRepository : IUserRepository
{
    private readonly Database _db;
    public SqliteUserRepository(Database db) => _db = db;

    public async Task InsertAsync(User user)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO users (id, email, email_norm, password_hash, role, failed_attempts, locked_until, created_at)
            VALUES ($id, $email, $emailNorm, $hash, $role, $failed, $locked, $created)
        """;
        cmd.Parameters.AddWithValue("$id", user.Id);
        cmd.Parameters.AddWithValue("$email", user.Email);
        cmd.Parameters.AddWithValue("$emailNorm", user.EmailNorm);
        cmd.Parameters.AddWithValue("$hash", user.PasswordHash);
        cmd.Parameters.AddWithValue("$role", user.Role.ToString());
        cmd.Parameters.AddWithValue("$failed", user.FailedAttempts);
        cmd.Parameters.AddWithValue("$locked", user.LockedUntil?.ToString("O") ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$created", user.CreatedAt.ToString("O"));
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task UpdateAsync(User user)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE users SET failed_attempts = $failed, locked_until = $locked, password_hash = $hash
            WHERE id = $id
        """;
        cmd.Parameters.AddWithValue("$failed", user.FailedAttempts);
        cmd.Parameters.AddWithValue("$locked", user.LockedUntil?.ToString("O") ?? (object)DBNull.Value);
        cmd.Parameters.AddWithValue("$hash", user.PasswordHash);
        cmd.Parameters.AddWithValue("$id", user.Id);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<int> IncrementFailedAttemptsAsync(string id)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = $id RETURNING failed_attempts";
        cmd.Parameters.AddWithValue("$id", id);
        return Convert.ToInt32(await cmd.ExecuteScalarAsync());
    }

    public async Task SetLockedUntilAsync(string id, DateTimeOffset until)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE users SET locked_until = $locked WHERE id = $id";
        cmd.Parameters.AddWithValue("$locked", until.ToString("O"));
        cmd.Parameters.AddWithValue("$id", id);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<User?> FindByIdAsync(string id)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT * FROM users WHERE id = $id";
        cmd.Parameters.AddWithValue("$id", id);
        using var reader = await cmd.ExecuteReaderAsync();
        return await reader.ReadAsync() ? Map(reader) : null;
    }

    public async Task<User?> FindByEmailNormAsync(string emailNorm)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT * FROM users WHERE email_norm = $e";
        cmd.Parameters.AddWithValue("$e", emailNorm);
        using var reader = await cmd.ExecuteReaderAsync();
        return await reader.ReadAsync() ? Map(reader) : null;
    }

    public async Task<bool> ExistsByEmailNormAsync(string emailNorm)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM users WHERE email_norm = $e";
        cmd.Parameters.AddWithValue("$e", emailNorm);
        using var reader = await cmd.ExecuteReaderAsync();
        return await reader.ReadAsync();
    }

    private static User Map(SqliteDataReader r) => new()
    {
        Id = r.GetString(r.GetOrdinal("id")),
        Email = r.GetString(r.GetOrdinal("email")),
        EmailNorm = r.GetString(r.GetOrdinal("email_norm")),
        PasswordHash = r.GetString(r.GetOrdinal("password_hash")),
        Role = Enum.Parse<Role>(r.GetString(r.GetOrdinal("role"))),
        FailedAttempts = r.GetInt32(r.GetOrdinal("failed_attempts")),
        LockedUntil = r.IsDBNull(r.GetOrdinal("locked_until")) ? null : DateTimeOffset.Parse(r.GetString(r.GetOrdinal("locked_until"))),
        CreatedAt = DateTimeOffset.Parse(r.GetString(r.GetOrdinal("created_at")))
    };
}
