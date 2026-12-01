using Microsoft.Data.Sqlite;
using ShopApi.Application.Ports.Out;
using ShopApi.Domain;

namespace ShopApi.Adapters.Out.Persistence;

public class SqliteProductRepository : IProductRepository
{
    private readonly Database _db;
    public SqliteProductRepository(Database db) => _db = db;

    public async Task InsertAsync(Product p)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO products (id, sku, name, description, price_cents, stock, active, owner_id, created_at, updated_at, version)
            VALUES ($id, $sku, $name, $desc, $price, $stock, $active, $owner, $created, $updated, $version)
        """;
        BindProduct(cmd, p);
        cmd.Parameters.AddWithValue("$id", p.Id);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<Product?> FindByIdAsync(string id)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT * FROM products WHERE id = $id";
        cmd.Parameters.AddWithValue("$id", id);
        using var reader = await cmd.ExecuteReaderAsync();
        return await reader.ReadAsync() ? Map(reader) : null;
    }

    public async Task<bool> ExistsBySkuAsync(string sku)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM products WHERE sku = $sku";
        cmd.Parameters.AddWithValue("$sku", sku);
        using var reader = await cmd.ExecuteReaderAsync();
        return await reader.ReadAsync();
    }

    public async Task<(List<Product> items, long total)> ListAsync(int page, int size, string? q)
    {
        using var conn = _db.OpenConnection();

        var where = "";
        if (!string.IsNullOrWhiteSpace(q)) where = "WHERE name LIKE $q OR sku LIKE $q";

        long total;
        using (var countCmd = conn.CreateCommand())
        {
            countCmd.CommandText = $"SELECT COUNT(*) FROM products {where}";
            if (where != "") countCmd.Parameters.AddWithValue("$q", $"%{q}%");
            total = (long)(await countCmd.ExecuteScalarAsync())!;
        }

        var items = new List<Product>();
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = $"SELECT * FROM products {where} ORDER BY created_at DESC LIMIT $size OFFSET $offset";
            if (where != "") cmd.Parameters.AddWithValue("$q", $"%{q}%");
            cmd.Parameters.AddWithValue("$size", size);
            cmd.Parameters.AddWithValue("$offset", page * size);
            using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync()) items.Add(Map(reader));
        }

        return (items, total);
    }

    public async Task<bool> UpdateWithVersionAsync(Product p, long expectedVersion)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE products SET name = $name, description = $desc, price_cents = $price, stock = $stock,
                active = $active, updated_at = $updated, version = version + 1
            WHERE id = $id AND version = $expected
        """;
        cmd.Parameters.AddWithValue("$name", p.Name);
        cmd.Parameters.AddWithValue("$desc", p.Description);
        cmd.Parameters.AddWithValue("$price", p.PriceCents);
        cmd.Parameters.AddWithValue("$stock", p.Stock);
        cmd.Parameters.AddWithValue("$active", p.Active ? 1 : 0);
        cmd.Parameters.AddWithValue("$updated", p.UpdatedAt.ToString("O"));
        cmd.Parameters.AddWithValue("$id", p.Id);
        cmd.Parameters.AddWithValue("$expected", expectedVersion);
        var rows = await cmd.ExecuteNonQueryAsync();
        return rows > 0;
    }

    public async Task DeleteAsync(string id)
    {
        using var conn = _db.OpenConnection();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM products WHERE id = $id";
        cmd.Parameters.AddWithValue("$id", id);
        await cmd.ExecuteNonQueryAsync();
    }

    private static void BindProduct(SqliteCommand cmd, Product p)
    {
        cmd.Parameters.AddWithValue("$sku", p.Sku);
        cmd.Parameters.AddWithValue("$name", p.Name);
        cmd.Parameters.AddWithValue("$desc", p.Description);
        cmd.Parameters.AddWithValue("$price", p.PriceCents);
        cmd.Parameters.AddWithValue("$stock", p.Stock);
        cmd.Parameters.AddWithValue("$active", p.Active ? 1 : 0);
        cmd.Parameters.AddWithValue("$owner", p.OwnerId);
        cmd.Parameters.AddWithValue("$created", p.CreatedAt.ToString("O"));
        cmd.Parameters.AddWithValue("$updated", p.UpdatedAt.ToString("O"));
        cmd.Parameters.AddWithValue("$version", p.Version);
    }

    private static Product Map(SqliteDataReader r) => new()
    {
        Id = r.GetString(r.GetOrdinal("id")),
        Sku = r.GetString(r.GetOrdinal("sku")),
        Name = r.GetString(r.GetOrdinal("name")),
        Description = r.GetString(r.GetOrdinal("description")),
        PriceCents = r.GetInt64(r.GetOrdinal("price_cents")),
        Stock = r.GetInt32(r.GetOrdinal("stock")),
        Active = r.GetInt32(r.GetOrdinal("active")) != 0,
        OwnerId = r.GetString(r.GetOrdinal("owner_id")),
        CreatedAt = DateTimeOffset.Parse(r.GetString(r.GetOrdinal("created_at"))),
        UpdatedAt = DateTimeOffset.Parse(r.GetString(r.GetOrdinal("updated_at"))),
        Version = r.GetInt64(r.GetOrdinal("version"))
    };
}
