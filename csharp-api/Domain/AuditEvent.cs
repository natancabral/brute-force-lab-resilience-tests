namespace ShopApi.Domain;

public class AuditEvent
{
    public string Id { get; set; } = "";
    public string Type { get; set; } = "";
    public string? Actor { get; set; }
    public string? Ip { get; set; }
    public string DetailsJson { get; set; } = "{}";
    public DateTimeOffset CreatedAt { get; set; }
}
