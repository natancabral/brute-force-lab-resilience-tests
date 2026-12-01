using System.Net;
using Microsoft.AspNetCore.Mvc;
using ShopApi.Domain.Exceptions;

namespace ShopApi.Adapters.In.Web;

[ApiController]
public class MetricsController : ControllerBase
{
    [HttpGet("/metrics")]
    public IActionResult Metrics()
    {
        var remote = HttpContext.Connection.RemoteIpAddress;
        var isLoopback = remote is not null && IPAddress.IsLoopback(remote);
        var isAdmin = HttpContext.IsAuthenticated() && HttpContext.Role() == ShopApi.Domain.Role.ADMIN;

        if (!isLoopback && !isAdmin)
            throw new ForbiddenException("metrics endpoint requires loopback access or ADMIN role");

        return Content(MetricsRegistry.Render(), "text/plain");
    }
}

/// <summary>Minimal in-process counters exposed in Prometheus-ish text format.</summary>
public static class MetricsRegistry
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, long> Counters = new();

    public static void Increment(string name) => Counters.AddOrUpdate(name, 1, (_, v) => v + 1);

    public static string Render()
    {
        var sb = new System.Text.StringBuilder();
        foreach (var kv in Counters)
        {
            sb.Append(kv.Key).Append(' ').Append(kv.Value).Append('\n');
        }
        return sb.ToString();
    }
}
