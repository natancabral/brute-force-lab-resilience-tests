using Microsoft.AspNetCore.Mvc;

namespace ShopApi.Adapters.In.Web;

[ApiController]
public class HealthController : ControllerBase
{
    [HttpGet("/health")]
    public IActionResult Health() => Ok(new { status = "UP" });

    [HttpGet("/ready")]
    public IActionResult Ready() => Ok(new { status = "READY" });
}
