using Microsoft.AspNetCore.Mvc;
using ShopApi.Adapters.In.Web.Dto;
using ShopApi.Application.Ports.In;
using ShopApi.Domain.Exceptions;

namespace ShopApi.Adapters.In.Web;

[ApiController]
[Route("/api/v1/auth")]
public class AuthController : ControllerBase
{
    private readonly IAuthUseCase _auth;

    public AuthController(IAuthUseCase auth) => _auth = auth;

    [HttpPost("register")]
    public async Task<IActionResult> Register([FromBody] RegisterRequest req)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var user = await _auth.RegisterAsync(req.Email, req.Password, ip);
        MetricsRegistry.Increment("auth_register_total");
        return StatusCode(201, new UserResponse(user.Id, user.Email, user.Role.ToString()));
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginRequest req)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var pair = await _auth.LoginAsync(req.Email, req.Password, ip);
        MetricsRegistry.Increment("auth_login_total");
        return Ok(new TokenResponse(pair.AccessToken, pair.RefreshToken, pair.ExpiresInSeconds));
    }

    [HttpPost("refresh")]
    public async Task<IActionResult> Refresh([FromBody] RefreshRequest req)
    {
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var pair = await _auth.RefreshAsync(req.RefreshToken, ip);
        return Ok(new TokenResponse(pair.AccessToken, pair.RefreshToken, pair.ExpiresInSeconds));
    }

    [HttpPost("logout")]
    public async Task<IActionResult> Logout()
    {
        var token = HttpContext.BearerToken();
        if (token is null) throw new InvalidCredentialsException();

        var ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        await _auth.LogoutAsync(token, ip);
        return NoContent();
    }
}
