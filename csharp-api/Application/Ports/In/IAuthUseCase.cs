using ShopApi.Domain;

namespace ShopApi.Application.Ports.In;

public record TokenPair(string AccessToken, string RefreshToken, long ExpiresInSeconds);

public interface IAuthUseCase
{
    Task<User> RegisterAsync(string email, string password, string? ip);
    Task<TokenPair> LoginAsync(string email, string password, string? ip);
    Task<TokenPair> RefreshAsync(string refreshToken, string? ip);
    Task LogoutAsync(string accessToken, string? ip);
}
