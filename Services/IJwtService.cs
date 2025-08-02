using IdentityAppV3.Models;
using System.Security.Claims;

namespace IdentityAppV3.Services
{
    public interface IJwtService
    {
        Task<string> GenerateJwtTokenAsync(ApplicationUser user, IList<string> roles);
        Task<string> GenerateRefreshTokenAsync();
        Task<bool> SaveTokensAsync(ApplicationUser user, string jwtToken, string refreshToken);
        Task<ApplicationUser?> GetUserFromTokenAsync(string token);
        Task<bool> ValidateRefreshTokenAsync(string refreshToken);
        Task<bool> RevokeRefreshTokenAsync(string refreshToken);
        ClaimsPrincipal? GetPrincipalFromExpiredToken(string token);
    }
}