using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using IdentityAppV3.Models;
using IdentityAppV3.Services;
using System.Security.Claims;

namespace IdentityAppV3.Controllers
{
    [ApiController]
    [Route("[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly UserManager<ApplicationUser> _userManager;
        private readonly SignInManager<ApplicationUser> _signInManager;
        private readonly IJwtService _jwtService;
        private readonly ILogger<AuthController> _logger;

        public AuthController(
            UserManager<ApplicationUser> userManager,
            SignInManager<ApplicationUser> signInManager,
            IJwtService jwtService,
            ILogger<AuthController> logger)
        {
            _userManager = userManager;
            _signInManager = signInManager;
            _jwtService = jwtService;
            _logger = logger;
        }

        [HttpGet("saml2-callback")]
        [AllowAnonymous]
        public async Task<IActionResult> Saml2Callback()
        {
            try
            {
                // Get the claims from the SAML2 authentication
                var user = HttpContext.User;
                if (!user.Identity?.IsAuthenticated == true)
                {
                    _logger.LogWarning("SAML2 callback received but user is not authenticated");
                    return BadRequest("Authentication failed");
                }

                // Extract user information from SAML claims
                var email = user.FindFirst(ClaimTypes.Email)?.Value ??
                           user.FindFirst("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress")?.Value;
                
                var firstName = user.FindFirst(ClaimTypes.GivenName)?.Value ??
                               user.FindFirst("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname")?.Value;
                
                var lastName = user.FindFirst(ClaimTypes.Surname)?.Value ??
                              user.FindFirst("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname")?.Value;
                
                var nameIdentifier = user.FindFirst(ClaimTypes.NameIdentifier)?.Value ??
                                   user.FindFirst("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier")?.Value;

                if (string.IsNullOrEmpty(email))
                {
                    _logger.LogError("No email claim found in SAML2 response");
                    return BadRequest("Email claim is required");
                }

                // Find or create the user
                var applicationUser = await _userManager.FindByEmailAsync(email);
                if (applicationUser == null)
                {
                    applicationUser = new ApplicationUser
                    {
                        UserName = email,
                        Email = email,
                        EmailConfirmed = true,
                        FirstName = firstName,
                        LastName = lastName,
                        SamlSubject = nameIdentifier
                    };

                    var result = await _userManager.CreateAsync(applicationUser);
                    if (!result.Succeeded)
                    {
                        _logger.LogError("Failed to create user: {Errors}", string.Join(", ", result.Errors.Select(e => e.Description)));
                        return BadRequest("Failed to create user");
                    }

                    _logger.LogInformation("Created new user {Email} from SAML2 authentication", email);
                }
                else
                {
                    // Update user information from SAML claims
                    var updated = false;
                    if (applicationUser.FirstName != firstName)
                    {
                        applicationUser.FirstName = firstName;
                        updated = true;
                    }
                    if (applicationUser.LastName != lastName)
                    {
                        applicationUser.LastName = lastName;
                        updated = true;
                    }
                    if (applicationUser.SamlSubject != nameIdentifier)
                    {
                        applicationUser.SamlSubject = nameIdentifier;
                        updated = true;
                    }

                    if (updated)
                    {
                        await _userManager.UpdateAsync(applicationUser);
                        _logger.LogInformation("Updated user {Email} from SAML2 authentication", email);
                    }
                }

                // Generate JWT and refresh tokens
                var roles = await _userManager.GetRolesAsync(applicationUser);
                var jwtToken = await _jwtService.GenerateJwtTokenAsync(applicationUser, roles);
                var refreshToken = await _jwtService.GenerateRefreshTokenAsync();

                // Save tokens to database
                var tokensSaved = await _jwtService.SaveTokensAsync(applicationUser, jwtToken, refreshToken);
                if (!tokensSaved)
                {
                    _logger.LogError("Failed to save tokens for user {UserId}", applicationUser.Id);
                    return StatusCode(500, "Failed to save authentication tokens");
                }

                _logger.LogInformation("Successfully generated and saved tokens for user {Email}", email);

                // Return tokens as JSON response
                return Ok(new
                {
                    access_token = jwtToken,
                    refresh_token = refreshToken,
                    token_type = "Bearer",
                    expires_in = TimeSpan.FromMinutes(60).TotalSeconds, // Should match JWT expiry
                    user = new
                    {
                        id = applicationUser.Id,
                        email = applicationUser.Email,
                        firstName = applicationUser.FirstName,
                        lastName = applicationUser.LastName
                    }
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error processing SAML2 callback");
                return StatusCode(500, "Internal server error");
            }
        }

        [HttpPost("refresh-token")]
        [AllowAnonymous]
        public async Task<IActionResult> RefreshToken([FromBody] RefreshTokenRequest request)
        {
            try
            {
                if (string.IsNullOrEmpty(request.RefreshToken))
                {
                    return BadRequest("Refresh token is required");
                }

                // Validate refresh token
                var isValidRefreshToken = await _jwtService.ValidateRefreshTokenAsync(request.RefreshToken);
                if (!isValidRefreshToken)
                {
                    return Unauthorized("Invalid refresh token");
                }

                // Get user from expired JWT token
                var principal = _jwtService.GetPrincipalFromExpiredToken(request.AccessToken);
                var userId = principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value;

                if (string.IsNullOrEmpty(userId))
                {
                    return Unauthorized("Invalid access token");
                }

                var user = await _userManager.FindByIdAsync(userId);
                if (user == null)
                {
                    return Unauthorized("User not found");
                }

                // Generate new tokens
                var roles = await _userManager.GetRolesAsync(user);
                var newJwtToken = await _jwtService.GenerateJwtTokenAsync(user, roles);
                var newRefreshToken = await _jwtService.GenerateRefreshTokenAsync();

                // Revoke old refresh token
                await _jwtService.RevokeRefreshTokenAsync(request.RefreshToken);

                // Save new tokens
                var tokensSaved = await _jwtService.SaveTokensAsync(user, newJwtToken, newRefreshToken);
                if (!tokensSaved)
                {
                    return StatusCode(500, "Failed to save new tokens");
                }

                return Ok(new
                {
                    access_token = newJwtToken,
                    refresh_token = newRefreshToken,
                    token_type = "Bearer",
                    expires_in = TimeSpan.FromMinutes(60).TotalSeconds
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error refreshing token");
                return StatusCode(500, "Internal server error");
            }
        }

        [HttpPost("revoke-token")]
        [Authorize]
        public async Task<IActionResult> RevokeToken([FromBody] RevokeTokenRequest request)
        {
            try
            {
                var revoked = await _jwtService.RevokeRefreshTokenAsync(request.RefreshToken);
                if (!revoked)
                {
                    return BadRequest("Invalid refresh token");
                }

                return Ok(new { message = "Token revoked successfully" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error revoking token");
                return StatusCode(500, "Internal server error");
            }
        }
    }

    public class RefreshTokenRequest
    {
        public string AccessToken { get; set; } = string.Empty;
        public string RefreshToken { get; set; } = string.Empty;
    }

    public class RevokeTokenRequest
    {
        public string RefreshToken { get; set; } = string.Empty;
    }
}