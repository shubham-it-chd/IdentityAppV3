using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using IdentityAppV3.Models;
using IdentityAppV3.Services;
using System.Security.Claims;

namespace IdentityAppV3.Controllers
{
    [ApiController]
    [Route("[controller]")]
    public class AuthController : BaseController
    {
        private readonly SignInManager<ApplicationUser> _signInManager;
        private readonly IJwtService _jwtService;
        private readonly ISaml2Service _saml2Service;

        public AuthController(
            UserManager<ApplicationUser> userManager,
            SignInManager<ApplicationUser> signInManager,
            IJwtService jwtService,
            ISaml2Service saml2Service,
            ILogger<BaseController> logger)
            : base(userManager, logger)
        {
            _signInManager = signInManager;
            _jwtService = jwtService;
            _saml2Service = saml2Service;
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

                // Create claims for cookie authentication
                var roles = await _userManager.GetRolesAsync(applicationUser);
                var claims = new List<Claim>
                {
                    new Claim(ClaimTypes.NameIdentifier, applicationUser.Id),
                    new Claim(ClaimTypes.Name, applicationUser.UserName ?? ""),
                    new Claim(ClaimTypes.Email, applicationUser.Email ?? ""),
                    new Claim("sub", applicationUser.Id),
                    new Claim("session_start", DateTime.UtcNow.ToString("O")),
                    new Claim("last_updated", DateTime.UtcNow.ToString("O")),
                    new Claim("user_agent", HttpContext.Request.Headers.UserAgent.ToString()),
                    new Claim("login_method", "SAML2")
                };

                // Add user properties
                if (!string.IsNullOrEmpty(applicationUser.FirstName))
                    claims.Add(new Claim(ClaimTypes.GivenName, applicationUser.FirstName));
                
                if (!string.IsNullOrEmpty(applicationUser.LastName))
                    claims.Add(new Claim(ClaimTypes.Surname, applicationUser.LastName));

                if (!string.IsNullOrEmpty(applicationUser.SamlSubject))
                    claims.Add(new Claim("saml_subject", applicationUser.SamlSubject));

                // Add roles
                foreach (var role in roles)
                {
                    claims.Add(new Claim(ClaimTypes.Role, role));
                }

                // Create claims identity and sign in with cookie
                var claimsIdentity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
                var claimsPrincipal = new ClaimsPrincipal(claimsIdentity);

                var authProperties = new AuthenticationProperties
                {
                    IsPersistent = true,
                    ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(60),
                    IssuedUtc = DateTimeOffset.UtcNow
                };

                await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, claimsPrincipal, authProperties);

                // Create SAML2 session tracking
                var sessionIndex = Guid.NewGuid().ToString();
                var idpEntityId = user.FindFirst("idp_entity_id")?.Value;
                await _saml2Service.CreateSessionAsync(applicationUser.Id, sessionIndex, nameIdentifier ?? email, idpEntityId);

                // Log SAML2 audit event
                await _saml2Service.LogAuditEventAsync("Login", applicationUser.Id, nameIdentifier, 
                    sessionIndex, idpEntityId, true, null, email);

                _logger.LogInformation("Successfully signed in user {Email} with cookie authentication", email);

                // Return success response
                return Ok(new
                {
                    message = "Authentication successful",
                    user = new
                    {
                        id = applicationUser.Id,
                        email = applicationUser.Email,
                        firstName = applicationUser.FirstName,
                        lastName = applicationUser.LastName
                    },
                    authenticated = true,
                    sessionIndex = sessionIndex,
                    timestamp = DateTime.UtcNow
                });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error processing SAML2 callback");
                return StatusCode(500, "Internal server error");
            }
        }

        [HttpPost("logout")]
        [Authorize]
        public async Task<IActionResult> Logout()
        {
            try
            {
                LogUserActivity("Logout");

                // End all SAML2 sessions for user
                if (!string.IsNullOrEmpty(CurrentUserId))
                {
                    await _saml2Service.EndAllUserSessionsAsync(CurrentUserId);
                    await _saml2Service.LogAuditEventAsync("Logout", CurrentUserId, null, null, null, true);
                }

                await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);

                return SuccessResponse(message: "Logout successful");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during logout for user {UserId}", CurrentUserId);
                await _saml2Service.LogAuditEventAsync("Logout", CurrentUserId, null, null, null, false, ex.Message);
                return StatusCode(500, "Internal server error");
            }
        }

        [HttpGet("access-denied")]
        [AllowAnonymous]
        public IActionResult AccessDenied()
        {
            _logger.LogWarning("Access denied endpoint accessed");
            
            return Ok(new
            {
                message = "Access denied",
                error = "You do not have permission to access this resource",
                timestamp = DateTime.UtcNow
            });
        }
    }
}