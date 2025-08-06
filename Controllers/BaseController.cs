using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using IdentityAppV3.Models;
using System.Security.Claims;

namespace IdentityAppV3.Controllers
{
    public abstract class BaseController : ControllerBase
    {
        protected readonly UserManager<ApplicationUser> _userManager;
        protected readonly ILogger<BaseController> _logger;

        protected BaseController(UserManager<ApplicationUser> userManager, ILogger<BaseController> logger)
        {
            _userManager = userManager;
            _logger = logger;
        }

        /// <summary>
        /// Gets the current user's ID from claims
        /// </summary>
        protected string? CurrentUserId => User?.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        /// <summary>
        /// Gets the current user's email from claims
        /// </summary>
        protected string? CurrentUserEmail => User?.FindFirst(ClaimTypes.Email)?.Value;

        /// <summary>
        /// Gets the current user's username from claims
        /// </summary>
        protected string? CurrentUserName => User?.FindFirst(ClaimTypes.Name)?.Value;

        /// <summary>
        /// Gets the current user's first name from claims
        /// </summary>
        protected string? CurrentUserFirstName => User?.FindFirst(ClaimTypes.GivenName)?.Value;

        /// <summary>
        /// Gets the current user's last name from claims
        /// </summary>
        protected string? CurrentUserLastName => User?.FindFirst(ClaimTypes.Surname)?.Value;

        /// <summary>
        /// Gets the current user's SAML subject from claims
        /// </summary>
        protected string? CurrentUserSamlSubject => User?.FindFirst("saml_subject")?.Value;

        /// <summary>
        /// Gets the current user's roles from claims
        /// </summary>
        protected IEnumerable<string> CurrentUserRoles => User?.FindAll(ClaimTypes.Role)?.Select(c => c.Value) ?? Enumerable.Empty<string>();

        /// <summary>
        /// Gets all claims for the current user
        /// </summary>
        protected IEnumerable<Claim> CurrentUserClaims => User?.Claims ?? Enumerable.Empty<Claim>();

        /// <summary>
        /// Checks if the current user is authenticated
        /// </summary>
        protected bool IsAuthenticated => User?.Identity?.IsAuthenticated ?? false;

        /// <summary>
        /// Gets the current user's login method from claims
        /// </summary>
        protected string? CurrentUserLoginMethod => User?.FindFirst("login_method")?.Value;

        /// <summary>
        /// Gets the current user's session start time from claims
        /// </summary>
        protected DateTime? CurrentUserSessionStart
        {
            get
            {
                var sessionStartClaim = User?.FindFirst("session_start")?.Value;
                return DateTime.TryParse(sessionStartClaim, out var sessionStart) ? sessionStart : null;
            }
        }

        /// <summary>
        /// Gets the current user's last update time from claims
        /// </summary>
        protected DateTime? CurrentUserLastUpdated
        {
            get
            {
                var lastUpdatedClaim = User?.FindFirst("last_updated")?.Value;
                return DateTime.TryParse(lastUpdatedClaim, out var lastUpdated) ? lastUpdated : null;
            }
        }

        /// <summary>
        /// Asynchronously gets the current ApplicationUser from the database
        /// </summary>
        /// <returns>The current ApplicationUser or null if not found/authenticated</returns>
        protected async Task<ApplicationUser?> GetCurrentUserAsync()
        {
            if (!IsAuthenticated || string.IsNullOrEmpty(CurrentUserId))
            {
                return null;
            }

            try
            {
                var user = await _userManager.FindByIdAsync(CurrentUserId);
                return user;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving current user {UserId}", CurrentUserId);
                return null;
            }
        }

        /// <summary>
        /// Asynchronously gets the current user's roles from the database
        /// </summary>
        /// <returns>List of roles or empty list if user not found</returns>
        protected async Task<IList<string>> GetCurrentUserRolesAsync()
        {
            var user = await GetCurrentUserAsync();
            if (user == null)
            {
                return new List<string>();
            }

            try
            {
                return await _userManager.GetRolesAsync(user);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving roles for current user {UserId}", CurrentUserId);
                return new List<string>();
            }
        }

        /// <summary>
        /// Checks if the current user has a specific role
        /// </summary>
        /// <param name="role">The role to check</param>
        /// <returns>True if user has the role, false otherwise</returns>
        protected bool CurrentUserHasRole(string role)
        {
            return CurrentUserRoles.Contains(role, StringComparer.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Checks if the current user has any of the specified roles
        /// </summary>
        /// <param name="roles">The roles to check</param>
        /// <returns>True if user has any of the roles, false otherwise</returns>
        protected bool CurrentUserHasAnyRole(params string[] roles)
        {
            var userRoles = CurrentUserRoles.ToList();
            return roles.Any(role => userRoles.Contains(role, StringComparer.OrdinalIgnoreCase));
        }

        /// <summary>
        /// Checks if the current user has all of the specified roles
        /// </summary>
        /// <param name="roles">The roles to check</param>
        /// <returns>True if user has all of the roles, false otherwise</returns>
        protected bool CurrentUserHasAllRoles(params string[] roles)
        {
            var userRoles = CurrentUserRoles.ToList();
            return roles.All(role => userRoles.Contains(role, StringComparer.OrdinalIgnoreCase));
        }

        /// <summary>
        /// Gets a specific claim value for the current user
        /// </summary>
        /// <param name="claimType">The type of claim to retrieve</param>
        /// <returns>The claim value or null if not found</returns>
        protected string? GetCurrentUserClaim(string claimType)
        {
            return User?.FindFirst(claimType)?.Value;
        }

        /// <summary>
        /// Gets all claim values for a specific claim type for the current user
        /// </summary>
        /// <param name="claimType">The type of claims to retrieve</param>
        /// <returns>Enumerable of claim values</returns>
        protected IEnumerable<string> GetCurrentUserClaims(string claimType)
        {
            return User?.FindAll(claimType)?.Select(c => c.Value) ?? Enumerable.Empty<string>();
        }

        /// <summary>
        /// Creates a standardized user info object from current user claims
        /// </summary>
        /// <returns>Anonymous object with user information</returns>
        protected object GetCurrentUserInfo()
        {
            return new
            {
                id = CurrentUserId,
                email = CurrentUserEmail,
                userName = CurrentUserName,
                firstName = CurrentUserFirstName,
                lastName = CurrentUserLastName,
                samlSubject = CurrentUserSamlSubject,
                roles = CurrentUserRoles.ToList(),
                loginMethod = CurrentUserLoginMethod,
                sessionStart = CurrentUserSessionStart,
                lastUpdated = CurrentUserLastUpdated,
                isAuthenticated = IsAuthenticated
            };
        }

        /// <summary>
        /// Logs user activity with consistent format
        /// </summary>
        /// <param name="action">The action being performed</param>
        /// <param name="additionalInfo">Additional information to log</param>
        protected void LogUserActivity(string action, object? additionalInfo = null)
        {
            if (additionalInfo != null)
            {
                _logger.LogInformation("User {UserId} ({Email}) performed action: {Action} with data: {@AdditionalInfo}",
                    CurrentUserId, CurrentUserEmail, action, additionalInfo);
            }
            else
            {
                _logger.LogInformation("User {UserId} ({Email}) performed action: {Action}",
                    CurrentUserId, CurrentUserEmail, action);
            }
        }

        /// <summary>
        /// Returns unauthorized result with consistent format
        /// </summary>
        /// <param name="message">Optional custom message</param>
        /// <returns>Unauthorized result</returns>
        protected IActionResult UnauthorizedResponse(string? message = null)
        {
            return Unauthorized(new
            {
                error = "Unauthorized",
                message = message ?? "You are not authorized to access this resource",
                timestamp = DateTime.UtcNow
            });
        }

        /// <summary>
        /// Returns forbidden result with consistent format
        /// </summary>
        /// <param name="message">Optional custom message</param>
        /// <returns>Forbidden result</returns>
        protected IActionResult ForbiddenResponse(string? message = null)
        {
            return StatusCode(403, new
            {
                error = "Forbidden",
                message = message ?? "You do not have permission to access this resource",
                timestamp = DateTime.UtcNow
            });
        }

        /// <summary>
        /// Returns success result with user info and custom data
        /// </summary>
        /// <param name="data">Custom data to include</param>
        /// <param name="message">Optional message</param>
        /// <returns>Success result</returns>
        protected IActionResult SuccessResponse(object? data = null, string? message = null)
        {
            var response = new
            {
                success = true,
                message = message,
                data = data,
                user = GetCurrentUserInfo(),
                timestamp = DateTime.UtcNow
            };

            return Ok(response);
        }
    }
}