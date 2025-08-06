using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using IdentityAppV3.Models;
using System.Security.Claims;

namespace IdentityAppV3.Controllers
{
    [ApiController]
    [Route("[controller]")]
    public class HomeController : BaseController
    {
        public HomeController(UserManager<ApplicationUser> userManager, ILogger<BaseController> logger)
            : base(userManager, logger)
        {
        }

        [HttpGet]
        [AllowAnonymous]
        public IActionResult Get()
        {
            LogUserActivity("Home page accessed");
            
            return Ok(new
            {
                message = "Welcome to IdentityAppV3 - ASP.NET Core Identity with SAML2 and Cookie Authentication",
                timestamp = DateTime.UtcNow,
                authenticated = IsAuthenticated,
                user = IsAuthenticated ? GetCurrentUserInfo() : null
            });
        }

        [HttpGet("protected")]
        [Authorize]
        public IActionResult GetProtected()
        {
            LogUserActivity("Protected endpoint accessed");

            return SuccessResponse(
                data: new
                {
                    message = "This is a protected endpoint",
                    claims = CurrentUserClaims.Select(c => new { c.Type, c.Value }).ToList(),
                    sessionInfo = new
                    {
                        sessionStart = CurrentUserSessionStart,
                        loginMethod = CurrentUserLoginMethod,
                        lastUpdated = CurrentUserLastUpdated
                    }
                },
                message: "Protected resource accessed successfully"
            );
        }

        [HttpGet("saml-login")]
        [AllowAnonymous]
        public IActionResult SamlLogin()
        {
            // This will redirect to the SAML2 Identity Provider
            return Challenge("Saml2");
        }

        [HttpGet("user-profile")]
        [Authorize]
        public async Task<IActionResult> GetUserProfile()
        {
            LogUserActivity("User profile accessed");

            // Get fresh user data from database
            var user = await GetCurrentUserAsync();
            if (user == null)
            {
                return UnauthorizedResponse("User not found");
            }

            // Get fresh roles from database
            var roles = await GetCurrentUserRolesAsync();

            return SuccessResponse(
                data: new
                {
                    profile = new
                    {
                        id = user.Id,
                        userName = user.UserName,
                        email = user.Email,
                        firstName = user.FirstName,
                        lastName = user.LastName,
                        emailConfirmed = user.EmailConfirmed,
                        phoneNumber = user.PhoneNumber,
                        samlSubject = user.SamlSubject,
                        lockoutEnd = user.LockoutEnd,
                        accessFailedCount = user.AccessFailedCount
                    },
                    roles = roles,
                    claimsInfo = new
                    {
                        rolesFromClaims = CurrentUserRoles.ToList(),
                        sessionStart = CurrentUserSessionStart,
                        loginMethod = CurrentUserLoginMethod,
                        lastUpdated = CurrentUserLastUpdated
                    }
                },
                message: "User profile retrieved successfully"
            );
        }

        [HttpGet("user-roles-check")]
        [Authorize]
        public IActionResult CheckUserRoles()
        {
            LogUserActivity("User roles check");

            return SuccessResponse(
                data: new
                {
                    hasAdminRole = CurrentUserHasRole("Admin"),
                    hasUserRole = CurrentUserHasRole("User"),
                    hasAnyManagerRole = CurrentUserHasAnyRole("Manager", "Admin", "SuperAdmin"),
                    hasAllBasicRoles = CurrentUserHasAllRoles("User", "BasicAccess"),
                    allRoles = CurrentUserRoles.ToList()
                },
                message: "Role check completed"
            );
        }
    }
}