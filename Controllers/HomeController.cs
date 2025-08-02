using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;

namespace IdentityAppV3.Controllers
{
    [ApiController]
    [Route("[controller]")]
    public class HomeController : ControllerBase
    {
        private readonly ILogger<HomeController> _logger;

        public HomeController(ILogger<HomeController> logger)
        {
            _logger = logger;
        }

        [HttpGet]
        [AllowAnonymous]
        public IActionResult Get()
        {
            return Ok(new
            {
                message = "Welcome to IdentityAppV3 - ASP.NET Core Identity with SAML2 and JWT",
                timestamp = DateTime.UtcNow,
                authenticated = User.Identity?.IsAuthenticated ?? false
            });
        }

        [HttpGet("protected")]
        [Authorize]
        public IActionResult GetProtected()
        {
            var userId = User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            var email = User.FindFirst(ClaimTypes.Email)?.Value;
            var roles = User.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();

            return Ok(new
            {
                message = "This is a protected endpoint",
                userId = userId,
                email = email,
                roles = roles,
                claims = User.Claims.Select(c => new { c.Type, c.Value }).ToList(),
                timestamp = DateTime.UtcNow
            });
        }

        [HttpGet("saml-login")]
        [AllowAnonymous]
        public IActionResult SamlLogin()
        {
            // This will redirect to the SAML2 Identity Provider
            return Challenge("Saml2");
        }
    }
}