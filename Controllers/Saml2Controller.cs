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
    public class Saml2Controller : BaseController
    {
        private readonly ISaml2Service _saml2Service;

        public Saml2Controller(
            UserManager<ApplicationUser> userManager,
            ISaml2Service saml2Service,
            ILogger<BaseController> logger)
            : base(userManager, logger)
        {
            _saml2Service = saml2Service;
        }

        [HttpGet("metadata")]
        [AllowAnonymous]
        public async Task<IActionResult> GetMetadata()
        {
            try
            {
                var metadata = await _saml2Service.GenerateSpMetadataAsync();
                return Content(metadata, "application/xml");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error generating SAML2 metadata");
                return StatusCode(500, "Error generating metadata");
            }
        }

        [HttpGet("sessions")]
        [Authorize]
        public async Task<IActionResult> GetActiveSessions()
        {
            try
            {
                if (string.IsNullOrEmpty(CurrentUserId))
                    return UnauthorizedResponse();

                LogUserActivity("SAML2 sessions requested");

                var sessions = await _saml2Service.GetActiveSessionsAsync(CurrentUserId);
                
                return SuccessResponse(
                    data: sessions.Select(s => new
                    {
                        id = s.Id,
                        sessionIndex = s.SessionIndex,
                        nameId = s.NameId,
                        idpEntityId = s.IdpEntityId,
                        createdAt = s.CreatedAt,
                        ipAddress = s.IpAddress,
                        userAgent = s.UserAgent,
                        isActive = s.IsActive
                    }),
                    message: "Active SAML2 sessions retrieved"
                );
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving SAML2 sessions for user {UserId}", CurrentUserId);
                return StatusCode(500, "Error retrieving sessions");
            }
        }

        [HttpPost("sessions/{sessionIndex}/end")]
        [Authorize]
        public async Task<IActionResult> EndSession(string sessionIndex)
        {
            try
            {
                LogUserActivity("SAML2 session end requested", new { sessionIndex });

                var success = await _saml2Service.EndSessionAsync(sessionIndex);
                
                if (success)
                {
                    return SuccessResponse(message: "Session ended successfully");
                }
                
                return BadRequest(new { error = "Session not found or already ended" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error ending SAML2 session {SessionIndex}", sessionIndex);
                return StatusCode(500, "Error ending session");
            }
        }

        [HttpPost("sessions/end-all")]
        [Authorize]
        public async Task<IActionResult> EndAllSessions()
        {
            try
            {
                if (string.IsNullOrEmpty(CurrentUserId))
                    return UnauthorizedResponse();

                LogUserActivity("SAML2 end all sessions requested");

                var success = await _saml2Service.EndAllUserSessionsAsync(CurrentUserId);
                
                if (success)
                {
                    return SuccessResponse(message: "All sessions ended successfully");
                }
                
                return BadRequest(new { error = "Failed to end sessions" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error ending all SAML2 sessions for user {UserId}", CurrentUserId);
                return StatusCode(500, "Error ending sessions");
            }
        }

        [HttpGet("audit-logs")]
        [Authorize(Roles = "Admin,SecurityAdmin")]
        public async Task<IActionResult> GetAuditLogs(
            [FromQuery] string? userId = null,
            [FromQuery] string? action = null,
            [FromQuery] DateTime? fromDate = null,
            [FromQuery] DateTime? toDate = null,
            [FromQuery] int page = 1,
            [FromQuery] int pageSize = 50)
        {
            try
            {
                LogUserActivity("SAML2 audit logs requested", new { userId, action, fromDate, toDate, page, pageSize });

                // This would typically be implemented in the service layer
                return SuccessResponse(
                    data: new
                    {
                        logs = new List<object>(), // Placeholder
                        page,
                        pageSize,
                        totalCount = 0
                    },
                    message: "Audit logs retrieved"
                );
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving SAML2 audit logs");
                return StatusCode(500, "Error retrieving audit logs");
            }
        }

        [HttpPost("validate-idp")]
        [Authorize(Roles = "Admin")]
        public async Task<IActionResult> ValidateIdentityProvider([FromBody] ValidateIdpRequest request)
        {
            try
            {
                LogUserActivity("SAML2 IdP validation requested", new { entityId = request.EntityId });

                var isValid = await _saml2Service.ValidateIdpAsync(request.EntityId);
                
                return SuccessResponse(
                    data: new { isValid, entityId = request.EntityId },
                    message: isValid ? "Identity Provider is valid" : "Identity Provider is not trusted"
                );
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error validating IdP {EntityId}", request.EntityId);
                return StatusCode(500, "Error validating Identity Provider");
            }
        }

        [HttpPost("refresh-metadata")]
        [Authorize(Roles = "Admin")]
        public async Task<IActionResult> RefreshMetadata([FromBody] RefreshMetadataRequest request)
        {
            try
            {
                LogUserActivity("SAML2 metadata refresh requested", new { entityId = request.EntityId });

                var success = await _saml2Service.RefreshIdpMetadataAsync(request.EntityId);
                
                if (success)
                {
                    return SuccessResponse(message: "Metadata refreshed successfully");
                }
                
                return BadRequest(new { error = "Failed to refresh metadata" });
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error refreshing metadata for IdP {EntityId}", request.EntityId);
                return StatusCode(500, "Error refreshing metadata");
            }
        }

        [HttpGet("configuration")]
        [Authorize(Roles = "Admin")]
        public IActionResult GetConfiguration()
        {
            try
            {
                LogUserActivity("SAML2 configuration requested");

                var config = HttpContext.RequestServices.GetRequiredService<IConfiguration>();
                var samlConfig = config.GetSection("Sustainsys.Saml2");

                var configData = new
                {
                    spOptions = new
                    {
                        entityId = samlConfig["SPOptions:EntityId"],
                        returnUrl = samlConfig["SPOptions:ReturnUrl"]
                    },
                    identityProviders = samlConfig.GetSection("IdentityProviders").GetChildren()
                        .Select(idp => new
                        {
                            entityId = idp["EntityId"],
                            signOnUrl = idp["SignOnUrl"],
                            allowUnsolicitedAuthnResponse = idp["AllowUnsolicitedAuthnResponse"]
                        }).ToList()
                };

                return SuccessResponse(
                    data: configData,
                    message: "SAML2 configuration retrieved"
                );
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving SAML2 configuration");
                return StatusCode(500, "Error retrieving configuration");
            }
        }

        [HttpGet("health")]
        [AllowAnonymous]
        public async Task<IActionResult> HealthCheck()
        {
            try
            {
                var health = new
                {
                    status = "healthy",
                    timestamp = DateTime.UtcNow,
                    services = new
                    {
                        saml2Service = "operational",
                        database = "operational" // You could check DB connectivity here
                    }
                };

                return Ok(health);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "SAML2 health check failed");
                return StatusCode(500, new
                {
                    status = "unhealthy",
                    timestamp = DateTime.UtcNow,
                    error = ex.Message
                });
            }
        }
    }

    public class ValidateIdpRequest
    {
        public string EntityId { get; set; } = string.Empty;
    }

    public class RefreshMetadataRequest
    {
        public string EntityId { get; set; } = string.Empty;
    }
}