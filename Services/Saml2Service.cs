using IdentityAppV3.Data;
using IdentityAppV3.Models;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;
using System.Text.Json;
using System.Xml;

namespace IdentityAppV3.Services
{
    public class Saml2Service : ISaml2Service
    {
        private readonly ApplicationDbContext _context;
        private readonly ILogger<Saml2Service> _logger;
        private readonly IConfiguration _configuration;
        private readonly IHttpContextAccessor _httpContextAccessor;

        public Saml2Service(
            ApplicationDbContext context, 
            ILogger<Saml2Service> logger, 
            IConfiguration configuration,
            IHttpContextAccessor httpContextAccessor)
        {
            _context = context;
            _logger = logger;
            _configuration = configuration;
            _httpContextAccessor = httpContextAccessor;
        }

        public async Task<Saml2AuthenticationResult> ProcessAuthenticationAsync(string samlResponse, string? relayState = null)
        {
            try
            {
                var result = new Saml2AuthenticationResult
                {
                    AuthenticationTime = DateTime.UtcNow,
                    RelayState = relayState
                };

                // Get current HTTP context
                var httpContext = _httpContextAccessor.HttpContext;
                if (httpContext?.User?.Identity?.IsAuthenticated != true)
                {
                    result.ErrorMessage = "No authenticated user found";
                    return result;
                }

                // Extract claims from authenticated user
                var user = httpContext.User;
                result.NameId = user.FindFirst(ClaimTypes.NameIdentifier)?.Value ??
                               user.FindFirst("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier")?.Value;
                
                result.IdpEntityId = user.FindFirst("idp_entity_id")?.Value ?? "unknown";

                // Extract all attributes
                foreach (var claim in user.Claims)
                {
                    if (!result.Attributes.ContainsKey(claim.Type))
                    {
                        result.Attributes[claim.Type] = claim.Value;
                    }
                }

                result.IsSuccessful = !string.IsNullOrEmpty(result.NameId);
                
                if (result.IsSuccessful)
                {
                    await LogAuditEventAsync("Authentication", null, result.NameId, 
                        result.SessionIndex, result.IdpEntityId, true, null, 
                        JsonSerializer.Serialize(result.Attributes));
                }

                return result;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error processing SAML2 authentication");
                await LogAuditEventAsync("Authentication", null, null, null, null, false, ex.Message);
                
                return new Saml2AuthenticationResult
                {
                    IsSuccessful = false,
                    ErrorMessage = ex.Message,
                    AuthenticationTime = DateTime.UtcNow
                };
            }
        }

        public async Task<bool> CreateSessionAsync(string userId, string sessionIndex, string nameId, string? idpEntityId = null)
        {
            try
            {
                var httpContext = _httpContextAccessor.HttpContext;
                var ipAddress = httpContext?.Connection?.RemoteIpAddress?.ToString();
                var userAgent = httpContext?.Request?.Headers?.UserAgent.ToString();

                var session = new Saml2Session
                {
                    UserId = userId,
                    SessionIndex = sessionIndex,
                    NameId = nameId,
                    IdpEntityId = idpEntityId,
                    IpAddress = ipAddress,
                    UserAgent = userAgent
                };

                _context.Saml2Sessions.Add(session);
                await _context.SaveChangesAsync();

                await LogAuditEventAsync("SessionCreated", userId, nameId, sessionIndex, idpEntityId);
                
                _logger.LogInformation("SAML2 session created for user {UserId} with session index {SessionIndex}", 
                    userId, sessionIndex);
                
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error creating SAML2 session for user {UserId}", userId);
                await LogAuditEventAsync("SessionCreated", userId, nameId, sessionIndex, idpEntityId, false, ex.Message);
                return false;
            }
        }

        public async Task<bool> EndSessionAsync(string sessionIndex)
        {
            try
            {
                var session = await _context.Saml2Sessions
                    .FirstOrDefaultAsync(s => s.SessionIndex == sessionIndex && s.IsActive);

                if (session != null)
                {
                    session.LoggedOutAt = DateTime.UtcNow;
                    await _context.SaveChangesAsync();

                    await LogAuditEventAsync("SessionEnded", session.UserId, session.NameId, 
                        sessionIndex, session.IdpEntityId);
                    
                    _logger.LogInformation("SAML2 session ended for session index {SessionIndex}", sessionIndex);
                    return true;
                }

                return false;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error ending SAML2 session {SessionIndex}", sessionIndex);
                await LogAuditEventAsync("SessionEnded", null, null, sessionIndex, null, false, ex.Message);
                return false;
            }
        }

        public async Task<bool> EndAllUserSessionsAsync(string userId)
        {
            try
            {
                var activeSessions = await _context.Saml2Sessions
                    .Where(s => s.UserId == userId && s.IsActive)
                    .ToListAsync();

                foreach (var session in activeSessions)
                {
                    session.LoggedOutAt = DateTime.UtcNow;
                }

                await _context.SaveChangesAsync();

                await LogAuditEventAsync("AllSessionsEnded", userId, null, null, null, true, 
                    $"Ended {activeSessions.Count} sessions");
                
                _logger.LogInformation("Ended {Count} SAML2 sessions for user {UserId}", 
                    activeSessions.Count, userId);
                
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error ending all SAML2 sessions for user {UserId}", userId);
                await LogAuditEventAsync("AllSessionsEnded", userId, null, null, null, false, ex.Message);
                return false;
            }
        }

        public async Task<IEnumerable<Saml2Session>> GetActiveSessionsAsync(string userId)
        {
            try
            {
                return await _context.Saml2Sessions
                    .Where(s => s.UserId == userId && s.IsActive)
                    .OrderByDescending(s => s.CreatedAt)
                    .ToListAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error retrieving active SAML2 sessions for user {UserId}", userId);
                return Enumerable.Empty<Saml2Session>();
            }
        }

        public async Task LogAuditEventAsync(string action, string? userId = null, string? nameId = null, 
            string? sessionIndex = null, string? idpEntityId = null, bool isSuccess = true, 
            string? errorMessage = null, string? additionalData = null)
        {
            try
            {
                var httpContext = _httpContextAccessor.HttpContext;
                var ipAddress = httpContext?.Connection?.RemoteIpAddress?.ToString();
                var userAgent = httpContext?.Request?.Headers?.UserAgent.ToString();

                var auditLog = new Saml2AuditLog
                {
                    Action = action,
                    UserId = userId ?? "anonymous",
                    NameId = nameId,
                    SessionIndex = sessionIndex,
                    IdpEntityId = idpEntityId,
                    IpAddress = ipAddress,
                    UserAgent = userAgent,
                    IsSuccess = isSuccess,
                    ErrorMessage = errorMessage,
                    AdditionalData = additionalData
                };

                _context.Saml2AuditLogs.Add(auditLog);
                await _context.SaveChangesAsync();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error logging SAML2 audit event: {Action}", action);
            }
        }

        public async Task<bool> ValidateIdpAsync(string entityId)
        {
            try
            {
                var idp = await _context.TrustedIdentityProviders
                    .FirstOrDefaultAsync(i => i.EntityId == entityId && i.IsActive);
                
                return idp != null;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error validating IdP {EntityId}", entityId);
                return false;
            }
        }

        public async Task<Dictionary<string, string>> GetAttributeMappingsAsync(string entityId)
        {
            try
            {
                var idp = await _context.TrustedIdentityProviders
                    .FirstOrDefaultAsync(i => i.EntityId == entityId);

                if (idp?.AttributeMappings != null)
                {
                    return JsonSerializer.Deserialize<Dictionary<string, string>>(idp.AttributeMappings) 
                           ?? new Dictionary<string, string>();
                }

                // Return default mappings
                return new Dictionary<string, string>
                {
                    ["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"] = ClaimTypes.Email,
                    ["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"] = ClaimTypes.GivenName,
                    ["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"] = ClaimTypes.Surname,
                    ["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"] = ClaimTypes.NameIdentifier
                };
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error getting attribute mappings for IdP {EntityId}", entityId);
                return new Dictionary<string, string>();
            }
        }

        public async Task<bool> RefreshIdpMetadataAsync(string entityId)
        {
            try
            {
                var idp = await _context.TrustedIdentityProviders
                    .FirstOrDefaultAsync(i => i.EntityId == entityId);

                if (idp == null) return false;

                // Here you would implement metadata refresh logic
                // This is a placeholder - in real implementation you'd:
                // 1. Fetch metadata from IdP URL
                // 2. Parse and validate metadata
                // 3. Update IdP configuration
                
                idp.LastMetadataRefresh = DateTime.UtcNow;
                await _context.SaveChangesAsync();

                await LogAuditEventAsync("MetadataRefresh", null, null, null, entityId);
                
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error refreshing metadata for IdP {EntityId}", entityId);
                await LogAuditEventAsync("MetadataRefresh", null, null, null, entityId, false, ex.Message);
                return false;
            }
        }

        public async Task<string> GenerateLogoutRequestAsync(string nameId, string sessionIndex, string idpEntityId)
        {
            try
            {
                // This is a placeholder - implement actual SAML logout request generation
                var logoutRequest = $"LogoutRequest for {nameId} with session {sessionIndex} to {idpEntityId}";
                
                await LogAuditEventAsync("LogoutRequestGenerated", null, nameId, sessionIndex, idpEntityId);
                
                return logoutRequest;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error generating logout request");
                await LogAuditEventAsync("LogoutRequestGenerated", null, nameId, sessionIndex, idpEntityId, false, ex.Message);
                return string.Empty;
            }
        }

        public async Task<bool> ProcessLogoutResponseAsync(string logoutResponse)
        {
            try
            {
                // This is a placeholder - implement actual SAML logout response processing
                await LogAuditEventAsync("LogoutResponseProcessed");
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error processing logout response");
                await LogAuditEventAsync("LogoutResponseProcessed", null, null, null, null, false, ex.Message);
                return false;
            }
        }

        public async Task<bool> ValidateSignatureAsync(string samlDocument, string entityId)
        {
            try
            {
                // This is a placeholder - implement actual signature validation
                // You would use the certificate from TrustedIdentityProvider
                await LogAuditEventAsync("SignatureValidation", null, null, null, entityId);
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error validating SAML signature for IdP {EntityId}", entityId);
                await LogAuditEventAsync("SignatureValidation", null, null, null, entityId, false, ex.Message);
                return false;
            }
        }

        public async Task<string> GenerateSpMetadataAsync()
        {
            try
            {
                var config = _configuration.GetSection("Sustainsys.Saml2");
                var entityId = config["SPOptions:EntityId"] ?? "https://localhost:5001";
                var returnUrl = config["SPOptions:ReturnUrl"] ?? "https://localhost:5001/Auth/saml2-callback";

                // This is a placeholder - implement actual SP metadata generation
                var metadata = $@"<?xml version=""1.0"" encoding=""UTF-8""?>
<EntityDescriptor entityID=""{entityId}"" xmlns=""urn:oasis:names:tc:SAML:2.0:metadata"">
  <SPSSODescriptor protocolSupportEnumeration=""urn:oasis:names:tc:SAML:2.0:protocol"">
    <AssertionConsumerService index=""0"" isDefault=""true"" 
                             Binding=""urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST""
                             Location=""{returnUrl}"" />
  </SPSSODescriptor>
</EntityDescriptor>";

                await LogAuditEventAsync("MetadataGenerated");
                return metadata;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error generating SP metadata");
                await LogAuditEventAsync("MetadataGenerated", null, null, null, null, false, ex.Message);
                return string.Empty;
            }
        }
    }
}