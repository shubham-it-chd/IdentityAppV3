using IdentityAppV3.Models;

namespace IdentityAppV3.Services
{
    public interface ISaml2Service
    {
        /// <summary>
        /// Process SAML2 authentication response
        /// </summary>
        Task<Saml2AuthenticationResult> ProcessAuthenticationAsync(
            string samlResponse, 
            string? relayState = null);

        /// <summary>
        /// Create SAML2 session tracking
        /// </summary>
        Task<bool> CreateSessionAsync(
            string userId, 
            string sessionIndex, 
            string nameId, 
            string? idpEntityId = null);

        /// <summary>
        /// End SAML2 session
        /// </summary>
        Task<bool> EndSessionAsync(string sessionIndex);

        /// <summary>
        /// End all user sessions
        /// </summary>
        Task<bool> EndAllUserSessionsAsync(string userId);

        /// <summary>
        /// Get active sessions for user
        /// </summary>
        Task<IEnumerable<Saml2Session>> GetActiveSessionsAsync(string userId);

        /// <summary>
        /// Log SAML2 audit event
        /// </summary>
        Task LogAuditEventAsync(
            string action, 
            string? userId = null, 
            string? nameId = null,
            string? sessionIndex = null,
            string? idpEntityId = null,
            bool isSuccess = true,
            string? errorMessage = null,
            string? additionalData = null);

        /// <summary>
        /// Validate trusted Identity Provider
        /// </summary>
        Task<bool> ValidateIdpAsync(string entityId);

        /// <summary>
        /// Get attribute mappings for IdP
        /// </summary>
        Task<Dictionary<string, string>> GetAttributeMappingsAsync(string entityId);

        /// <summary>
        /// Refresh IdP metadata
        /// </summary>
        Task<bool> RefreshIdpMetadataAsync(string entityId);

        /// <summary>
        /// Generate logout request
        /// </summary>
        Task<string> GenerateLogoutRequestAsync(string nameId, string sessionIndex, string idpEntityId);

        /// <summary>
        /// Process logout response
        /// </summary>
        Task<bool> ProcessLogoutResponseAsync(string logoutResponse);

        /// <summary>
        /// Validate SAML2 signature
        /// </summary>
        Task<bool> ValidateSignatureAsync(string samlDocument, string entityId);

        /// <summary>
        /// Get SAML2 metadata for this service provider
        /// </summary>
        Task<string> GenerateSpMetadataAsync();
    }
}