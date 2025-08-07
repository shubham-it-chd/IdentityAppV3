using System.ComponentModel.DataAnnotations;

namespace IdentityAppV3.Models
{
    /// <summary>
    /// Represents SAML2 authentication audit log
    /// </summary>
    public class Saml2AuditLog
    {
        public int Id { get; set; }
        
        [Required]
        public string UserId { get; set; } = string.Empty;
        
        public ApplicationUser User { get; set; } = null!;
        
        [Required]
        public string Action { get; set; } = string.Empty; // Login, Logout, Error
        
        public string? NameId { get; set; }
        
        public string? SessionIndex { get; set; }
        
        public string? IdpEntityId { get; set; }
        
        public string? IpAddress { get; set; }
        
        public string? UserAgent { get; set; }
        
        public string? SamlRequest { get; set; }
        
        public string? SamlResponse { get; set; }
        
        public string? ErrorMessage { get; set; }
        
        public DateTime Timestamp { get; set; } = DateTime.UtcNow;
        
        public bool IsSuccess { get; set; }
        
        public string? AdditionalData { get; set; } // JSON for extra info
    }

    /// <summary>
    /// Represents SAML2 session tracking
    /// </summary>
    public class Saml2Session
    {
        public int Id { get; set; }
        
        [Required]
        public string UserId { get; set; } = string.Empty;
        
        public ApplicationUser User { get; set; } = null!;
        
        [Required]
        public string SessionIndex { get; set; } = string.Empty;
        
        [Required]
        public string NameId { get; set; } = string.Empty;
        
        public string? IdpEntityId { get; set; }
        
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        
        public DateTime? LoggedOutAt { get; set; }
        
        public bool IsActive => !LoggedOutAt.HasValue;
        
        public string? IpAddress { get; set; }
        
        public string? UserAgent { get; set; }
    }

    /// <summary>
    /// Represents trusted Identity Providers
    /// </summary>
    public class TrustedIdentityProvider
    {
        public int Id { get; set; }
        
        [Required]
        public string EntityId { get; set; } = string.Empty;
        
        [Required]
        public string Name { get; set; } = string.Empty;
        
        public string? Description { get; set; }
        
        [Required]
        public string MetadataUrl { get; set; } = string.Empty;
        
        public string? SignOnUrl { get; set; }
        
        public string? LogoutUrl { get; set; }
        
        public string? CertificateThumbprint { get; set; }
        
        public bool IsActive { get; set; } = true;
        
        public bool RequireSignedAssertions { get; set; } = true;
        
        public bool RequireSignedResponses { get; set; } = true;
        
        public string? AllowedAudiences { get; set; } // JSON array
        
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        
        public DateTime? LastMetadataRefresh { get; set; }
        
        public string? AttributeMappings { get; set; } // JSON for claim mappings
    }

    /// <summary>
    /// SAML2 configuration DTO
    /// </summary>
    public class Saml2ConfigurationDto
    {
        public string EntityId { get; set; } = string.Empty;
        public string ReturnUrl { get; set; } = string.Empty;
        public string? MetadataPath { get; set; }
        public bool RequireHttps { get; set; } = true;
        public TimeSpan TokenLifetime { get; set; } = TimeSpan.FromMinutes(30);
        public bool EnableSingleLogout { get; set; } = true;
        public string? DefaultRelayState { get; set; }
        public Dictionary<string, string> AttributeMappings { get; set; } = new();
    }

    /// <summary>
    /// SAML2 authentication result
    /// </summary>
    public class Saml2AuthenticationResult
    {
        public bool IsSuccessful { get; set; }
        public string? ErrorMessage { get; set; }
        public string? NameId { get; set; }
        public string? SessionIndex { get; set; }
        public string? IdpEntityId { get; set; }
        public Dictionary<string, string> Attributes { get; set; } = new();
        public DateTime AuthenticationTime { get; set; }
        public string? RelayState { get; set; }
    }
}