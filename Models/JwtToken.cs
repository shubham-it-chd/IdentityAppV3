using System.ComponentModel.DataAnnotations;

namespace IdentityAppV3.Models
{
    public class JwtToken
    {
        public int Id { get; set; }
        
        [Required]
        public string Token { get; set; } = string.Empty;
        
        [Required]
        public string UserId { get; set; } = string.Empty;
        
        public ApplicationUser User { get; set; } = null!;
        
        public DateTime Created { get; set; }
        
        public DateTime Expires { get; set; }
        
        public bool IsExpired => DateTime.UtcNow >= Expires;
        
        public DateTime? Revoked { get; set; }
        
        public bool IsActive => Revoked == null && !IsExpired;
        
        public string? TokenType { get; set; } = "Bearer";
    }
}