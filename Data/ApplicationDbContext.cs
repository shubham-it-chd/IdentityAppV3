using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using IdentityAppV3.Models;

namespace IdentityAppV3.Data
{
    public class ApplicationDbContext : IdentityDbContext<ApplicationUser>
    {
        public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
            : base(options)
        {
        }

        public DbSet<RefreshToken> RefreshTokens { get; set; }
        public DbSet<JwtToken> JwtTokens { get; set; }
        public DbSet<Saml2AuditLog> Saml2AuditLogs { get; set; }
        public DbSet<Saml2Session> Saml2Sessions { get; set; }
        public DbSet<TrustedIdentityProvider> TrustedIdentityProviders { get; set; }

        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);

            // Configure RefreshToken entity
            builder.Entity<RefreshToken>(entity =>
            {
                entity.HasKey(e => e.Id);
                entity.Property(e => e.Token).IsRequired().HasMaxLength(500);
                entity.Property(e => e.UserId).IsRequired();
                entity.HasOne(e => e.User)
                      .WithMany(u => u.RefreshTokens)
                      .HasForeignKey(e => e.UserId)
                      .OnDelete(DeleteBehavior.Cascade);
                entity.HasIndex(e => e.Token).IsUnique();
            });

            // Configure JwtToken entity
            builder.Entity<JwtToken>(entity =>
            {
                entity.HasKey(e => e.Id);
                entity.Property(e => e.Token).IsRequired();
                entity.Property(e => e.UserId).IsRequired();
                entity.HasOne(e => e.User)
                      .WithMany()
                      .HasForeignKey(e => e.UserId)
                      .OnDelete(DeleteBehavior.Cascade);
            });

            // Configure Saml2AuditLog entity
            builder.Entity<Saml2AuditLog>(entity =>
            {
                entity.HasKey(e => e.Id);
                entity.Property(e => e.Action).IsRequired().HasMaxLength(100);
                entity.Property(e => e.UserId).IsRequired().HasMaxLength(450);
                entity.Property(e => e.NameId).HasMaxLength(500);
                entity.Property(e => e.SessionIndex).HasMaxLength(500);
                entity.Property(e => e.IdpEntityId).HasMaxLength(500);
                entity.Property(e => e.IpAddress).HasMaxLength(45);
                entity.Property(e => e.UserAgent).HasMaxLength(1000);
                entity.Property(e => e.ErrorMessage).HasMaxLength(2000);
                entity.HasOne(e => e.User)
                      .WithMany()
                      .HasForeignKey(e => e.UserId)
                      .OnDelete(DeleteBehavior.Cascade);
                entity.HasIndex(e => e.Timestamp);
                entity.HasIndex(e => new { e.UserId, e.Timestamp });
            });

            // Configure Saml2Session entity
            builder.Entity<Saml2Session>(entity =>
            {
                entity.HasKey(e => e.Id);
                entity.Property(e => e.UserId).IsRequired().HasMaxLength(450);
                entity.Property(e => e.SessionIndex).IsRequired().HasMaxLength(500);
                entity.Property(e => e.NameId).IsRequired().HasMaxLength(500);
                entity.Property(e => e.IdpEntityId).HasMaxLength(500);
                entity.Property(e => e.IpAddress).HasMaxLength(45);
                entity.Property(e => e.UserAgent).HasMaxLength(1000);
                entity.HasOne(e => e.User)
                      .WithMany()
                      .HasForeignKey(e => e.UserId)
                      .OnDelete(DeleteBehavior.Cascade);
                entity.HasIndex(e => e.SessionIndex).IsUnique();
                entity.HasIndex(e => new { e.UserId, e.IsActive });
                entity.Property(e => e.IsActive).HasComputedColumnSql("[LoggedOutAt] IS NULL");
            });

            // Configure TrustedIdentityProvider entity
            builder.Entity<TrustedIdentityProvider>(entity =>
            {
                entity.HasKey(e => e.Id);
                entity.Property(e => e.EntityId).IsRequired().HasMaxLength(500);
                entity.Property(e => e.Name).IsRequired().HasMaxLength(200);
                entity.Property(e => e.Description).HasMaxLength(1000);
                entity.Property(e => e.MetadataUrl).IsRequired().HasMaxLength(1000);
                entity.Property(e => e.SignOnUrl).HasMaxLength(1000);
                entity.Property(e => e.LogoutUrl).HasMaxLength(1000);
                entity.Property(e => e.CertificateThumbprint).HasMaxLength(100);
                entity.HasIndex(e => e.EntityId).IsUnique();
                entity.HasIndex(e => new { e.IsActive, e.EntityId });
            });
        }
    }
}