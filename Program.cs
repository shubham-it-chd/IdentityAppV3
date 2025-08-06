using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authentication.Cookies;
using System.Security.Claims;
using Sustainsys.Saml2;
using Sustainsys.Saml2.Metadata;
using Sustainsys.Saml2.AspNetCore2;
using IdentityAppV3.Data;
using IdentityAppV3.Models;
using IdentityAppV3.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container
var connectionString = builder.Configuration.GetConnectionString("DefaultConnection") 
    ?? throw new InvalidOperationException("Connection string 'DefaultConnection' not found.");

builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlServer(connectionString));

builder.Services.AddDatabaseDeveloperPageExceptionFilter();

// Add Identity services
builder.Services.AddIdentity<ApplicationUser, IdentityRole>(options =>
{
    options.SignIn.RequireConfirmedAccount = false;
    options.SignIn.RequireConfirmedEmail = false;
    options.Password.RequireDigit = false;
    options.Password.RequiredLength = 6;
    options.Password.RequireNonAlphanumeric = false;
    options.Password.RequireUppercase = false;
    options.Password.RequireLowercase = false;
})
.AddEntityFrameworkStores<ApplicationDbContext>()
.AddDefaultTokenProviders();

// Add Cookie Authentication
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
})
.AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options =>
{
    options.LoginPath = "/Home/saml-login";
    options.LogoutPath = "/Auth/logout";
    options.AccessDeniedPath = "/Auth/access-denied";
    options.ExpireTimeSpan = TimeSpan.FromMinutes(60);
    options.SlidingExpiration = true;
    options.Cookie.Name = "IdentityAppV3.Auth";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
    options.Cookie.SameSite = SameSiteMode.Lax;
    
    options.Events = new CookieAuthenticationEvents
    {
        OnSigningIn = async context =>
        {
            var logger = context.HttpContext.RequestServices.GetRequiredService<ILogger<Program>>();
            logger.LogInformation("Cookie Authentication - OnSigningIn: User {UserId} signing in at {Time}", 
                context.Principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? "Unknown", 
                DateTime.UtcNow);
        },
        
        OnSignedIn = async context =>
        {
            var logger = context.HttpContext.RequestServices.GetRequiredService<ILogger<Program>>();
            logger.LogInformation("Cookie Authentication - OnSignedIn: User {UserId} signed in successfully at {Time}", 
                context.Principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? "Unknown", 
                DateTime.UtcNow);
        },
        
        OnSigningOut = async context =>
        {
            var logger = context.HttpContext.RequestServices.GetRequiredService<ILogger<Program>>();
            logger.LogInformation("Cookie Authentication - OnSigningOut: User signing out at {Time}", 
                DateTime.UtcNow);
        },
        
        OnValidatePrincipal = async context =>
        {
            var logger = context.HttpContext.RequestServices.GetRequiredService<ILogger<Program>>();
            var userId = context.Principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            
            if (!string.IsNullOrEmpty(userId))
            {
                var userManager = context.HttpContext.RequestServices.GetRequiredService<UserManager<ApplicationUser>>();
                var user = await userManager.FindByIdAsync(userId);
                
                // 1. USER EXISTENCE & STATUS VALIDATION
                if (user == null)
                {
                    logger.LogWarning("OnValidatePrincipal: User {UserId} not found, rejecting principal", userId);
                    context.RejectPrincipal();
                    return;
                }
                
                // 2. USER ACCOUNT STATUS CHECKS
                if (user.LockoutEnd.HasValue && user.LockoutEnd > DateTimeOffset.UtcNow)
                {
                    logger.LogWarning("OnValidatePrincipal: User {UserId} is locked out until {LockoutEnd}", userId, user.LockoutEnd);
                    context.RejectPrincipal();
                    return;
                }
                
                // 3. REFRESH USER CLAIMS (if they've changed since login)
                var currentRoles = await userManager.GetRolesAsync(user);
                var existingRoles = context.Principal.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();
                
                bool shouldRefreshClaims = false;
                
                // Check if roles have changed
                if (!currentRoles.OrderBy(r => r).SequenceEqual(existingRoles.OrderBy(r => r)))
                {
                    shouldRefreshClaims = true;
                    logger.LogInformation("OnValidatePrincipal: User {UserId} roles changed, refreshing claims", userId);
                }
                
                // Check if user profile has been updated (compare timestamps if available)
                var lastUpdatedClaim = context.Principal.FindFirst("last_updated")?.Value;
                if (DateTime.TryParse(lastUpdatedClaim, out var lastUpdated) && 
                    user.Email != context.Principal.FindFirst(ClaimTypes.Email)?.Value)
                {
                    shouldRefreshClaims = true;
                    logger.LogInformation("OnValidatePrincipal: User {UserId} profile updated, refreshing claims", userId);
                }
                
                // 4. REFRESH CLAIMS IF NEEDED
                if (shouldRefreshClaims)
                {
                    var newClaims = new List<Claim>
                    {
                        new Claim(ClaimTypes.NameIdentifier, user.Id),
                        new Claim(ClaimTypes.Name, user.UserName ?? ""),
                        new Claim(ClaimTypes.Email, user.Email ?? ""),
                        new Claim("sub", user.Id),
                        new Claim("last_updated", DateTime.UtcNow.ToString("O"))
                    };

                    // Add user properties
                    if (!string.IsNullOrEmpty(user.FirstName))
                        newClaims.Add(new Claim(ClaimTypes.GivenName, user.FirstName));
                    
                    if (!string.IsNullOrEmpty(user.LastName))
                        newClaims.Add(new Claim(ClaimTypes.Surname, user.LastName));

                    if (!string.IsNullOrEmpty(user.SamlSubject))
                        newClaims.Add(new Claim("saml_subject", user.SamlSubject));

                    // Add current roles
                    foreach (var role in currentRoles)
                    {
                        newClaims.Add(new Claim(ClaimTypes.Role, role));
                    }
                    
                    // Replace the principal with updated claims
                    var newIdentity = new ClaimsIdentity(newClaims, context.Principal.Identity.AuthenticationType);
                    context.ReplacePrincipal(new ClaimsPrincipal(newIdentity));
                    context.ShouldRenew = true; // This will refresh the cookie
                    
                    logger.LogInformation("OnValidatePrincipal: Refreshed claims for user {UserId}", userId);
                }
                
                // 5. SECURITY VALIDATION - Check for suspicious activity
                var userAgent = context.HttpContext.Request.Headers.UserAgent.ToString();
                var ipAddress = context.HttpContext.Connection.RemoteIpAddress?.ToString();
                var lastKnownUserAgent = context.Principal.FindFirst("user_agent")?.Value;
                
                if (!string.IsNullOrEmpty(lastKnownUserAgent) && lastKnownUserAgent != userAgent)
                {
                    logger.LogWarning("OnValidatePrincipal: User {UserId} user agent changed from {OldUA} to {NewUA}", 
                        userId, lastKnownUserAgent, userAgent);
                    // Optionally reject or require re-authentication
                    // context.RejectPrincipal(); // Uncomment for strict security
                }
                
                // 6. SESSION MANAGEMENT - Extend or limit session
                var sessionStart = context.Principal.FindFirst("session_start")?.Value;
                if (DateTime.TryParse(sessionStart, out var startTime))
                {
                    var sessionDuration = DateTime.UtcNow - startTime;
                    
                    // Max session duration check (e.g., 8 hours)
                    if (sessionDuration.TotalHours > 8)
                    {
                        logger.LogInformation("OnValidatePrincipal: User {UserId} session exceeded maximum duration, rejecting", userId);
                        context.RejectPrincipal();
                        return;
                    }
                }
                
                // 7. AUDIT LOGGING - Track user activity
                logger.LogDebug("OnValidatePrincipal: User {UserId} validated successfully at {Time} from IP {IP}", 
                    userId, DateTime.UtcNow, ipAddress);
                
                // 8. CUSTOM BUSINESS RULES
                // Example: Check if user's department is still active
                // var department = context.Principal.FindFirst("department")?.Value;
                // if (!string.IsNullOrEmpty(department) && await IsDepartmentInactive(department))
                // {
                //     logger.LogWarning("OnValidatePrincipal: User {UserId} department {Department} is inactive", userId, department);
                //     context.RejectPrincipal();
                //     return;
                // }
            }
            else
            {
                logger.LogWarning("OnValidatePrincipal: No user ID found in principal, rejecting");
                context.RejectPrincipal();
            }
        },
        
        OnRedirectToLogin = async context =>
        {
            var logger = context.HttpContext.RequestServices.GetRequiredService<ILogger<Program>>();
            logger.LogInformation("Cookie Authentication - OnRedirectToLogin: Redirecting to login at {Time}", 
                DateTime.UtcNow);
            
            // Check if this is an API request
            if (context.Request.Path.StartsWithSegments("/api") || 
                context.Request.Headers.Accept.ToString().Contains("application/json"))
            {
                context.Response.StatusCode = 401;
                await context.Response.WriteAsync("Unauthorized");
                return;
            }
            
            context.Response.Redirect(context.RedirectUri);
        },
        
        OnRedirectToAccessDenied = async context =>
        {
            var logger = context.HttpContext.RequestServices.GetRequiredService<ILogger<Program>>();
            logger.LogWarning("Cookie Authentication - OnRedirectToAccessDenied: Access denied for user at {Time}", 
                DateTime.UtcNow);
            
            // Check if this is an API request
            if (context.Request.Path.StartsWithSegments("/api") || 
                context.Request.Headers.Accept.ToString().Contains("application/json"))
            {
                context.Response.StatusCode = 403;
                await context.Response.WriteAsync("Forbidden");
                return;
            }
            
            context.Response.Redirect(context.RedirectUri);
        }
    };
})
.AddSaml2(options =>
{
    var samlConfig = builder.Configuration.GetSection("Sustainsys.Saml2");
    
    // Configure Service Provider options
    options.SPOptions.EntityId = new EntityId(samlConfig["SPOptions:EntityId"] ?? "https://localhost:5001");
    options.SPOptions.ReturnUrl = new Uri(samlConfig["SPOptions:ReturnUrl"] ?? "https://localhost:5001/Auth/saml2-callback");
    
    // Add Identity Provider (this should be configured based on your actual IdP)
    var idpConfig = samlConfig.GetSection("IdentityProviders:0");
    var idp = new IdentityProvider(new EntityId(idpConfig["EntityId"] ?? "https://example.com/saml/metadata"), options.SPOptions)
    {
        AllowUnsolicitedAuthnResponse = bool.Parse(idpConfig["AllowUnsolicitedAuthnResponse"] ?? "true"),
        SingleSignOnServiceUrl = new Uri(idpConfig["SignOnUrl"] ?? "https://example.com/sso")
    };
    
    options.IdentityProviders.Add(idp);
    
    // Note: Certificate configuration should be done based on your actual IdP requirements
    // For development, certificate validation can be configured separately
});

// Add custom services
builder.Services.AddScoped<IJwtService, JwtService>();

// Add controllers
builder.Services.AddControllers();

// Add API Explorer for Swagger (optional)
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var app = builder.Build();

// Configure the HTTP request pipeline
if (app.Environment.IsDevelopment())
{
    app.UseMigrationsEndPoint();
    app.UseSwagger();
    app.UseSwaggerUI();
}
else
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();

app.UseRouting();

// Authentication and Authorization middleware
app.UseAuthentication();
app.UseAuthorization();

// Map controllers
app.MapControllers();

// Create database if it doesn't exist
using (var scope = app.Services.CreateScope())
{
    var context = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
    context.Database.EnsureCreated();
}

app.Run();