# IdentityAppV3 - ASP.NET Core Identity with SAML2 and JWT

This application demonstrates ASP.NET Core Identity integration with SAML2 authentication using Sustainsys.Saml2, along with JWT token generation and database storage for both access tokens and refresh tokens.

## Features

- **ASP.NET Core Identity**: User management and authentication
- **SAML2 Authentication**: Integration with Identity Providers using Sustainsys.Saml2
- **JWT Token Generation**: Custom JWT tokens with user claims
- **Token Persistence**: JWT and refresh tokens stored in database
- **Token Refresh**: Secure token refresh mechanism
- **Role-based Authorization**: Support for user roles and claims

## Project Structure

```
IdentityAppV3/
├── Controllers/
│   ├── AuthController.cs          # SAML2 callback and token management
│   └── HomeController.cs          # Sample endpoints
├── Data/
│   └── ApplicationDbContext.cs    # Entity Framework context
├── Models/
│   ├── ApplicationUser.cs         # Extended Identity user
│   ├── JwtToken.cs               # JWT token entity
│   └── RefreshToken.cs           # Refresh token entity
├── Services/
│   ├── IJwtService.cs            # JWT service interface
│   └── JwtService.cs             # JWT service implementation
├── Program.cs                    # Application configuration
├── appsettings.json             # Production configuration
└── appsettings.Development.json # Development configuration
```

## Setup Instructions

### 1. Database Configuration

Update the connection string in `appsettings.json` or `appsettings.Development.json`:

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=IdentityAppV3;Trusted_Connection=true;MultipleActiveResultSets=true"
  }
}
```

### 2. JWT Configuration

Configure JWT settings in `appsettings.json`:

```json
{
  "JwtSettings": {
    "Secret": "YourVerySecureSecretKeyThatIsAtLeast256BitsLong",
    "Issuer": "IdentityAppV3",
    "Audience": "IdentityAppV3",
    "ExpiryInMinutes": "60",
    "RefreshTokenExpiryInDays": "7"
  }
}
```

### 3. SAML2 Configuration

Configure your Identity Provider settings in `appsettings.json`:

```json
{
  "Sustainsys.Saml2": {
    "SPOptions": {
      "EntityId": "https://localhost:5001",
      "ReturnUrl": "https://localhost:5001/Auth/saml2-callback"
    },
    "IdentityProviders": [
      {
        "EntityId": "https://your-idp.com/saml/metadata",
        "SignOnUrl": "https://your-idp.com/saml/sso",
        "AllowUnsolicitedAuthnResponse": true,
        "Binding": "HttpRedirect"
      }
    ]
  }
}
```

### 4. Install Dependencies

```bash
dotnet restore
```

### 5. Run Database Migrations

The application will automatically create the database on first run, or you can run migrations manually:

```bash
dotnet ef migrations add InitialCreate
dotnet ef database update
```

### 6. Run the Application

```bash
dotnet run
```

## API Endpoints

### Public Endpoints

- `GET /Home` - Welcome message
- `GET /Home/saml-login` - Initiate SAML2 login
- `GET /Auth/saml2-callback` - SAML2 callback endpoint (automatic)
- `POST /Auth/refresh-token` - Refresh JWT token

### Protected Endpoints

- `GET /Home/protected` - Protected endpoint requiring JWT authentication
- `POST /Auth/revoke-token` - Revoke refresh token

## Authentication Flow

1. **SAML2 Login**: User accesses `/Home/saml-login` and is redirected to IdP
2. **IdP Authentication**: User authenticates with the Identity Provider
3. **SAML2 Callback**: IdP redirects back to `/Auth/saml2-callback`
4. **User Creation/Update**: Application creates or updates user based on SAML claims
5. **JWT Generation**: Application generates JWT and refresh tokens
6. **Token Storage**: Tokens are stored in the database
7. **API Access**: Client uses JWT token for subsequent API calls

## Token Management

### JWT Token Structure

The JWT token includes the following claims:
- `sub`: User ID
- `email`: User email
- `given_name`: First name
- `family_name`: Last name
- `saml_subject`: SAML NameIdentifier
- `role`: User roles
- `jti`: JWT ID for tracking

### Token Refresh

When the JWT token expires, use the refresh token to get a new one:

```http
POST /Auth/refresh-token
Content-Type: application/json

{
  "accessToken": "expired-jwt-token",
  "refreshToken": "valid-refresh-token"
}
```

### Token Revocation

To revoke a refresh token:

```http
POST /Auth/revoke-token
Authorization: Bearer {jwt-token}
Content-Type: application/json

{
  "refreshToken": "token-to-revoke"
}
```

## Security Considerations

1. **JWT Secret**: Use a strong, randomly generated secret (minimum 256 bits)
2. **HTTPS**: Always use HTTPS in production
3. **Token Expiry**: Configure appropriate token expiry times
4. **Refresh Token Rotation**: Implement refresh token rotation for additional security
5. **Certificate Validation**: Properly validate SAML2 certificates in production
6. **CORS**: Configure CORS policies appropriately for your frontend

## Development Notes

- The application uses Entity Framework Core with SQL Server
- SAML2 configuration needs to be updated with your actual Identity Provider details
- In development, certificate validation might need special handling
- Logging is configured to provide detailed information in development mode

## Production Deployment

Before deploying to production:

1. Update SAML2 configuration with production IdP details
2. Configure proper SSL certificates
3. Update JWT secret and other sensitive configuration
4. Set up proper database connection strings
5. Configure appropriate logging levels
6. Implement proper error handling and monitoring