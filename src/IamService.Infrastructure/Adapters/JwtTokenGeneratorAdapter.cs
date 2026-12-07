using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using IamService.Application.Ports.Out;
using IamService.Domain.Entities;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace IamService.Infrastructure.Adapters;

public sealed class JwtTokenGeneratorAdapter : ITokenGeneratorPort
{
    private readonly JwtSettings _settings;
    private readonly IClockPort _clock;

    public JwtTokenGeneratorAdapter(IOptions<JwtSettings> settings, IClockPort clock)
    {
        _settings = settings.Value;
        _clock = clock;
    }

    public GeneratedTokenPair GenerateTokens(User user)
    {
        if (string.IsNullOrWhiteSpace(_settings.SecretKey) || _settings.SecretKey.Length < 32)
            throw new InvalidOperationException("Jwt:SecretKey must be configured and at least 32 characters long.");

        var utcNow = _clock.UtcNow;
        var accessExpires = utcNow.AddMinutes(_settings.AccessTokenExpirationMinutes);
        var refreshExpires = utcNow.AddDays(_settings.RefreshTokenExpirationDays);

        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new(JwtRegisteredClaimNames.UniqueName, user.Username),
            new(JwtRegisteredClaimNames.Email, user.Email),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new(ClaimTypes.Name, user.Username)
        };

        foreach (var role in user.Roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role.Name));
        }

        foreach (var permissionCode in user.GetPermissionCodes())
        {
            claims.Add(new Claim("permission", permissionCode));
        }

        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_settings.SecretKey));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: _settings.Issuer,
            audience: _settings.Audience,
            claims: claims,
            notBefore: utcNow,
            expires: accessExpires,
            signingCredentials: credentials);

        var accessToken = new JwtSecurityTokenHandler().WriteToken(token);
        var rawRefreshToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(64));
        var refreshTokenHash = HashRefreshToken(rawRefreshToken);

        return new GeneratedTokenPair(
            accessToken,
            accessExpires,
            rawRefreshToken,
            refreshTokenHash,
            refreshExpires);
    }

    public string HashRefreshToken(string rawRefreshToken)
    {
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes(rawRefreshToken));
        return Convert.ToHexString(bytes);
    }

    public GeneratedTwoFactorChallenge GenerateTwoFactorChallengeToken(User user)
    {
        if (string.IsNullOrWhiteSpace(_settings.SecretKey) || _settings.SecretKey.Length < 32)
            throw new InvalidOperationException("Jwt:SecretKey must be configured and at least 32 characters long.");

        var utcNow = _clock.UtcNow;
        var expiresAt = utcNow.AddMinutes(5);

        var claims = new Claim[]
        {
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()),
            new("token_use", "2fa_challenge")
        };

        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_settings.SecretKey));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: _settings.Issuer,
            audience: $"{_settings.Audience}:2fa",
            claims: claims,
            notBefore: utcNow,
            expires: expiresAt,
            signingCredentials: credentials);

        return new GeneratedTwoFactorChallenge(new JwtSecurityTokenHandler().WriteToken(token), expiresAt);
    }

    public Guid? ValidateTwoFactorChallengeToken(string token)
    {
        if (string.IsNullOrWhiteSpace(token) || string.IsNullOrWhiteSpace(_settings.SecretKey))
            return null;

        var handler = new JwtSecurityTokenHandler();
        try
        {
            var principal = handler.ValidateToken(token, new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                ValidIssuer = _settings.Issuer,
                ValidAudience = $"{_settings.Audience}:2fa",
                IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_settings.SecretKey)),
                ClockSkew = TimeSpan.FromSeconds(15),
                LifetimeValidator = (_, expires, _, _) => expires.HasValue && expires.Value > _clock.UtcNow
            }, out _);

            var tokenUse = principal.FindFirst("token_use")?.Value;
            if (!string.Equals(tokenUse, "2fa_challenge", StringComparison.Ordinal))
                return null;

            var sub = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value
                ?? principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;

            return Guid.TryParse(sub, out var userId) ? userId : null;
        }
        catch (SecurityTokenException)
        {
            return null;
        }
    }
}
