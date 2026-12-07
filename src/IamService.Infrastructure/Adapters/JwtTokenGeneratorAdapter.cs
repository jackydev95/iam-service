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
}
