using IamService.Application.Ports.Out;
using IamService.Infrastructure.Adapters;
using Microsoft.Extensions.Options;
using Moq;

namespace IamService.UnitTests.Infrastructure;

public sealed class SecurityAdaptersTests
{
    [Fact]
    public void PasswordHasher_HashesAndVerifiesCorrectly()
    {
        var hasher = new PasswordHasherAdapter();
        var hash = hasher.Hash("MySecretPass123");

        Assert.NotEqual("MySecretPass123", hash);
        Assert.True(hasher.Verify("MySecretPass123", hash));
        Assert.False(hasher.Verify("WrongPass123", hash));
    }

    [Fact]
    public void JwtTokenGenerator_GeneratesAccessAndRefreshTokens()
    {
        var clock = new Mock<IClockPort>();
        clock.Setup(c => c.UtcNow).Returns(IamTestFixtures.FixedUtcNow);

        var settings = Options.Create(new JwtSettings
        {
            Issuer = "IamService",
            Audience = "IamService.Clients",
            SecretKey = "SuperSecretKeyForUnitTestingThatIsLongEnough123!",
            AccessTokenExpirationMinutes = 15,
            RefreshTokenExpirationDays = 7
        });

        var generator = new JwtTokenGeneratorAdapter(settings, clock.Object);
        var perm = IamTestFixtures.CreatePermission("users:read", "Read Users", "users", "read");
        var role = IamTestFixtures.CreateRole("Admin", true, perm);
        var user = IamTestFixtures.CreateUser(roles: [role]);

        var pair = generator.GenerateTokens(user);

        Assert.False(string.IsNullOrWhiteSpace(pair.AccessToken));
        Assert.False(string.IsNullOrWhiteSpace(pair.RefreshToken));
        Assert.Equal(generator.HashRefreshToken(pair.RefreshToken), pair.RefreshTokenHash);
        Assert.Equal(IamTestFixtures.FixedUtcNow.AddMinutes(15), pair.AccessTokenExpiresAtUtc);
        Assert.Equal(IamTestFixtures.FixedUtcNow.AddDays(7), pair.RefreshTokenExpiresAtUtc);

        var challenge = generator.GenerateTwoFactorChallengeToken(user);
        Assert.Equal(user.Id, generator.ValidateTwoFactorChallengeToken(challenge.TwoFactorToken));
        Assert.Null(generator.ValidateTwoFactorChallengeToken(pair.AccessToken));
    }

    [Fact]
    public void TotpService_GeneratesVerifiesAndChecksClockDrift()
    {
        var totp = new TotpServiceAdapter();
        var secret = totp.GenerateSecretKey();
        var now = IamTestFixtures.FixedUtcNow;

        var code = totp.ComputeCode(secret, now);
        Assert.Equal(6, code.Length);
        Assert.True(totp.VerifyCode(secret, code, now));
        Assert.True(totp.VerifyCode(secret, code, now.AddSeconds(30)));
        Assert.False(totp.VerifyCode(secret, code, now.AddMinutes(5)));
        Assert.False(totp.VerifyCode(secret, "000000", now.AddMinutes(5)));

        var uri = totp.BuildOtpAuthUri("IamService", "alice@example.com", secret);
        Assert.StartsWith("otpauth://totp/", uri);
        Assert.Contains(secret, uri);

        var recoveryCodes = totp.GenerateRecoveryCodes(8);
        Assert.Equal(8, recoveryCodes.Count);
        Assert.Equal(
            totp.HashRecoveryCode(recoveryCodes[0]),
            totp.HashRecoveryCode(recoveryCodes[0].Replace("-", "").ToLowerInvariant()));
    }
}
