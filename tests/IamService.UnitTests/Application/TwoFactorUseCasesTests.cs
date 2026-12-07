using IamService.Application.DTOs.Commands;
using IamService.Application.Ports.Out;
using IamService.Application.UseCases.Auth;
using IamService.Domain.Entities;
using IamService.Domain.Enums;
using IamService.Domain.Exceptions;
using IamService.Domain.Repositories;
using Moq;

namespace IamService.UnitTests.Application;

public sealed class TwoFactorUseCasesTests
{
    private readonly Mock<IUserRepository> _userRepo = new();
    private readonly Mock<IRefreshTokenRepository> _refreshTokenRepo = new();
    private readonly Mock<ITwoFactorRecoveryCodeRepository> _recoveryCodeRepo = new();
    private readonly Mock<IAuditLogRepository> _auditLogRepo = new();
    private readonly Mock<IUnitOfWork> _unitOfWork = new();
    private readonly Mock<IPasswordHasherPort> _passwordHasher = new();
    private readonly Mock<ITokenGeneratorPort> _tokenGenerator = new();
    private readonly Mock<ITotpServicePort> _totpService = new();
    private readonly Mock<IClockPort> _clock = new();

    public TwoFactorUseCasesTests()
    {
        _clock.Setup(c => c.UtcNow).Returns(IamTestFixtures.FixedUtcNow);
        _unitOfWork.Setup(u => u.SaveChangesAsync(It.IsAny<CancellationToken>())).ReturnsAsync(1);
    }

    [Fact]
    public async Task EnableTwoFactor_WithValidCode_EnablesAndReturnsRecoveryCodes()
    {
        var user = IamTestFixtures.CreateUser();
        user.BeginTwoFactorSetup("JBSWY3DPEHPK3PXP", IamTestFixtures.FixedUtcNow);

        _userRepo.Setup(r => r.GetByIdAsync(user.Id, It.IsAny<CancellationToken>())).ReturnsAsync(user);
        _totpService.Setup(t => t.VerifyCode("JBSWY3DPEHPK3PXP", "123456", IamTestFixtures.FixedUtcNow)).Returns(true);
        _totpService.Setup(t => t.GenerateRecoveryCodes(8)).Returns(["AAAA-BBBB", "CCCC-DDDD"]);
        _totpService.Setup(t => t.HashRecoveryCode(It.IsAny<string>())).Returns<string>(c => $"HASH_{c}");

        var useCase = new EnableTwoFactorUseCaseImpl(
            _userRepo.Object,
            _recoveryCodeRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _totpService.Object,
            _clock.Object);

        var result = await useCase.ExecuteAsync(new EnableTwoFactorCommand(user.Id, "123456", "127.0.0.1"));

        Assert.True(user.TwoFactorEnabled);
        Assert.Equal(2, result.RecoveryCodes.Count);
        _recoveryCodeRepo.Verify(r => r.AddRangeAsync(It.IsAny<IEnumerable<TwoFactorRecoveryCode>>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Login_WhenTwoFactorEnabled_ReturnsChallengeWithoutAccessTokens()
    {
        var user = User.Restore(
            Guid.NewGuid(),
            "twofauser",
            "twofa@example.com",
            "stored-hash",
            "Two",
            "Fa",
            UserStatus.Active,
            0,
            null,
            null,
            IamTestFixtures.FixedUtcNow,
            IamTestFixtures.FixedUtcNow,
            roles: null,
            twoFactorEnabled: true,
            twoFactorSecretKey: "SECRET");

        _userRepo.Setup(r => r.GetByUsernameOrEmailAsync("twofauser", It.IsAny<CancellationToken>())).ReturnsAsync(user);
        _passwordHasher.Setup(h => h.Verify("StrongPass1", "stored-hash")).Returns(true);
        _tokenGenerator.Setup(t => t.GenerateTwoFactorChallengeToken(user)).Returns(
            new GeneratedTwoFactorChallenge("challenge-jwt", IamTestFixtures.FixedUtcNow.AddMinutes(5)));

        var useCase = new LoginUseCaseImpl(
            _userRepo.Object,
            _refreshTokenRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _passwordHasher.Object,
            _tokenGenerator.Object,
            _clock.Object);

        var result = await useCase.ExecuteAsync(new LoginCommand("twofauser", "StrongPass1", "127.0.0.1"));

        Assert.True(result.RequiresTwoFactor);
        Assert.Equal("challenge-jwt", result.TwoFactorToken);
        Assert.Null(result.AccessToken);
        Assert.Null(result.RefreshToken);
        _refreshTokenRepo.Verify(r => r.AddAsync(It.IsAny<RefreshToken>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task VerifyTwoFactorLogin_WithRecoveryCode_ConsumesCodeAndIssuesTokens()
    {
        var userId = Guid.NewGuid();
        var user = User.Restore(
            userId,
            "twofauser",
            "twofa@example.com",
            "stored-hash",
            "Two",
            "Fa",
            UserStatus.Active,
            0,
            null,
            null,
            IamTestFixtures.FixedUtcNow,
            IamTestFixtures.FixedUtcNow,
            roles: null,
            twoFactorEnabled: true,
            twoFactorSecretKey: "SECRET");

        var recoveryCode = TwoFactorRecoveryCode.CreateNew(userId, "HASH_REC1", IamTestFixtures.FixedUtcNow);

        _tokenGenerator.Setup(t => t.ValidateTwoFactorChallengeToken("challenge-jwt")).Returns(userId);
        _userRepo.Setup(r => r.GetByIdAsync(userId, It.IsAny<CancellationToken>())).ReturnsAsync(user);
        _totpService.Setup(t => t.VerifyCode("SECRET", "ABCD-EFGH", IamTestFixtures.FixedUtcNow)).Returns(false);
        _totpService.Setup(t => t.HashRecoveryCode("ABCD-EFGH")).Returns("HASH_REC1");
        _recoveryCodeRepo.Setup(r => r.GetUnusedByUserIdAsync(userId, It.IsAny<CancellationToken>())).ReturnsAsync([recoveryCode]);
        _tokenGenerator.Setup(t => t.GenerateTokens(user)).Returns(
            new GeneratedTokenPair("access", IamTestFixtures.FixedUtcNow.AddMinutes(15), "refresh", "rhash", IamTestFixtures.FixedUtcNow.AddDays(7)));

        var useCase = new VerifyTwoFactorLoginUseCaseImpl(
            _userRepo.Object,
            _refreshTokenRepo.Object,
            _recoveryCodeRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _tokenGenerator.Object,
            _totpService.Object,
            _clock.Object);

        var result = await useCase.ExecuteAsync(new VerifyTwoFactorLoginCommand("challenge-jwt", "ABCD-EFGH", "127.0.0.1"));

        Assert.False(result.RequiresTwoFactor);
        Assert.Equal("access", result.AccessToken);
        Assert.True(recoveryCode.IsUsed);
        _recoveryCodeRepo.Verify(r => r.UpdateAsync(recoveryCode, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task DisableTwoFactor_WithInvalidPassword_ThrowsUnauthorized()
    {
        var user = User.Restore(
            Guid.NewGuid(),
            "twofauser",
            "twofa@example.com",
            "stored-hash",
            "Two",
            "Fa",
            UserStatus.Active,
            0,
            null,
            null,
            IamTestFixtures.FixedUtcNow,
            IamTestFixtures.FixedUtcNow,
            roles: null,
            twoFactorEnabled: true,
            twoFactorSecretKey: "SECRET");

        _userRepo.Setup(r => r.GetByIdAsync(user.Id, It.IsAny<CancellationToken>())).ReturnsAsync(user);
        _passwordHasher.Setup(h => h.Verify("WrongPass1", "stored-hash")).Returns(false);

        var useCase = new DisableTwoFactorUseCaseImpl(
            _userRepo.Object,
            _recoveryCodeRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _passwordHasher.Object,
            _totpService.Object,
            _clock.Object);

        await Assert.ThrowsAsync<UnauthorizedDomainException>(() =>
            useCase.ExecuteAsync(new DisableTwoFactorCommand(user.Id, "WrongPass1", "123456", "127.0.0.1")));
    }
}
