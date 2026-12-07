using IamService.Application.DTOs.Commands;
using IamService.Application.Ports.Out;
using IamService.Application.UseCases.Auth;
using IamService.Domain.Entities;
using IamService.Domain.Exceptions;
using IamService.Domain.Repositories;
using Moq;

namespace IamService.UnitTests.Application;

public sealed class AuthUseCasesTests
{
    private readonly Mock<IUserRepository> _userRepo = new();
    private readonly Mock<IRoleRepository> _roleRepo = new();
    private readonly Mock<IRefreshTokenRepository> _refreshTokenRepo = new();
    private readonly Mock<IAuditLogRepository> _auditLogRepo = new();
    private readonly Mock<IUnitOfWork> _unitOfWork = new();
    private readonly Mock<IPasswordHasherPort> _passwordHasher = new();
    private readonly Mock<ITokenGeneratorPort> _tokenGenerator = new();
    private readonly Mock<IClockPort> _clock = new();

    public AuthUseCasesTests()
    {
        _clock.Setup(c => c.UtcNow).Returns(IamTestFixtures.FixedUtcNow);
        _unitOfWork.Setup(u => u.SaveChangesAsync(It.IsAny<CancellationToken>())).ReturnsAsync(1);
    }

    [Fact]
    public async Task Register_CreatesUserAssignsDefaultRoleAndReturnsTokens()
    {
        var defaultRole = IamTestFixtures.CreateRole("User", isSystem: true);
        _userRepo.Setup(r => r.ExistsByUsernameAsync("alice", It.IsAny<CancellationToken>())).ReturnsAsync(false);
        _userRepo.Setup(r => r.ExistsByEmailAsync("alice@example.com", It.IsAny<CancellationToken>())).ReturnsAsync(false);
        _roleRepo.Setup(r => r.GetByNameAsync("User", It.IsAny<CancellationToken>())).ReturnsAsync(defaultRole);
        _passwordHasher.Setup(h => h.Hash("StrongPass1")).Returns("HASHED");
        _tokenGenerator.Setup(t => t.GenerateTokens(It.IsAny<User>())).Returns(
            new GeneratedTokenPair(
                "access-jwt",
                IamTestFixtures.FixedUtcNow.AddMinutes(15),
                "raw-refresh",
                "hashed-refresh",
                IamTestFixtures.FixedUtcNow.AddDays(7)));

        var useCase = new RegisterUseCaseImpl(
            _userRepo.Object,
            _roleRepo.Object,
            _refreshTokenRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _passwordHasher.Object,
            _tokenGenerator.Object,
            _clock.Object);

        var result = await useCase.ExecuteAsync(
            new RegisterCommand("alice", "alice@example.com", "StrongPass1", "Alice", "Smith", "127.0.0.1"));

        Assert.Equal("access-jwt", result.AccessToken);
        Assert.Equal("raw-refresh", result.RefreshToken);
        Assert.NotNull(result.User);
        Assert.Equal("alice", result.User.Username);
        Assert.Contains("User", result.User.Roles);
        _userRepo.Verify(r => r.AddAsync(It.IsAny<User>(), It.IsAny<CancellationToken>()), Times.Once);
        _refreshTokenRepo.Verify(r => r.AddAsync(It.IsAny<RefreshToken>(), It.IsAny<CancellationToken>()), Times.Once);
        _auditLogRepo.Verify(r => r.AddAsync(It.IsAny<AuditLog>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Login_WithWrongPassword_IncrementsFailedAttemptsAndThrows()
    {
        var user = IamTestFixtures.CreateUser(passwordHash: "stored-hash");
        _userRepo.Setup(r => r.GetByUsernameOrEmailAsync("johndoe", It.IsAny<CancellationToken>())).ReturnsAsync(user);
        _passwordHasher.Setup(h => h.Verify("WrongPass1", "stored-hash")).Returns(false);

        var useCase = new LoginUseCaseImpl(
            _userRepo.Object,
            _refreshTokenRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _passwordHasher.Object,
            _tokenGenerator.Object,
            _clock.Object);

        await Assert.ThrowsAsync<UnauthorizedDomainException>(() =>
            useCase.ExecuteAsync(new LoginCommand("johndoe", "WrongPass1", "127.0.0.1")));

        Assert.Equal(1, user.FailedLoginAttempts);
        _userRepo.Verify(r => r.UpdateAsync(user, It.IsAny<CancellationToken>()), Times.Once);
        _auditLogRepo.Verify(r => r.AddAsync(It.Is<AuditLog>(a => !a.Succeeded), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task RefreshToken_WhenTokenAlreadyRevoked_RevokesAllUserTokens()
    {
        var userId = Guid.NewGuid();
        var revokedToken = RefreshToken.Restore(
            Guid.NewGuid(),
            userId,
            "hash-1",
            IamTestFixtures.FixedUtcNow.AddDays(5),
            IamTestFixtures.FixedUtcNow.AddDays(-1),
            "127.0.0.1",
            IamTestFixtures.FixedUtcNow.AddHours(-1),
            "127.0.0.1",
            "hash-2");

        _tokenGenerator.Setup(t => t.HashRefreshToken("replayed-raw")).Returns("hash-1");
        _refreshTokenRepo.Setup(r => r.GetByTokenHashAsync("hash-1", It.IsAny<CancellationToken>())).ReturnsAsync(revokedToken);

        var useCase = new RefreshTokenUseCaseImpl(
            _refreshTokenRepo.Object,
            _userRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _tokenGenerator.Object,
            _clock.Object);

        await Assert.ThrowsAsync<UnauthorizedDomainException>(() =>
            useCase.ExecuteAsync(new RefreshTokenCommand("replayed-raw", "10.0.0.1")));

        _refreshTokenRepo.Verify(
            r => r.RevokeAllForUserAsync(userId, IamTestFixtures.FixedUtcNow, "10.0.0.1", It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Fact]
    public async Task RevokeSession_WhenOwnedByAnotherUser_ThrowsUnauthorized()
    {
        var ownerId = Guid.NewGuid();
        var otherUserId = Guid.NewGuid();
        var token = RefreshToken.CreateNew(ownerId, "hash-1", IamTestFixtures.FixedUtcNow.AddDays(5), IamTestFixtures.FixedUtcNow, "127.0.0.1");

        _refreshTokenRepo.Setup(r => r.GetByIdAsync(token.Id, It.IsAny<CancellationToken>())).ReturnsAsync(token);

        var useCase = new RevokeSessionUseCaseImpl(
            _refreshTokenRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _clock.Object);

        await Assert.ThrowsAsync<UnauthorizedDomainException>(() =>
            useCase.ExecuteAsync(new RevokeSessionCommand(otherUserId, token.Id, "127.0.0.1")));
    }
}
