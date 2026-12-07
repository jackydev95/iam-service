using IamService.Application.DTOs.Commands;
using IamService.Application.Ports.Out;
using IamService.Application.UseCases.Roles;
using IamService.Application.UseCases.Users;
using IamService.Domain.Entities;
using IamService.Domain.Enums;
using IamService.Domain.Exceptions;
using IamService.Domain.Repositories;
using Moq;

namespace IamService.UnitTests.Application;

public sealed class UserAndRoleUseCasesTests
{
    private readonly Mock<IUserRepository> _userRepo = new();
    private readonly Mock<IRoleRepository> _roleRepo = new();
    private readonly Mock<IPermissionRepository> _permissionRepo = new();
    private readonly Mock<IRefreshTokenRepository> _refreshTokenRepo = new();
    private readonly Mock<IAuditLogRepository> _auditLogRepo = new();
    private readonly Mock<IPasswordHasherPort> _passwordHasher = new();
    private readonly Mock<IUnitOfWork> _unitOfWork = new();
    private readonly Mock<IClockPort> _clock = new();

    public UserAndRoleUseCasesTests()
    {
        _clock.Setup(c => c.UtcNow).Returns(IamTestFixtures.FixedUtcNow);
        _unitOfWork.Setup(u => u.SaveChangesAsync(It.IsAny<CancellationToken>())).ReturnsAsync(1);
    }

    [Fact]
    public async Task AssignRolesToUser_ReplacesRolesAndReturnsUpdatedUser()
    {
        var perm = IamTestFixtures.CreatePermission("users:read", "Read Users", "users", "read");
        var role = IamTestFixtures.CreateRole("Auditor", false, perm);
        var user = IamTestFixtures.CreateUser();

        _userRepo.Setup(r => r.GetByIdAsync(user.Id, It.IsAny<CancellationToken>())).ReturnsAsync(user);
        _roleRepo.Setup(r => r.GetByIdsAsync(It.IsAny<IEnumerable<Guid>>(), It.IsAny<CancellationToken>())).ReturnsAsync([role]);

        var useCase = new AssignRolesToUserUseCaseImpl(
            _userRepo.Object,
            _roleRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _clock.Object);

        var result = await useCase.ExecuteAsync(new AssignRolesCommand(user.Id, [role.Id]));

        Assert.Single(result.Roles);
        Assert.Contains("Auditor", result.Roles);
        Assert.Contains("users:read", result.Permissions);
        _auditLogRepo.Verify(a => a.AddAsync(It.Is<AuditLog>(l => l.Action == "Users.AssignRoles"), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task DeleteRole_WhenSystemRole_ThrowsValidationDomainException()
    {
        var systemRole = IamTestFixtures.CreateRole("Admin", isSystem: true);
        _roleRepo.Setup(r => r.GetByIdAsync(systemRole.Id, It.IsAny<CancellationToken>())).ReturnsAsync(systemRole);

        var useCase = new DeleteRoleUseCaseImpl(_roleRepo.Object, _auditLogRepo.Object, _unitOfWork.Object, _clock.Object);

        await Assert.ThrowsAsync<ValidationDomainException>(() => useCase.ExecuteAsync(systemRole.Id));
        _roleRepo.Verify(r => r.DeleteAsync(It.IsAny<Role>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Fact]
    public async Task CreateRole_WithValidPermissions_SavesAndReturnsRole()
    {
        var perm = IamTestFixtures.CreatePermission("roles:read", "Read Roles", "roles", "read");
        _roleRepo.Setup(r => r.ExistsByNameAsync("Manager", It.IsAny<CancellationToken>())).ReturnsAsync(false);
        _permissionRepo.Setup(r => r.GetByIdsAsync(It.IsAny<IEnumerable<Guid>>(), It.IsAny<CancellationToken>())).ReturnsAsync([perm]);

        var useCase = new CreateRoleUseCaseImpl(
            _roleRepo.Object,
            _permissionRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _clock.Object);

        var result = await useCase.ExecuteAsync(new CreateRoleCommand("Manager", "Manager role", [perm.Id]));

        Assert.Equal("Manager", result.Name);
        Assert.Single(result.Permissions);
        _roleRepo.Verify(r => r.AddAsync(It.IsAny<Role>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task UnlockUser_ClearsLockoutAndSetsActive()
    {
        var user = IamTestFixtures.CreateUser();
        for (int i = 0; i < User.MaxFailedLoginAttempts; i++)
        {
            user.RecordFailedLogin(IamTestFixtures.FixedUtcNow);
        }
        Assert.Equal(UserStatus.Locked, user.Status);

        _userRepo.Setup(r => r.GetByIdAsync(user.Id, It.IsAny<CancellationToken>())).ReturnsAsync(user);

        var useCase = new UnlockUserUseCaseImpl(_userRepo.Object, _auditLogRepo.Object, _unitOfWork.Object, _clock.Object);
        var result = await useCase.ExecuteAsync(user.Id, Guid.NewGuid(), "127.0.0.1");

        Assert.Equal(UserStatus.Active, result.Status);
        Assert.Equal(0, user.FailedLoginAttempts);
        Assert.Null(user.LockedUntilUtc);
    }

    [Fact]
    public async Task AdminResetPassword_UpdatesPasswordAndRevokesAllTokens()
    {
        var user = IamTestFixtures.CreateUser();
        _userRepo.Setup(r => r.GetByIdAsync(user.Id, It.IsAny<CancellationToken>())).ReturnsAsync(user);
        _passwordHasher.Setup(h => h.Hash("NewStrongPass1")).Returns("NEW_HASH");

        var useCase = new AdminResetPasswordUseCaseImpl(
            _userRepo.Object,
            _refreshTokenRepo.Object,
            _auditLogRepo.Object,
            _unitOfWork.Object,
            _passwordHasher.Object,
            _clock.Object);

        await useCase.ExecuteAsync(new AdminResetPasswordCommand(user.Id, "NewStrongPass1", Guid.NewGuid(), "127.0.0.1"));

        Assert.Equal("NEW_HASH", user.PasswordHash);
        _refreshTokenRepo.Verify(r => r.RevokeAllForUserAsync(user.Id, IamTestFixtures.FixedUtcNow, "127.0.0.1", It.IsAny<CancellationToken>()), Times.Once);
    }
}
