using IamService.Application.DTOs.Commands;
using IamService.Application.Ports.Out;
using IamService.Application.UseCases.Roles;
using IamService.Application.UseCases.Users;
using IamService.Domain.Entities;
using IamService.Domain.Exceptions;
using IamService.Domain.Repositories;
using Moq;

namespace IamService.UnitTests.Application;

public sealed class UserAndRoleUseCasesTests
{
    private readonly Mock<IUserRepository> _userRepo = new();
    private readonly Mock<IRoleRepository> _roleRepo = new();
    private readonly Mock<IPermissionRepository> _permissionRepo = new();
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
            _unitOfWork.Object,
            _clock.Object);

        var result = await useCase.ExecuteAsync(new AssignRolesCommand(user.Id, [role.Id]));

        Assert.Single(result.Roles);
        Assert.Contains("Auditor", result.Roles);
        Assert.Contains("users:read", result.Permissions);
    }

    [Fact]
    public async Task DeleteRole_WhenSystemRole_ThrowsValidationDomainException()
    {
        var systemRole = IamTestFixtures.CreateRole("Admin", isSystem: true);
        _roleRepo.Setup(r => r.GetByIdAsync(systemRole.Id, It.IsAny<CancellationToken>())).ReturnsAsync(systemRole);

        var useCase = new DeleteRoleUseCaseImpl(_roleRepo.Object, _unitOfWork.Object);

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
            _unitOfWork.Object,
            _clock.Object);

        var result = await useCase.ExecuteAsync(new CreateRoleCommand("Manager", "Manager role", [perm.Id]));

        Assert.Equal("Manager", result.Name);
        Assert.Single(result.Permissions);
        _roleRepo.Verify(r => r.AddAsync(It.IsAny<Role>(), It.IsAny<CancellationToken>()), Times.Once);
    }
}
