using IamService.Domain.Entities;
using IamService.Infrastructure.Persistence;
using IamService.Infrastructure.Persistence.Repositories;
using Microsoft.EntityFrameworkCore;

namespace IamService.UnitTests.Infrastructure;

public sealed class SqlRepositoriesTests
{
    private static IamDbContext CreateDbContext()
    {
        var options = new DbContextOptionsBuilder<IamDbContext>()
            .UseInMemoryDatabase($"IamTestDb_{Guid.NewGuid()}")
            .Options;

        return new IamDbContext(options);
    }

    [Fact]
    public async Task UserRepository_PersistsAndLoadsRolesAndPermissions()
    {
        await using var dbContext = CreateDbContext();
        var permRepo = new SqlPermissionRepository(dbContext);
        var roleRepo = new SqlRoleRepository(dbContext);
        var userRepo = new SqlUserRepository(dbContext);
        var uow = new EfUnitOfWork(dbContext);

        var permission = Permission.CreateNew("users:read", "Read Users", "Desc", "users", "read", IamTestFixtures.FixedUtcNow);
        await permRepo.AddAsync(permission);

        var role = Role.CreateNew("Viewer", "Viewer role", false, IamTestFixtures.FixedUtcNow);
        role.ReplacePermissions([permission], IamTestFixtures.FixedUtcNow);
        await roleRepo.AddAsync(role);

        var user = User.CreateNew("viewer01", "viewer01@example.com", "hash", "View", "Er", IamTestFixtures.FixedUtcNow);
        user.AssignRole(role, IamTestFixtures.FixedUtcNow);
        await userRepo.AddAsync(user);

        await uow.SaveChangesAsync();

        var loaded = await userRepo.GetByUsernameOrEmailAsync("viewer01@example.com");
        Assert.NotNull(loaded);
        Assert.Equal("viewer01", loaded.Username);
        Assert.Single(loaded.Roles);
        Assert.Contains("users:read", loaded.GetPermissionCodes());
    }

    [Fact]
    public async Task RefreshTokenRepository_RevokeAllForUser_RevokesActiveTokens()
    {
        await using var dbContext = CreateDbContext();
        var userRepo = new SqlUserRepository(dbContext);
        var tokenRepo = new SqlRefreshTokenRepository(dbContext);
        var uow = new EfUnitOfWork(dbContext);

        var user = User.CreateNew("tokuser", "tokuser@example.com", "hash", "Tok", "User", IamTestFixtures.FixedUtcNow);
        await userRepo.AddAsync(user);

        var token = RefreshToken.CreateNew(
            user.Id,
            "HASH_ABC",
            IamTestFixtures.FixedUtcNow.AddDays(7),
            IamTestFixtures.FixedUtcNow,
            "127.0.0.1");
        await tokenRepo.AddAsync(token);
        await uow.SaveChangesAsync();

        await tokenRepo.RevokeAllForUserAsync(user.Id, IamTestFixtures.FixedUtcNow.AddMinutes(1), "127.0.0.1");
        await uow.SaveChangesAsync();

        var reloaded = await tokenRepo.GetByTokenHashAsync("HASH_ABC");
        Assert.NotNull(reloaded);
        Assert.True(reloaded.IsRevoked);
    }
}
