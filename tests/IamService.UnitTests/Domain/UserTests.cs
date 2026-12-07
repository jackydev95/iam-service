using IamService.Domain.Entities;
using IamService.Domain.Enums;
using IamService.Domain.Exceptions;

namespace IamService.UnitTests.Domain;

public sealed class UserTests
{
    [Fact]
    public void RecordFailedLogin_LocksAccountAfterMaxAttempts()
    {
        var user = IamTestFixtures.CreateUser();

        for (int i = 0; i < User.MaxFailedLoginAttempts; i++)
        {
            user.RecordFailedLogin(IamTestFixtures.FixedUtcNow.AddMinutes(i));
        }

        Assert.Equal(UserStatus.Locked, user.Status);
        Assert.NotNull(user.LockedUntilUtc);
        Assert.Throws<UnauthorizedDomainException>(() =>
            user.EnsureCanAuthenticate(IamTestFixtures.FixedUtcNow.AddMinutes(5)));
    }

    [Fact]
    public void EnsureCanAuthenticate_UnlocksAutomaticallyWhenLockoutExpires()
    {
        var user = IamTestFixtures.CreateUser();
        for (int i = 0; i < User.MaxFailedLoginAttempts; i++)
        {
            user.RecordFailedLogin(IamTestFixtures.FixedUtcNow);
        }

        var afterExpiry = IamTestFixtures.FixedUtcNow.Add(User.LockoutDuration).AddSeconds(1);
        user.EnsureCanAuthenticate(afterExpiry);

        Assert.Equal(UserStatus.Active, user.Status);
        Assert.Equal(0, user.FailedLoginAttempts);
        Assert.Null(user.LockedUntilUtc);
    }

    [Fact]
    public void GetPermissionCodes_ReturnsDistinctCodesAcrossRoles()
    {
        var readUsers = IamTestFixtures.CreatePermission("users:read", "Read Users", "users", "read");
        var writeUsers = IamTestFixtures.CreatePermission("users:write", "Write Users", "users", "write");
        var role1 = IamTestFixtures.CreateRole("Support", false, readUsers);
        var role2 = IamTestFixtures.CreateRole("Admin", true, readUsers, writeUsers);

        var user = IamTestFixtures.CreateUser(roles: [role1, role2]);
        var codes = user.GetPermissionCodes();

        Assert.Equal(2, codes.Count);
        Assert.Contains("users:read", codes);
        Assert.Contains("users:write", codes);
    }
}
