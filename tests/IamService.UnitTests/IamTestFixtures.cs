using IamService.Domain.Entities;
using IamService.Domain.Enums;

namespace IamService.UnitTests;

public static class IamTestFixtures
{
    public static readonly DateTime FixedUtcNow = new(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);

    public static Permission CreatePermission(
        string code = "users:read",
        string name = "Read Users",
        string resource = "users",
        string action = "read") =>
        Permission.CreateNew(code, name, "Test permission", resource, action, FixedUtcNow);

    public static Role CreateRole(
        string name = "Editor",
        bool isSystem = false,
        params Permission[] permissions)
    {
        var role = Role.CreateNew(name, $"{name} role", isSystem, FixedUtcNow);
        if (permissions.Length > 0)
        {
            role.ReplacePermissions(permissions, FixedUtcNow);
        }
        return role;
    }

    public static User CreateUser(
        string username = "johndoe",
        string email = "john@example.com",
        string passwordHash = "hashed-password",
        UserStatus status = UserStatus.Active,
        params Role[] roles)
    {
        return User.Restore(
            Guid.NewGuid(),
            username,
            email,
            passwordHash,
            "John",
            "Doe",
            status,
            0,
            null,
            null,
            FixedUtcNow,
            FixedUtcNow,
            roles);
    }
}
