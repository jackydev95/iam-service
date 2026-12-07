using IamService.Application.Ports.Out;
using IamService.Domain.Entities;
using IamService.Infrastructure.Persistence.Entities;
using IamService.Infrastructure.Persistence.Mappers;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;

namespace IamService.Infrastructure.Persistence.Seed;

public sealed class IamDataSeeder
{
    private readonly IamDbContext _dbContext;
    private readonly IPasswordHasherPort _passwordHasher;
    private readonly IClockPort _clock;
    private readonly IConfiguration _configuration;

    public IamDataSeeder(
        IamDbContext dbContext,
        IPasswordHasherPort passwordHasher,
        IClockPort clock,
        IConfiguration configuration)
    {
        _dbContext = dbContext;
        _passwordHasher = passwordHasher;
        _clock = clock;
        _configuration = configuration;
    }

    public async Task SeedAsync(CancellationToken cancellationToken = default)
    {
        var utcNow = _clock.UtcNow;

        var defaultPermissions = new (string Code, string Name, string Description, string Resource, string Action)[]
        {
            ("users:read", "Read Users", "View user profiles and list users", "users", "read"),
            ("users:write", "Write Users", "Create, update, and delete users", "users", "write"),
            ("users:assign-roles", "Assign Roles to Users", "Assign or revoke roles on user accounts", "users", "assign-roles"),
            ("roles:read", "Read Roles", "View roles and assigned permissions", "roles", "read"),
            ("roles:write", "Write Roles", "Create, update, and delete roles", "roles", "write"),
            ("permissions:read", "Read Permissions", "View available permissions", "permissions", "read"),
            ("permissions:write", "Write Permissions", "Create permissions", "permissions", "write"),
            ("audit:read", "Read Audit Logs", "View security and IAM audit logs", "audit", "read")
        };

        var existingPermissions = await _dbContext.Permissions.ToDictionaryAsync(p => p.Code, cancellationToken);
        foreach (var (code, name, description, resource, action) in defaultPermissions)
        {
            if (!existingPermissions.ContainsKey(code))
            {
                var permission = Permission.CreateNew(code, name, description, resource, action, utcNow);
                var entity = PersistenceMapper.ToEntity(permission);
                await _dbContext.Permissions.AddAsync(entity, cancellationToken);
                existingPermissions[code] = entity;
            }
        }

        await _dbContext.SaveChangesAsync(cancellationToken);

        var adminRole = await _dbContext.Roles
            .Include(r => r.RolePermissions)
            .FirstOrDefaultAsync(r => r.NormalizedName == "ADMIN", cancellationToken);

        if (adminRole is null)
        {
            var domainAdminRole = Role.CreateNew("Admin", "Full system administrator role", isSystem: true, utcNow);
            adminRole = new RoleEntity
            {
                Id = domainAdminRole.Id,
                Name = domainAdminRole.Name,
                NormalizedName = domainAdminRole.NormalizedName,
                Description = domainAdminRole.Description,
                IsSystem = domainAdminRole.IsSystem,
                CreatedAtUtc = domainAdminRole.CreatedAtUtc,
                UpdatedAtUtc = domainAdminRole.UpdatedAtUtc,
                RolePermissions = existingPermissions.Values.Select(p => new RolePermissionEntity
                {
                    RoleId = domainAdminRole.Id,
                    PermissionId = p.Id
                }).ToList()
            };
            await _dbContext.Roles.AddAsync(adminRole, cancellationToken);
        }
        else
        {
            var existingRolePermissionIds = adminRole.RolePermissions.Select(rp => rp.PermissionId).ToHashSet();
            foreach (var permission in existingPermissions.Values)
            {
                if (!existingRolePermissionIds.Contains(permission.Id))
                {
                    adminRole.RolePermissions.Add(new RolePermissionEntity
                    {
                        RoleId = adminRole.Id,
                        PermissionId = permission.Id
                    });
                }
            }
        }

        var userRole = await _dbContext.Roles
            .FirstOrDefaultAsync(r => r.NormalizedName == "USER", cancellationToken);

        if (userRole is null)
        {
            var domainUserRole = Role.CreateNew("User", "Default authenticated user role", isSystem: true, utcNow);
            userRole = new RoleEntity
            {
                Id = domainUserRole.Id,
                Name = domainUserRole.Name,
                NormalizedName = domainUserRole.NormalizedName,
                Description = domainUserRole.Description,
                IsSystem = domainUserRole.IsSystem,
                CreatedAtUtc = domainUserRole.CreatedAtUtc,
                UpdatedAtUtc = domainUserRole.UpdatedAtUtc
            };
            await _dbContext.Roles.AddAsync(userRole, cancellationToken);
        }

        await _dbContext.SaveChangesAsync(cancellationToken);

        var adminUsername = _configuration["BootstrapAdmin:Username"];
        var adminEmail = _configuration["BootstrapAdmin:Email"];
        var adminPassword = _configuration["BootstrapAdmin:Password"];

        if (!string.IsNullOrWhiteSpace(adminUsername) &&
            !string.IsNullOrWhiteSpace(adminEmail) &&
            !string.IsNullOrWhiteSpace(adminPassword))
        {
            bool exists = await _dbContext.Users.AnyAsync(
                u => u.Username == adminUsername || u.Email == adminEmail.ToLowerInvariant(),
                cancellationToken);

            if (!exists)
            {
                var adminUser = User.CreateNew(
                    adminUsername,
                    adminEmail,
                    _passwordHasher.Hash(adminPassword),
                    "System",
                    "Administrator",
                    utcNow);

                var adminEntity = new UserEntity
                {
                    Id = adminUser.Id,
                    Username = adminUser.Username,
                    Email = adminUser.Email,
                    PasswordHash = adminUser.PasswordHash,
                    FirstName = adminUser.FirstName,
                    LastName = adminUser.LastName,
                    Status = (int)adminUser.Status,
                    FailedLoginAttempts = 0,
                    CreatedAtUtc = adminUser.CreatedAtUtc,
                    UpdatedAtUtc = adminUser.UpdatedAtUtc,
                    UserRoles =
                    [
                        new UserRoleEntity
                        {
                            UserId = adminUser.Id,
                            RoleId = adminRole.Id,
                            AssignedAtUtc = utcNow
                        }
                    ]
                };

                await _dbContext.Users.AddAsync(adminEntity, cancellationToken);
                await _dbContext.SaveChangesAsync(cancellationToken);
            }
        }
    }
}
