using IamService.Domain.Entities;
using IamService.Domain.Repositories;
using IamService.Infrastructure.Persistence.Entities;
using IamService.Infrastructure.Persistence.Mappers;
using Microsoft.EntityFrameworkCore;

namespace IamService.Infrastructure.Persistence.Repositories;

public sealed class SqlUserRepository : IUserRepository
{
    private readonly IamDbContext _dbContext;

    public SqlUserRepository(IamDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    private IQueryable<UserEntity> QueryWithRolesAndPermissions() =>
        _dbContext.Users
            .AsNoTracking()
            .Include(u => u.UserRoles)
                .ThenInclude(ur => ur.Role)
                    .ThenInclude(r => r.RolePermissions)
                        .ThenInclude(rp => rp.Permission);

    public async Task<User?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var entity = await QueryWithRolesAndPermissions()
            .FirstOrDefaultAsync(u => u.Id == id, cancellationToken);

        return entity is null ? null : PersistenceMapper.ToDomain(entity);
    }

    public async Task<User?> GetByUsernameAsync(string username, CancellationToken cancellationToken = default)
    {
        var entity = await QueryWithRolesAndPermissions()
            .FirstOrDefaultAsync(u => u.Username == username, cancellationToken);

        return entity is null ? null : PersistenceMapper.ToDomain(entity);
    }

    public async Task<User?> GetByEmailAsync(string email, CancellationToken cancellationToken = default)
    {
        var normalized = email.ToLowerInvariant();
        var entity = await QueryWithRolesAndPermissions()
            .FirstOrDefaultAsync(u => u.Email == normalized, cancellationToken);

        return entity is null ? null : PersistenceMapper.ToDomain(entity);
    }

    public async Task<User?> GetByUsernameOrEmailAsync(string usernameOrEmail, CancellationToken cancellationToken = default)
    {
        var normalizedEmail = usernameOrEmail.ToLowerInvariant();
        var entity = await QueryWithRolesAndPermissions()
            .FirstOrDefaultAsync(u => u.Username == usernameOrEmail || u.Email == normalizedEmail, cancellationToken);

        return entity is null ? null : PersistenceMapper.ToDomain(entity);
    }

    public async Task<(IReadOnlyList<User> Items, int TotalCount)> ListAsync(
        int page,
        int pageSize,
        string? search,
        CancellationToken cancellationToken = default)
    {
        var query = QueryWithRolesAndPermissions();

        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            query = query.Where(u =>
                u.Username.Contains(term) ||
                u.Email.Contains(term) ||
                u.FirstName.Contains(term) ||
                u.LastName.Contains(term));
        }

        var totalCount = await query.CountAsync(cancellationToken);
        var entities = await query
            .OrderByDescending(u => u.CreatedAtUtc)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(cancellationToken);

        return (entities.Select(PersistenceMapper.ToDomain).ToArray(), totalCount);
    }

    public Task<bool> ExistsByUsernameAsync(string username, CancellationToken cancellationToken = default) =>
        _dbContext.Users.AnyAsync(u => u.Username == username, cancellationToken);

    public Task<bool> ExistsByEmailAsync(string email, CancellationToken cancellationToken = default)
    {
        var normalized = email.ToLowerInvariant();
        return _dbContext.Users.AnyAsync(u => u.Email == normalized, cancellationToken);
    }

    public async Task AddAsync(User user, CancellationToken cancellationToken = default)
    {
        var entity = new UserEntity
        {
            Id = user.Id,
            Username = user.Username,
            Email = user.Email,
            PasswordHash = user.PasswordHash,
            FirstName = user.FirstName,
            LastName = user.LastName,
            Status = (int)user.Status,
            FailedLoginAttempts = user.FailedLoginAttempts,
            LockedUntilUtc = user.LockedUntilUtc,
            LastLoginAtUtc = user.LastLoginAtUtc,
            TwoFactorEnabled = user.TwoFactorEnabled,
            TwoFactorSecretKey = user.TwoFactorSecretKey,
            CreatedAtUtc = user.CreatedAtUtc,
            UpdatedAtUtc = user.UpdatedAtUtc,
            UserRoles = user.Roles.Select(r => new UserRoleEntity
            {
                UserId = user.Id,
                RoleId = r.Id,
                AssignedAtUtc = user.CreatedAtUtc
            }).ToList()
        };

        await _dbContext.Users.AddAsync(entity, cancellationToken);
    }

    public async Task UpdateAsync(User user, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Users
            .Include(u => u.UserRoles)
            .FirstOrDefaultAsync(u => u.Id == user.Id, cancellationToken);

        if (entity is null)
            return;

        entity.Email = user.Email;
        entity.PasswordHash = user.PasswordHash;
        entity.FirstName = user.FirstName;
        entity.LastName = user.LastName;
        entity.Status = (int)user.Status;
        entity.FailedLoginAttempts = user.FailedLoginAttempts;
        entity.LockedUntilUtc = user.LockedUntilUtc;
        entity.LastLoginAtUtc = user.LastLoginAtUtc;
        entity.TwoFactorEnabled = user.TwoFactorEnabled;
        entity.TwoFactorSecretKey = user.TwoFactorSecretKey;
        entity.UpdatedAtUtc = user.UpdatedAtUtc;

        var targetRoleIds = user.Roles.Select(r => r.Id).ToHashSet();
        var existingRoleIds = entity.UserRoles.Select(ur => ur.RoleId).ToHashSet();

        foreach (var toRemove in entity.UserRoles.Where(ur => !targetRoleIds.Contains(ur.RoleId)).ToList())
        {
            entity.UserRoles.Remove(toRemove);
        }

        foreach (var roleId in targetRoleIds.Where(id => !existingRoleIds.Contains(id)))
        {
            entity.UserRoles.Add(new UserRoleEntity
            {
                UserId = entity.Id,
                RoleId = roleId,
                AssignedAtUtc = user.UpdatedAtUtc
            });
        }
    }

    public async Task DeleteAsync(User user, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Users.FirstOrDefaultAsync(u => u.Id == user.Id, cancellationToken);
        if (entity is not null)
        {
            _dbContext.Users.Remove(entity);
        }
    }
}
