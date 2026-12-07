using IamService.Domain.Entities;
using IamService.Domain.Repositories;
using IamService.Infrastructure.Persistence.Entities;
using IamService.Infrastructure.Persistence.Mappers;
using Microsoft.EntityFrameworkCore;

namespace IamService.Infrastructure.Persistence.Repositories;

public sealed class SqlRoleRepository : IRoleRepository
{
    private readonly IamDbContext _dbContext;

    public SqlRoleRepository(IamDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    private IQueryable<RoleEntity> QueryWithPermissions() =>
        _dbContext.Roles
            .AsNoTracking()
            .Include(r => r.RolePermissions)
                .ThenInclude(rp => rp.Permission);

    public async Task<Role?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var entity = await QueryWithPermissions().FirstOrDefaultAsync(r => r.Id == id, cancellationToken);
        return entity is null ? null : PersistenceMapper.ToDomain(entity);
    }

    public async Task<Role?> GetByNameAsync(string name, CancellationToken cancellationToken = default)
    {
        var normalized = name.Trim().ToUpperInvariant();
        var entity = await QueryWithPermissions().FirstOrDefaultAsync(r => r.NormalizedName == normalized, cancellationToken);
        return entity is null ? null : PersistenceMapper.ToDomain(entity);
    }

    public async Task<IReadOnlyList<Role>> GetByIdsAsync(IEnumerable<Guid> ids, CancellationToken cancellationToken = default)
    {
        var idSet = ids.ToHashSet();
        if (idSet.Count == 0)
            return [];

        var entities = await QueryWithPermissions()
            .Where(r => idSet.Contains(r.Id))
            .ToListAsync(cancellationToken);

        return entities.Select(PersistenceMapper.ToDomain).ToArray();
    }

    public async Task<IReadOnlyList<Role>> ListAsync(CancellationToken cancellationToken = default)
    {
        var entities = await QueryWithPermissions()
            .OrderBy(r => r.Name)
            .ToListAsync(cancellationToken);

        return entities.Select(PersistenceMapper.ToDomain).ToArray();
    }

    public Task<bool> ExistsByNameAsync(string name, CancellationToken cancellationToken = default)
    {
        var normalized = name.Trim().ToUpperInvariant();
        return _dbContext.Roles.AnyAsync(r => r.NormalizedName == normalized, cancellationToken);
    }

    public async Task AddAsync(Role role, CancellationToken cancellationToken = default)
    {
        var entity = new RoleEntity
        {
            Id = role.Id,
            Name = role.Name,
            NormalizedName = role.NormalizedName,
            Description = role.Description,
            IsSystem = role.IsSystem,
            CreatedAtUtc = role.CreatedAtUtc,
            UpdatedAtUtc = role.UpdatedAtUtc,
            RolePermissions = role.Permissions.Select(p => new RolePermissionEntity
            {
                RoleId = role.Id,
                PermissionId = p.Id
            }).ToList()
        };

        await _dbContext.Roles.AddAsync(entity, cancellationToken);
    }

    public async Task UpdateAsync(Role role, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Roles
            .Include(r => r.RolePermissions)
            .FirstOrDefaultAsync(r => r.Id == role.Id, cancellationToken);

        if (entity is null)
            return;

        entity.Name = role.Name;
        entity.NormalizedName = role.NormalizedName;
        entity.Description = role.Description;
        entity.UpdatedAtUtc = role.UpdatedAtUtc;

        var targetPermissionIds = role.Permissions.Select(p => p.Id).ToHashSet();
        var existingPermissionIds = entity.RolePermissions.Select(rp => rp.PermissionId).ToHashSet();

        foreach (var toRemove in entity.RolePermissions.Where(rp => !targetPermissionIds.Contains(rp.PermissionId)).ToList())
        {
            entity.RolePermissions.Remove(toRemove);
        }

        foreach (var permissionId in targetPermissionIds.Where(id => !existingPermissionIds.Contains(id)))
        {
            entity.RolePermissions.Add(new RolePermissionEntity
            {
                RoleId = entity.Id,
                PermissionId = permissionId
            });
        }
    }

    public async Task DeleteAsync(Role role, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Roles.FirstOrDefaultAsync(r => r.Id == role.Id, cancellationToken);
        if (entity is not null)
        {
            _dbContext.Roles.Remove(entity);
        }
    }
}
