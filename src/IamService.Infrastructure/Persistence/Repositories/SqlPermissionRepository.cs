using IamService.Domain.Entities;
using IamService.Domain.Repositories;
using IamService.Infrastructure.Persistence.Mappers;
using Microsoft.EntityFrameworkCore;

namespace IamService.Infrastructure.Persistence.Repositories;

public sealed class SqlPermissionRepository : IPermissionRepository
{
    private readonly IamDbContext _dbContext;

    public SqlPermissionRepository(IamDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<Permission?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Permissions.AsNoTracking().FirstOrDefaultAsync(p => p.Id == id, cancellationToken);
        return entity is null ? null : PersistenceMapper.ToDomain(entity);
    }

    public async Task<Permission?> GetByCodeAsync(string code, CancellationToken cancellationToken = default)
    {
        var normalized = code.Trim().ToLowerInvariant();
        var entity = await _dbContext.Permissions.AsNoTracking().FirstOrDefaultAsync(p => p.Code == normalized, cancellationToken);
        return entity is null ? null : PersistenceMapper.ToDomain(entity);
    }

    public async Task<IReadOnlyList<Permission>> GetByIdsAsync(IEnumerable<Guid> ids, CancellationToken cancellationToken = default)
    {
        var idSet = ids.ToHashSet();
        if (idSet.Count == 0)
            return [];

        var entities = await _dbContext.Permissions
            .AsNoTracking()
            .Where(p => idSet.Contains(p.Id))
            .ToListAsync(cancellationToken);

        return entities.Select(PersistenceMapper.ToDomain).ToArray();
    }

    public async Task<IReadOnlyList<Permission>> ListAsync(CancellationToken cancellationToken = default)
    {
        var entities = await _dbContext.Permissions
            .AsNoTracking()
            .OrderBy(p => p.Resource)
            .ThenBy(p => p.Action)
            .ToListAsync(cancellationToken);

        return entities.Select(PersistenceMapper.ToDomain).ToArray();
    }

    public Task<bool> ExistsByCodeAsync(string code, CancellationToken cancellationToken = default)
    {
        var normalized = code.Trim().ToLowerInvariant();
        return _dbContext.Permissions.AnyAsync(p => p.Code == normalized, cancellationToken);
    }

    public async Task AddAsync(Permission permission, CancellationToken cancellationToken = default)
    {
        await _dbContext.Permissions.AddAsync(PersistenceMapper.ToEntity(permission), cancellationToken);
    }
}
