using IamService.Domain.Entities;
using IamService.Domain.Repositories;
using IamService.Infrastructure.Persistence.Mappers;
using Microsoft.EntityFrameworkCore;

namespace IamService.Infrastructure.Persistence.Repositories;

public sealed class SqlAuditLogRepository : IAuditLogRepository
{
    private readonly IamDbContext _dbContext;

    public SqlAuditLogRepository(IamDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task AddAsync(AuditLog auditLog, CancellationToken cancellationToken = default)
    {
        await _dbContext.AuditLogs.AddAsync(PersistenceMapper.ToEntity(auditLog), cancellationToken);
    }

    public async Task<(IReadOnlyList<AuditLog> Items, int TotalCount)> ListAsync(
        int page,
        int pageSize,
        Guid? userId,
        string? action,
        CancellationToken cancellationToken = default)
    {
        var query = _dbContext.AuditLogs.AsNoTracking();

        if (userId.HasValue)
            query = query.Where(al => al.UserId == userId.Value);

        if (!string.IsNullOrWhiteSpace(action))
        {
            var term = action.Trim();
            query = query.Where(al => al.Action.Contains(term));
        }

        var totalCount = await query.CountAsync(cancellationToken);
        var entities = await query
            .OrderByDescending(al => al.CreatedAtUtc)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(cancellationToken);

        return (entities.Select(PersistenceMapper.ToDomain).ToArray(), totalCount);
    }
}

public sealed class EfUnitOfWork : IUnitOfWork
{
    private readonly IamDbContext _dbContext;

    public EfUnitOfWork(IamDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public Task<int> SaveChangesAsync(CancellationToken cancellationToken = default) =>
        _dbContext.SaveChangesAsync(cancellationToken);
}
