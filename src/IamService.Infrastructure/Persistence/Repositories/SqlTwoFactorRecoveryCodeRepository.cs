using IamService.Domain.Entities;
using IamService.Domain.Repositories;
using IamService.Infrastructure.Persistence.Mappers;
using Microsoft.EntityFrameworkCore;

namespace IamService.Infrastructure.Persistence.Repositories;

public sealed class SqlTwoFactorRecoveryCodeRepository : ITwoFactorRecoveryCodeRepository
{
    private readonly IamDbContext _dbContext;

    public SqlTwoFactorRecoveryCodeRepository(IamDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<IReadOnlyList<TwoFactorRecoveryCode>> GetUnusedByUserIdAsync(
        Guid userId,
        CancellationToken cancellationToken = default)
    {
        var entities = await _dbContext.TwoFactorRecoveryCodes
            .AsNoTracking()
            .Where(rc => rc.UserId == userId && rc.UsedAtUtc == null)
            .OrderBy(rc => rc.CreatedAtUtc)
            .ToListAsync(cancellationToken);

        return entities.Select(PersistenceMapper.ToDomain).ToArray();
    }

    public async Task AddRangeAsync(IEnumerable<TwoFactorRecoveryCode> codes, CancellationToken cancellationToken = default)
    {
        var entities = codes.Select(PersistenceMapper.ToEntity).ToArray();
        await _dbContext.TwoFactorRecoveryCodes.AddRangeAsync(entities, cancellationToken);
    }

    public async Task UpdateAsync(TwoFactorRecoveryCode code, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.TwoFactorRecoveryCodes
            .FirstOrDefaultAsync(rc => rc.Id == code.Id, cancellationToken);

        if (entity is null)
            return;

        entity.UsedAtUtc = code.UsedAtUtc;
    }

    public async Task DeleteByUserIdAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        var existing = await _dbContext.TwoFactorRecoveryCodes
            .Where(rc => rc.UserId == userId)
            .ToListAsync(cancellationToken);

        if (existing.Count > 0)
        {
            _dbContext.TwoFactorRecoveryCodes.RemoveRange(existing);
        }
    }
}
