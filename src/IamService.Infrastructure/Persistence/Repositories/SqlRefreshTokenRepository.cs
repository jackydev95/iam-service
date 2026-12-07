using IamService.Domain.Entities;
using IamService.Domain.Repositories;
using IamService.Infrastructure.Persistence.Mappers;
using Microsoft.EntityFrameworkCore;

namespace IamService.Infrastructure.Persistence.Repositories;

public sealed class SqlRefreshTokenRepository : IRefreshTokenRepository
{
    private readonly IamDbContext _dbContext;

    public SqlRefreshTokenRepository(IamDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<RefreshToken?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.RefreshTokens
            .AsNoTracking()
            .FirstOrDefaultAsync(rt => rt.Id == id, cancellationToken);

        return entity is null ? null : PersistenceMapper.ToDomain(entity);
    }

    public async Task<RefreshToken?> GetByTokenHashAsync(string tokenHash, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.RefreshTokens
            .AsNoTracking()
            .FirstOrDefaultAsync(rt => rt.TokenHash == tokenHash, cancellationToken);

        return entity is null ? null : PersistenceMapper.ToDomain(entity);
    }

    public async Task<IReadOnlyList<RefreshToken>> GetActiveByUserIdAsync(Guid userId, DateTime utcNow, CancellationToken cancellationToken = default)
    {
        var entities = await _dbContext.RefreshTokens
            .AsNoTracking()
            .Where(rt => rt.UserId == userId && rt.RevokedAtUtc == null && rt.ExpiresAtUtc > utcNow)
            .ToListAsync(cancellationToken);

        return entities.Select(PersistenceMapper.ToDomain).ToArray();
    }

    public async Task AddAsync(RefreshToken refreshToken, CancellationToken cancellationToken = default)
    {
        await _dbContext.RefreshTokens.AddAsync(PersistenceMapper.ToEntity(refreshToken), cancellationToken);
    }

    public async Task UpdateAsync(RefreshToken refreshToken, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.RefreshTokens
            .FirstOrDefaultAsync(rt => rt.Id == refreshToken.Id, cancellationToken);

        if (entity is null)
            return;

        entity.RevokedAtUtc = refreshToken.RevokedAtUtc;
        entity.RevokedByIp = refreshToken.RevokedByIp;
        entity.ReplacedByTokenHash = refreshToken.ReplacedByTokenHash;
    }

    public async Task RevokeAllForUserAsync(Guid userId, DateTime utcNow, string? ipAddress, CancellationToken cancellationToken = default)
    {
        var activeTokens = await _dbContext.RefreshTokens
            .Where(rt => rt.UserId == userId && rt.RevokedAtUtc == null && rt.ExpiresAtUtc > utcNow)
            .ToListAsync(cancellationToken);

        foreach (var token in activeTokens)
        {
            token.RevokedAtUtc = utcNow;
            token.RevokedByIp = ipAddress;
        }
    }
}
