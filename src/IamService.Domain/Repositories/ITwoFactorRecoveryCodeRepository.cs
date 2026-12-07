using IamService.Domain.Entities;

namespace IamService.Domain.Repositories;

public interface ITwoFactorRecoveryCodeRepository
{
    Task<IReadOnlyList<TwoFactorRecoveryCode>> GetUnusedByUserIdAsync(Guid userId, CancellationToken cancellationToken = default);
    Task AddRangeAsync(IEnumerable<TwoFactorRecoveryCode> codes, CancellationToken cancellationToken = default);
    Task UpdateAsync(TwoFactorRecoveryCode code, CancellationToken cancellationToken = default);
    Task DeleteByUserIdAsync(Guid userId, CancellationToken cancellationToken = default);
}
