using IamService.Domain.Entities;

namespace IamService.Domain.Repositories;

public interface IAuditLogRepository
{
    Task AddAsync(AuditLog auditLog, CancellationToken cancellationToken = default);
    Task<(IReadOnlyList<AuditLog> Items, int TotalCount)> ListAsync(
        int page,
        int pageSize,
        Guid? userId,
        string? action,
        CancellationToken cancellationToken = default);
}
