using IamService.Application.DTOs.Results;
using IamService.Application.Mappers;
using IamService.Application.Ports.In;
using IamService.Domain.Repositories;

namespace IamService.Application.UseCases.Audit;

public sealed class ListAuditLogsUseCaseImpl : IListAuditLogsUseCase
{
    private readonly IAuditLogRepository _auditLogRepository;

    public ListAuditLogsUseCaseImpl(IAuditLogRepository auditLogRepository)
    {
        _auditLogRepository = auditLogRepository;
    }

    public async Task<PagedResult<AuditLogResult>> ExecuteAsync(
        int page,
        int pageSize,
        Guid? userId,
        string? action,
        CancellationToken cancellationToken = default)
    {
        var safePage = Math.Max(1, page);
        var safePageSize = Math.Clamp(pageSize, 1, 100);

        var (items, totalCount) = await _auditLogRepository.ListAsync(safePage, safePageSize, userId, action, cancellationToken);
        return new PagedResult<AuditLogResult>(
            items.Select(IamResultMapper.ToResult).ToArray(),
            safePage,
            safePageSize,
            totalCount);
    }
}
