using IamService.Application.DTOs.Commands;
using IamService.Application.DTOs.Results;
using IamService.Application.Mappers;
using IamService.Application.Ports.In;
using IamService.Application.Ports.Out;
using IamService.Domain.Entities;
using IamService.Domain.Exceptions;
using IamService.Domain.Repositories;

namespace IamService.Application.UseCases.Permissions;

public sealed class CreatePermissionUseCaseImpl : ICreatePermissionUseCase
{
    private readonly IPermissionRepository _permissionRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public CreatePermissionUseCaseImpl(
        IPermissionRepository permissionRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _permissionRepository = permissionRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<PermissionResult> ExecuteAsync(CreatePermissionCommand command, CancellationToken cancellationToken = default)
    {
        var normalizedCode = command.Code.Trim().ToLowerInvariant();
        if (await _permissionRepository.ExistsByCodeAsync(normalizedCode, cancellationToken))
            throw new ConflictException($"Permission '{normalizedCode}' already exists.");

        var utcNow = _clock.UtcNow;
        var permission = Permission.CreateNew(
            normalizedCode,
            command.Name,
            command.Description,
            command.Resource,
            command.Action,
            utcNow);

        await _permissionRepository.AddAsync(permission, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(command.ActorUserId, "Permissions.Create", "Permission", $"Created permission '{permission.Code}' ({permission.Id}).", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(permission);
    }
}

public sealed class ListPermissionsUseCaseImpl : IListPermissionsUseCase
{
    private readonly IPermissionRepository _permissionRepository;

    public ListPermissionsUseCaseImpl(IPermissionRepository permissionRepository)
    {
        _permissionRepository = permissionRepository;
    }

    public async Task<IReadOnlyList<PermissionResult>> ExecuteAsync(CancellationToken cancellationToken = default)
    {
        var permissions = await _permissionRepository.ListAsync(cancellationToken);
        return permissions.Select(IamResultMapper.ToResult).ToArray();
    }
}
