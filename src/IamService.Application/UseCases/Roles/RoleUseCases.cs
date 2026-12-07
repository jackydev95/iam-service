using IamService.Application.DTOs.Commands;
using IamService.Application.DTOs.Results;
using IamService.Application.Mappers;
using IamService.Application.Ports.In;
using IamService.Application.Ports.Out;
using IamService.Domain.Entities;
using IamService.Domain.Exceptions;
using IamService.Domain.Repositories;

namespace IamService.Application.UseCases.Roles;

public sealed class CreateRoleUseCaseImpl : ICreateRoleUseCase
{
    private readonly IRoleRepository _roleRepository;
    private readonly IPermissionRepository _permissionRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public CreateRoleUseCaseImpl(
        IRoleRepository roleRepository,
        IPermissionRepository permissionRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _roleRepository = roleRepository;
        _permissionRepository = permissionRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<RoleResult> ExecuteAsync(CreateRoleCommand command, CancellationToken cancellationToken = default)
    {
        if (await _roleRepository.ExistsByNameAsync(command.Name.Trim(), cancellationToken))
            throw new ConflictException($"Role '{command.Name}' already exists.");

        var utcNow = _clock.UtcNow;
        var role = Role.CreateNew(command.Name, command.Description, isSystem: false, utcNow);

        if (command.PermissionIds.Count > 0)
        {
            var distinctIds = command.PermissionIds.Distinct().ToArray();
            var permissions = await _permissionRepository.GetByIdsAsync(distinctIds, cancellationToken);
            if (permissions.Count != distinctIds.Length)
                throw new ValidationDomainException("One or more specified permission IDs do not exist.");

            role.ReplacePermissions(permissions, utcNow);
        }

        await _roleRepository.AddAsync(role, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(command.ActorUserId, "Roles.Create", "Role", $"Created role '{role.Name}' ({role.Id}).", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(role);
    }
}

public sealed class GetRoleUseCaseImpl : IGetRoleUseCase
{
    private readonly IRoleRepository _roleRepository;

    public GetRoleUseCaseImpl(IRoleRepository roleRepository)
    {
        _roleRepository = roleRepository;
    }

    public async Task<RoleResult> ExecuteAsync(Guid roleId, CancellationToken cancellationToken = default)
    {
        var role = await _roleRepository.GetByIdAsync(roleId, cancellationToken)
            ?? throw new EntityNotFoundException("Role", roleId);

        return IamResultMapper.ToResult(role);
    }
}

public sealed class ListRolesUseCaseImpl : IListRolesUseCase
{
    private readonly IRoleRepository _roleRepository;

    public ListRolesUseCaseImpl(IRoleRepository roleRepository)
    {
        _roleRepository = roleRepository;
    }

    public async Task<IReadOnlyList<RoleResult>> ExecuteAsync(CancellationToken cancellationToken = default)
    {
        var roles = await _roleRepository.ListAsync(cancellationToken);
        return roles.Select(IamResultMapper.ToResult).ToArray();
    }
}

public sealed class UpdateRoleUseCaseImpl : IUpdateRoleUseCase
{
    private readonly IRoleRepository _roleRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public UpdateRoleUseCaseImpl(
        IRoleRepository roleRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _roleRepository = roleRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<RoleResult> ExecuteAsync(UpdateRoleCommand command, CancellationToken cancellationToken = default)
    {
        var role = await _roleRepository.GetByIdAsync(command.RoleId, cancellationToken)
            ?? throw new EntityNotFoundException("Role", command.RoleId);

        if (!string.Equals(role.Name, command.Name.Trim(), StringComparison.OrdinalIgnoreCase)
            && await _roleRepository.ExistsByNameAsync(command.Name.Trim(), cancellationToken))
        {
            throw new ConflictException($"Role '{command.Name}' already exists.");
        }

        var utcNow = _clock.UtcNow;
        role.Update(command.Name, command.Description, utcNow);
        await _roleRepository.UpdateAsync(role, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(command.ActorUserId, "Roles.Update", "Role", $"Updated role '{role.Name}' ({role.Id}).", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(role);
    }
}

public sealed class DeleteRoleUseCaseImpl : IDeleteRoleUseCase
{
    private readonly IRoleRepository _roleRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public DeleteRoleUseCaseImpl(
        IRoleRepository roleRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _roleRepository = roleRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task ExecuteAsync(Guid roleId, Guid? actorUserId = null, string ipAddress = "unknown", CancellationToken cancellationToken = default)
    {
        var role = await _roleRepository.GetByIdAsync(roleId, cancellationToken)
            ?? throw new EntityNotFoundException("Role", roleId);

        if (role.IsSystem)
            throw new ValidationDomainException("System roles cannot be deleted.");

        await _roleRepository.DeleteAsync(role, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(actorUserId, "Roles.Delete", "Role", $"Deleted role '{role.Name}' ({role.Id}).", ipAddress, true, _clock.UtcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);
    }
}

public sealed class AssignPermissionsToRoleUseCaseImpl : IAssignPermissionsToRoleUseCase
{
    private readonly IRoleRepository _roleRepository;
    private readonly IPermissionRepository _permissionRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public AssignPermissionsToRoleUseCaseImpl(
        IRoleRepository roleRepository,
        IPermissionRepository permissionRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _roleRepository = roleRepository;
        _permissionRepository = permissionRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<RoleResult> ExecuteAsync(AssignPermissionsCommand command, CancellationToken cancellationToken = default)
    {
        var role = await _roleRepository.GetByIdAsync(command.RoleId, cancellationToken)
            ?? throw new EntityNotFoundException("Role", command.RoleId);

        var distinctIds = command.PermissionIds.Distinct().ToArray();
        var permissions = distinctIds.Length == 0
            ? []
            : await _permissionRepository.GetByIdsAsync(distinctIds, cancellationToken);

        if (permissions.Count != distinctIds.Length)
            throw new ValidationDomainException("One or more specified permission IDs do not exist.");

        var utcNow = _clock.UtcNow;
        role.ReplacePermissions(permissions, utcNow);
        await _roleRepository.UpdateAsync(role, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(command.ActorUserId, "Roles.AssignPermissions", "Role", $"Assigned {permissions.Count} permissions to role '{role.Name}'.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(role);
    }
}
