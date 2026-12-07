using IamService.Application.DTOs.Commands;
using IamService.Application.DTOs.Results;
using IamService.Application.Mappers;
using IamService.Application.Ports.In;
using IamService.Application.Ports.Out;
using IamService.Application.Services;
using IamService.Domain.Entities;
using IamService.Domain.Exceptions;
using IamService.Domain.Repositories;

namespace IamService.Application.UseCases.Users;

public sealed class CreateUserUseCaseImpl : ICreateUserUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IRoleRepository _roleRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IPasswordHasherPort _passwordHasher;
    private readonly IClockPort _clock;

    public CreateUserUseCaseImpl(
        IUserRepository userRepository,
        IRoleRepository roleRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IPasswordHasherPort passwordHasher,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _roleRepository = roleRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _passwordHasher = passwordHasher;
        _clock = clock;
    }

    public async Task<UserResult> ExecuteAsync(CreateUserCommand command, CancellationToken cancellationToken = default)
    {
        PasswordPolicy.EnsureStrong(command.Password);

        if (await _userRepository.ExistsByUsernameAsync(command.Username.Trim(), cancellationToken))
            throw new ConflictException($"Username '{command.Username}' already exists.");

        var normalizedEmail = command.Email.Trim().ToLowerInvariant();
        if (await _userRepository.ExistsByEmailAsync(normalizedEmail, cancellationToken))
            throw new ConflictException($"Email '{command.Email}' already exists.");

        var utcNow = _clock.UtcNow;
        var user = User.CreateNew(
            command.Username,
            normalizedEmail,
            _passwordHasher.Hash(command.Password),
            command.FirstName,
            command.LastName,
            utcNow);

        if (command.RoleIds.Count > 0)
        {
            var roles = await _roleRepository.GetByIdsAsync(command.RoleIds, cancellationToken);
            if (roles.Count != command.RoleIds.Distinct().Count())
                throw new ValidationDomainException("One or more specified role IDs do not exist.");

            user.ReplaceRoles(roles, utcNow);
        }

        await _userRepository.AddAsync(user, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(command.ActorUserId, "Users.Create", "User", $"Created user '{user.Username}' ({user.Id}).", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(user);
    }
}

public sealed class GetUserUseCaseImpl : IGetUserUseCase
{
    private readonly IUserRepository _userRepository;

    public GetUserUseCaseImpl(IUserRepository userRepository)
    {
        _userRepository = userRepository;
    }

    public async Task<UserResult> ExecuteAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(userId, cancellationToken)
            ?? throw new EntityNotFoundException("User", userId);

        return IamResultMapper.ToResult(user);
    }
}

public sealed class ListUsersUseCaseImpl : IListUsersUseCase
{
    private readonly IUserRepository _userRepository;

    public ListUsersUseCaseImpl(IUserRepository userRepository)
    {
        _userRepository = userRepository;
    }

    public async Task<PagedResult<UserResult>> ExecuteAsync(int page, int pageSize, string? search, CancellationToken cancellationToken = default)
    {
        var safePage = Math.Max(1, page);
        var safePageSize = Math.Clamp(pageSize, 1, 100);

        var (items, totalCount) = await _userRepository.ListAsync(safePage, safePageSize, search, cancellationToken);
        var results = items.Select(IamResultMapper.ToResult).ToArray();

        return new PagedResult<UserResult>(results, safePage, safePageSize, totalCount);
    }
}

public sealed class UpdateUserUseCaseImpl : IUpdateUserUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public UpdateUserUseCaseImpl(
        IUserRepository userRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<UserResult> ExecuteAsync(UpdateUserCommand command, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        var normalizedEmail = command.Email.Trim().ToLowerInvariant();
        if (!string.Equals(user.Email, normalizedEmail, StringComparison.OrdinalIgnoreCase)
            && await _userRepository.ExistsByEmailAsync(normalizedEmail, cancellationToken))
        {
            throw new ConflictException($"Email '{command.Email}' is already in use.");
        }

        var utcNow = _clock.UtcNow;
        user.UpdateProfile(normalizedEmail, command.FirstName, command.LastName, command.Status, utcNow);
        await _userRepository.UpdateAsync(user, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(command.ActorUserId, "Users.Update", "User", $"Updated user '{user.Username}' ({user.Id}), status={user.Status}.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(user);
    }
}

public sealed class DeleteUserUseCaseImpl : IDeleteUserUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public DeleteUserUseCaseImpl(
        IUserRepository userRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task ExecuteAsync(Guid userId, Guid? actorUserId = null, string ipAddress = "unknown", CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(userId, cancellationToken)
            ?? throw new EntityNotFoundException("User", userId);

        await _userRepository.DeleteAsync(user, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(actorUserId, "Users.Delete", "User", $"Deleted user '{user.Username}' ({user.Id}).", ipAddress, true, _clock.UtcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);
    }
}

public sealed class AssignRolesToUserUseCaseImpl : IAssignRolesToUserUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IRoleRepository _roleRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public AssignRolesToUserUseCaseImpl(
        IUserRepository userRepository,
        IRoleRepository roleRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _roleRepository = roleRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<UserResult> ExecuteAsync(AssignRolesCommand command, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        var distinctRoleIds = command.RoleIds.Distinct().ToArray();
        var roles = distinctRoleIds.Length == 0
            ? []
            : await _roleRepository.GetByIdsAsync(distinctRoleIds, cancellationToken);

        if (roles.Count != distinctRoleIds.Length)
            throw new ValidationDomainException("One or more specified role IDs do not exist.");

        var utcNow = _clock.UtcNow;
        user.ReplaceRoles(roles, utcNow);
        await _userRepository.UpdateAsync(user, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(command.ActorUserId, "Users.AssignRoles", "User", $"Assigned roles [{string.Join(", ", roles.Select(r => r.Name))}] to user '{user.Username}'.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(user);
    }
}

public sealed class UnlockUserUseCaseImpl : IUnlockUserUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public UnlockUserUseCaseImpl(
        IUserRepository userRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<UserResult> ExecuteAsync(Guid userId, Guid? actorUserId = null, string ipAddress = "unknown", CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(userId, cancellationToken)
            ?? throw new EntityNotFoundException("User", userId);

        var utcNow = _clock.UtcNow;
        user.Unlock(utcNow);
        await _userRepository.UpdateAsync(user, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(actorUserId, "Users.Unlock", "User", $"Unlocked user '{user.Username}' ({user.Id}).", ipAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(user);
    }
}

public sealed class AdminResetPasswordUseCaseImpl : IAdminResetPasswordUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IPasswordHasherPort _passwordHasher;
    private readonly IClockPort _clock;

    public AdminResetPasswordUseCaseImpl(
        IUserRepository userRepository,
        IRefreshTokenRepository refreshTokenRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IPasswordHasherPort passwordHasher,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _refreshTokenRepository = refreshTokenRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _passwordHasher = passwordHasher;
        _clock = clock;
    }

    public async Task ExecuteAsync(AdminResetPasswordCommand command, CancellationToken cancellationToken = default)
    {
        PasswordPolicy.EnsureStrong(command.NewPassword);

        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        var utcNow = _clock.UtcNow;
        user.ChangePassword(_passwordHasher.Hash(command.NewPassword), utcNow);

        await _userRepository.UpdateAsync(user, cancellationToken);
        await _refreshTokenRepository.RevokeAllForUserAsync(user.Id, utcNow, command.IpAddress, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(command.ActorUserId, "Users.ResetPassword", "User", $"Admin reset password for user '{user.Username}' ({user.Id}).", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);
    }
}

public sealed class AdminResetTwoFactorUseCaseImpl : IAdminResetTwoFactorUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly ITwoFactorRecoveryCodeRepository _recoveryCodeRepository;
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public AdminResetTwoFactorUseCaseImpl(
        IUserRepository userRepository,
        ITwoFactorRecoveryCodeRepository recoveryCodeRepository,
        IRefreshTokenRepository refreshTokenRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _recoveryCodeRepository = recoveryCodeRepository;
        _refreshTokenRepository = refreshTokenRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<UserResult> ExecuteAsync(Guid userId, Guid? actorUserId = null, string ipAddress = "unknown", CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(userId, cancellationToken)
            ?? throw new EntityNotFoundException("User", userId);

        var utcNow = _clock.UtcNow;
        user.DisableTwoFactor(utcNow);
        await _userRepository.UpdateAsync(user, cancellationToken);
        await _recoveryCodeRepository.DeleteByUserIdAsync(user.Id, cancellationToken);
        await _refreshTokenRepository.RevokeAllForUserAsync(user.Id, utcNow, ipAddress, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(actorUserId, "Users.ResetTwoFactor", "User", $"Admin reset 2FA for user '{user.Username}' ({user.Id}).", ipAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(user);
    }
}
