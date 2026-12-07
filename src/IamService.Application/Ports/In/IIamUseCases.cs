using IamService.Application.DTOs.Commands;
using IamService.Application.DTOs.Results;

namespace IamService.Application.Ports.In;

public interface IRegisterUseCase
{
    Task<AuthResult> ExecuteAsync(RegisterCommand command, CancellationToken cancellationToken = default);
}

public interface ILoginUseCase
{
    Task<AuthResult> ExecuteAsync(LoginCommand command, CancellationToken cancellationToken = default);
}

public interface IRefreshTokenUseCase
{
    Task<AuthResult> ExecuteAsync(RefreshTokenCommand command, CancellationToken cancellationToken = default);
}

public interface IRevokeTokenUseCase
{
    Task ExecuteAsync(RevokeTokenCommand command, CancellationToken cancellationToken = default);
}

public interface IChangePasswordUseCase
{
    Task ExecuteAsync(ChangePasswordCommand command, CancellationToken cancellationToken = default);
}

public interface IUpdateOwnProfileUseCase
{
    Task<UserResult> ExecuteAsync(UpdateOwnProfileCommand command, CancellationToken cancellationToken = default);
}

public interface ILogoutAllUseCase
{
    Task ExecuteAsync(LogoutAllCommand command, CancellationToken cancellationToken = default);
}

public interface IListSessionsUseCase
{
    Task<IReadOnlyList<SessionResult>> ExecuteAsync(Guid userId, CancellationToken cancellationToken = default);
}

public interface IRevokeSessionUseCase
{
    Task ExecuteAsync(RevokeSessionCommand command, CancellationToken cancellationToken = default);
}

public interface IGetTwoFactorStatusUseCase
{
    Task<TwoFactorStatusResult> ExecuteAsync(Guid userId, CancellationToken cancellationToken = default);
}

public interface ISetupTwoFactorUseCase
{
    Task<TwoFactorSetupResult> ExecuteAsync(SetupTwoFactorCommand command, CancellationToken cancellationToken = default);
}

public interface IEnableTwoFactorUseCase
{
    Task<RecoveryCodesResult> ExecuteAsync(EnableTwoFactorCommand command, CancellationToken cancellationToken = default);
}

public interface IVerifyTwoFactorLoginUseCase
{
    Task<AuthResult> ExecuteAsync(VerifyTwoFactorLoginCommand command, CancellationToken cancellationToken = default);
}

public interface IDisableTwoFactorUseCase
{
    Task ExecuteAsync(DisableTwoFactorCommand command, CancellationToken cancellationToken = default);
}

public interface IRegenerateRecoveryCodesUseCase
{
    Task<RecoveryCodesResult> ExecuteAsync(RegenerateRecoveryCodesCommand command, CancellationToken cancellationToken = default);
}

public interface IAdminResetTwoFactorUseCase
{
    Task<UserResult> ExecuteAsync(Guid userId, Guid? actorUserId = null, string ipAddress = "unknown", CancellationToken cancellationToken = default);
}

public interface ICreateUserUseCase
{
    Task<UserResult> ExecuteAsync(CreateUserCommand command, CancellationToken cancellationToken = default);
}

public interface IGetUserUseCase
{
    Task<UserResult> ExecuteAsync(Guid userId, CancellationToken cancellationToken = default);
}

public interface IListUsersUseCase
{
    Task<PagedResult<UserResult>> ExecuteAsync(int page, int pageSize, string? search, CancellationToken cancellationToken = default);
}

public interface IUpdateUserUseCase
{
    Task<UserResult> ExecuteAsync(UpdateUserCommand command, CancellationToken cancellationToken = default);
}

public interface IDeleteUserUseCase
{
    Task ExecuteAsync(Guid userId, Guid? actorUserId = null, string ipAddress = "unknown", CancellationToken cancellationToken = default);
}

public interface IAssignRolesToUserUseCase
{
    Task<UserResult> ExecuteAsync(AssignRolesCommand command, CancellationToken cancellationToken = default);
}

public interface IUnlockUserUseCase
{
    Task<UserResult> ExecuteAsync(Guid userId, Guid? actorUserId = null, string ipAddress = "unknown", CancellationToken cancellationToken = default);
}

public interface IAdminResetPasswordUseCase
{
    Task ExecuteAsync(AdminResetPasswordCommand command, CancellationToken cancellationToken = default);
}

public interface ICreateRoleUseCase
{
    Task<RoleResult> ExecuteAsync(CreateRoleCommand command, CancellationToken cancellationToken = default);
}

public interface IGetRoleUseCase
{
    Task<RoleResult> ExecuteAsync(Guid roleId, CancellationToken cancellationToken = default);
}

public interface IListRolesUseCase
{
    Task<IReadOnlyList<RoleResult>> ExecuteAsync(CancellationToken cancellationToken = default);
}

public interface IUpdateRoleUseCase
{
    Task<RoleResult> ExecuteAsync(UpdateRoleCommand command, CancellationToken cancellationToken = default);
}

public interface IDeleteRoleUseCase
{
    Task ExecuteAsync(Guid roleId, Guid? actorUserId = null, string ipAddress = "unknown", CancellationToken cancellationToken = default);
}

public interface IAssignPermissionsToRoleUseCase
{
    Task<RoleResult> ExecuteAsync(AssignPermissionsCommand command, CancellationToken cancellationToken = default);
}

public interface ICreatePermissionUseCase
{
    Task<PermissionResult> ExecuteAsync(CreatePermissionCommand command, CancellationToken cancellationToken = default);
}

public interface IListPermissionsUseCase
{
    Task<IReadOnlyList<PermissionResult>> ExecuteAsync(CancellationToken cancellationToken = default);
}

public interface IListAuditLogsUseCase
{
    Task<PagedResult<AuditLogResult>> ExecuteAsync(int page, int pageSize, Guid? userId, string? action, CancellationToken cancellationToken = default);
}
