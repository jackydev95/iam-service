using IamService.Api.Contracts.Requests;
using IamService.Api.Contracts.Responses;
using IamService.Application.DTOs.Commands;
using IamService.Application.DTOs.Results;

namespace IamService.Api.Mappers;

public static class ApiMapper
{
    public static RegisterCommand ToCommand(RegisterRequest request, string ipAddress) =>
        new(request.Username, request.Email, request.Password, request.FirstName ?? string.Empty, request.LastName ?? string.Empty, ipAddress);

    public static LoginCommand ToCommand(LoginRequest request, string ipAddress) =>
        new(request.UsernameOrEmail, request.Password, ipAddress);

    public static RefreshTokenCommand ToCommand(RefreshTokenRequest request, string ipAddress) =>
        new(request.RefreshToken, ipAddress);

    public static RevokeTokenCommand ToCommand(RevokeTokenRequest request, string ipAddress) =>
        new(request.RefreshToken, ipAddress);

    public static ChangePasswordCommand ToCommand(Guid userId, ChangePasswordRequest request, string ipAddress) =>
        new(userId, request.CurrentPassword, request.NewPassword, ipAddress);

    public static UpdateOwnProfileCommand ToCommand(Guid userId, UpdateOwnProfileRequest request, string ipAddress) =>
        new(userId, request.Email, request.FirstName ?? string.Empty, request.LastName ?? string.Empty, ipAddress);

    public static EnableTwoFactorCommand ToCommand(Guid userId, EnableTwoFactorRequest request, string ipAddress) =>
        new(userId, request.Code, ipAddress);

    public static VerifyTwoFactorLoginCommand ToCommand(VerifyTwoFactorLoginRequest request, string ipAddress) =>
        new(request.TwoFactorToken, request.Code, ipAddress);

    public static DisableTwoFactorCommand ToCommand(Guid userId, DisableTwoFactorRequest request, string ipAddress) =>
        new(userId, request.Password, request.Code, ipAddress);

    public static RegenerateRecoveryCodesCommand ToCommand(Guid userId, RegenerateRecoveryCodesRequest request, string ipAddress) =>
        new(userId, request.Password, request.Code, ipAddress);

    public static CreateUserCommand ToCommand(CreateUserRequest request, Guid? actorUserId, string ipAddress) =>
        new(request.Username, request.Email, request.Password, request.FirstName ?? string.Empty, request.LastName ?? string.Empty, request.RoleIds ?? [], actorUserId, ipAddress);

    public static UpdateUserCommand ToCommand(Guid userId, UpdateUserRequest request, Guid? actorUserId, string ipAddress) =>
        new(userId, request.Email, request.FirstName ?? string.Empty, request.LastName ?? string.Empty, request.Status, actorUserId, ipAddress);

    public static AssignRolesCommand ToCommand(Guid userId, AssignRolesRequest request, Guid? actorUserId, string ipAddress) =>
        new(userId, request.RoleIds, actorUserId, ipAddress);

    public static AdminResetPasswordCommand ToCommand(Guid userId, AdminResetPasswordRequest request, Guid? actorUserId, string ipAddress) =>
        new(userId, request.NewPassword, actorUserId, ipAddress);

    public static CreateRoleCommand ToCommand(CreateRoleRequest request, Guid? actorUserId, string ipAddress) =>
        new(request.Name, request.Description ?? string.Empty, request.PermissionIds ?? [], actorUserId, ipAddress);

    public static UpdateRoleCommand ToCommand(Guid roleId, UpdateRoleRequest request, Guid? actorUserId, string ipAddress) =>
        new(roleId, request.Name, request.Description ?? string.Empty, actorUserId, ipAddress);

    public static AssignPermissionsCommand ToCommand(Guid roleId, AssignPermissionsRequest request, Guid? actorUserId, string ipAddress) =>
        new(roleId, request.PermissionIds, actorUserId, ipAddress);

    public static CreatePermissionCommand ToCommand(CreatePermissionRequest request, Guid? actorUserId, string ipAddress) =>
        new(request.Code, request.Name, request.Description ?? string.Empty, request.Resource, request.Action, actorUserId, ipAddress);

    public static PermissionResponse ToResponse(PermissionResult result) =>
        new(result.Id, result.Code, result.Name, result.Description, result.Resource, result.Action, result.CreatedAtUtc);

    public static RoleResponse ToResponse(RoleResult result) =>
        new(
            result.Id,
            result.Name,
            result.Description,
            result.IsSystem,
            result.CreatedAtUtc,
            result.UpdatedAtUtc,
            result.Permissions.Select(ToResponse).ToArray());

    public static UserResponse ToResponse(UserResult result) =>
        new(
            result.Id,
            result.Username,
            result.Email,
            result.FirstName,
            result.LastName,
            result.Status.ToString(),
            result.LastLoginAtUtc,
            result.CreatedAtUtc,
            result.UpdatedAtUtc,
            result.Roles,
            result.Permissions,
            result.TwoFactorEnabled);

    public static AuthResponse ToResponse(AuthResult result) =>
        new(
            result.AccessToken,
            result.AccessTokenExpiresAtUtc,
            result.RefreshToken,
            result.RefreshTokenExpiresAtUtc,
            result.User is null ? null : ToResponse(result.User),
            result.RequiresTwoFactor,
            result.TwoFactorToken,
            result.TwoFactorTokenExpiresAtUtc);

    public static TwoFactorSetupResponse ToResponse(TwoFactorSetupResult result) =>
        new(result.SecretKey, result.OtpAuthUri, result.ManualEntryKey);

    public static TwoFactorStatusResponse ToResponse(TwoFactorStatusResult result) =>
        new(result.Enabled, result.RemainingRecoveryCodes);

    public static RecoveryCodesResponse ToResponse(RecoveryCodesResult result) =>
        new(result.RecoveryCodes);

    public static SessionResponse ToResponse(SessionResult result) =>
        new(result.Id, result.CreatedAtUtc, result.ExpiresAtUtc, result.CreatedByIp);

    public static AuditLogResponse ToResponse(AuditLogResult result) =>
        new(
            result.Id,
            result.UserId,
            result.Action,
            result.Resource,
            result.Details,
            result.IpAddress,
            result.Succeeded,
            result.CreatedAtUtc);

    public static PagedResponse<TOut> ToPagedResponse<TIn, TOut>(PagedResult<TIn> result, Func<TIn, TOut> mapItem) =>
        new(
            result.Items.Select(mapItem).ToArray(),
            result.Page,
            result.PageSize,
            result.TotalCount,
            result.TotalPages);
}
