using IamService.Domain.Enums;

namespace IamService.Application.DTOs.Commands;

public sealed record RegisterCommand(
    string Username,
    string Email,
    string Password,
    string FirstName,
    string LastName,
    string IpAddress);

public sealed record LoginCommand(
    string UsernameOrEmail,
    string Password,
    string IpAddress);

public sealed record RefreshTokenCommand(
    string RefreshToken,
    string IpAddress);

public sealed record RevokeTokenCommand(
    string RefreshToken,
    string IpAddress);

public sealed record ChangePasswordCommand(
    Guid UserId,
    string CurrentPassword,
    string NewPassword,
    string IpAddress);

public sealed record UpdateOwnProfileCommand(
    Guid UserId,
    string Email,
    string FirstName,
    string LastName,
    string IpAddress);

public sealed record LogoutAllCommand(
    Guid UserId,
    string IpAddress);

public sealed record RevokeSessionCommand(
    Guid UserId,
    Guid SessionId,
    string IpAddress);

public sealed record SetupTwoFactorCommand(
    Guid UserId,
    string IpAddress);

public sealed record EnableTwoFactorCommand(
    Guid UserId,
    string Code,
    string IpAddress);

public sealed record VerifyTwoFactorLoginCommand(
    string TwoFactorToken,
    string Code,
    string IpAddress);

public sealed record DisableTwoFactorCommand(
    Guid UserId,
    string Password,
    string Code,
    string IpAddress);

public sealed record RegenerateRecoveryCodesCommand(
    Guid UserId,
    string Password,
    string Code,
    string IpAddress);

public sealed record CreateUserCommand(
    string Username,
    string Email,
    string Password,
    string FirstName,
    string LastName,
    IReadOnlyCollection<Guid> RoleIds,
    Guid? ActorUserId = null,
    string IpAddress = "unknown");

public sealed record UpdateUserCommand(
    Guid UserId,
    string Email,
    string FirstName,
    string LastName,
    UserStatus Status,
    Guid? ActorUserId = null,
    string IpAddress = "unknown");

public sealed record AssignRolesCommand(
    Guid UserId,
    IReadOnlyCollection<Guid> RoleIds,
    Guid? ActorUserId = null,
    string IpAddress = "unknown");

public sealed record AdminResetPasswordCommand(
    Guid UserId,
    string NewPassword,
    Guid? ActorUserId = null,
    string IpAddress = "unknown");

public sealed record CreateRoleCommand(
    string Name,
    string Description,
    IReadOnlyCollection<Guid> PermissionIds,
    Guid? ActorUserId = null,
    string IpAddress = "unknown");

public sealed record UpdateRoleCommand(
    Guid RoleId,
    string Name,
    string Description,
    Guid? ActorUserId = null,
    string IpAddress = "unknown");

public sealed record AssignPermissionsCommand(
    Guid RoleId,
    IReadOnlyCollection<Guid> PermissionIds,
    Guid? ActorUserId = null,
    string IpAddress = "unknown");

public sealed record CreatePermissionCommand(
    string Code,
    string Name,
    string Description,
    string Resource,
    string Action,
    Guid? ActorUserId = null,
    string IpAddress = "unknown");
