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

public sealed record CreateUserCommand(
    string Username,
    string Email,
    string Password,
    string FirstName,
    string LastName,
    IReadOnlyCollection<Guid> RoleIds);

public sealed record UpdateUserCommand(
    Guid UserId,
    string Email,
    string FirstName,
    string LastName,
    UserStatus Status);

public sealed record AssignRolesCommand(
    Guid UserId,
    IReadOnlyCollection<Guid> RoleIds);

public sealed record CreateRoleCommand(
    string Name,
    string Description,
    IReadOnlyCollection<Guid> PermissionIds);

public sealed record UpdateRoleCommand(
    Guid RoleId,
    string Name,
    string Description);

public sealed record AssignPermissionsCommand(
    Guid RoleId,
    IReadOnlyCollection<Guid> PermissionIds);

public sealed record CreatePermissionCommand(
    string Code,
    string Name,
    string Description,
    string Resource,
    string Action);
