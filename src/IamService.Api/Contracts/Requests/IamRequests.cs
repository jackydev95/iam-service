using System.ComponentModel.DataAnnotations;
using IamService.Domain.Enums;

namespace IamService.Api.Contracts.Requests;

public sealed record RegisterRequest(
    [Required, MinLength(3), MaxLength(64)] string Username,
    [Required, EmailAddress, MaxLength(256)] string Email,
    [Required, MinLength(8), MaxLength(128)] string Password,
    [MaxLength(100)] string FirstName,
    [MaxLength(100)] string LastName);

public sealed record LoginRequest(
    [Required] string UsernameOrEmail,
    [Required] string Password);

public sealed record RefreshTokenRequest(
    [Required] string RefreshToken);

public sealed record RevokeTokenRequest(
    [Required] string RefreshToken);

public sealed record ChangePasswordRequest(
    [Required] string CurrentPassword,
    [Required, MinLength(8), MaxLength(128)] string NewPassword);

public sealed record UpdateOwnProfileRequest(
    [Required, EmailAddress, MaxLength(256)] string Email,
    [MaxLength(100)] string FirstName,
    [MaxLength(100)] string LastName);

public sealed record AdminResetPasswordRequest(
    [Required, MinLength(8), MaxLength(128)] string NewPassword);

public sealed record EnableTwoFactorRequest(
    [Required, MinLength(6), MaxLength(16)] string Code);

public sealed record VerifyTwoFactorLoginRequest(
    [Required] string TwoFactorToken,
    [Required, MinLength(6), MaxLength(16)] string Code);

public sealed record DisableTwoFactorRequest(
    [Required] string Password,
    [Required, MinLength(6), MaxLength(16)] string Code);

public sealed record RegenerateRecoveryCodesRequest(
    [Required] string Password,
    [Required, MinLength(6), MaxLength(16)] string Code);

public sealed record CreateUserRequest(
    [Required, MinLength(3), MaxLength(64)] string Username,
    [Required, EmailAddress, MaxLength(256)] string Email,
    [Required, MinLength(8), MaxLength(128)] string Password,
    [MaxLength(100)] string FirstName,
    [MaxLength(100)] string LastName,
    IReadOnlyCollection<Guid>? RoleIds);

public sealed record UpdateUserRequest(
    [Required, EmailAddress, MaxLength(256)] string Email,
    [MaxLength(100)] string FirstName,
    [MaxLength(100)] string LastName,
    UserStatus Status);

public sealed record AssignRolesRequest(
    [Required] IReadOnlyCollection<Guid> RoleIds);

public sealed record CreateRoleRequest(
    [Required, MinLength(2), MaxLength(64)] string Name,
    [MaxLength(256)] string Description,
    IReadOnlyCollection<Guid>? PermissionIds);

public sealed record UpdateRoleRequest(
    [Required, MinLength(2), MaxLength(64)] string Name,
    [MaxLength(256)] string Description);

public sealed record AssignPermissionsRequest(
    [Required] IReadOnlyCollection<Guid> PermissionIds);

public sealed record CreatePermissionRequest(
    [Required, MinLength(3), MaxLength(128)] string Code,
    [Required, MinLength(2), MaxLength(128)] string Name,
    [MaxLength(256)] string Description,
    [Required, MaxLength(64)] string Resource,
    [Required, MaxLength(64)] string Action);
