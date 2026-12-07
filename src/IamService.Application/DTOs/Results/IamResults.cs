using IamService.Domain.Enums;

namespace IamService.Application.DTOs.Results;

public sealed record PermissionResult(
    Guid Id,
    string Code,
    string Name,
    string Description,
    string Resource,
    string Action,
    DateTime CreatedAtUtc);

public sealed record RoleResult(
    Guid Id,
    string Name,
    string Description,
    bool IsSystem,
    DateTime CreatedAtUtc,
    DateTime UpdatedAtUtc,
    IReadOnlyCollection<PermissionResult> Permissions);

public sealed record UserResult(
    Guid Id,
    string Username,
    string Email,
    string FirstName,
    string LastName,
    UserStatus Status,
    DateTime? LastLoginAtUtc,
    DateTime CreatedAtUtc,
    DateTime UpdatedAtUtc,
    IReadOnlyCollection<string> Roles,
    IReadOnlyCollection<string> Permissions,
    bool TwoFactorEnabled = false);

public sealed record AuthResult(
    string? AccessToken,
    DateTime? AccessTokenExpiresAtUtc,
    string? RefreshToken,
    DateTime? RefreshTokenExpiresAtUtc,
    UserResult? User,
    bool RequiresTwoFactor = false,
    string? TwoFactorToken = null,
    DateTime? TwoFactorTokenExpiresAtUtc = null);

public sealed record TwoFactorSetupResult(
    string SecretKey,
    string OtpAuthUri,
    string ManualEntryKey);

public sealed record TwoFactorStatusResult(
    bool Enabled,
    int RemainingRecoveryCodes);

public sealed record RecoveryCodesResult(
    IReadOnlyList<string> RecoveryCodes);

public sealed record SessionResult(
    Guid Id,
    DateTime CreatedAtUtc,
    DateTime ExpiresAtUtc,
    string CreatedByIp);

public sealed record AuditLogResult(
    Guid Id,
    Guid? UserId,
    string Action,
    string Resource,
    string Details,
    string IpAddress,
    bool Succeeded,
    DateTime CreatedAtUtc);

public sealed record PagedResult<T>(
    IReadOnlyList<T> Items,
    int Page,
    int PageSize,
    int TotalCount)
{
    public int TotalPages => PageSize <= 0 ? 0 : (int)Math.Ceiling((double)TotalCount / PageSize);
}
