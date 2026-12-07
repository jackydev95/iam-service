namespace IamService.Api.Contracts.Responses;

public sealed record PermissionResponse(
    Guid Id,
    string Code,
    string Name,
    string Description,
    string Resource,
    string Action,
    DateTime CreatedAtUtc);

public sealed record RoleResponse(
    Guid Id,
    string Name,
    string Description,
    bool IsSystem,
    DateTime CreatedAtUtc,
    DateTime UpdatedAtUtc,
    IReadOnlyCollection<PermissionResponse> Permissions);

public sealed record UserResponse(
    Guid Id,
    string Username,
    string Email,
    string FirstName,
    string LastName,
    string Status,
    DateTime? LastLoginAtUtc,
    DateTime CreatedAtUtc,
    DateTime UpdatedAtUtc,
    IReadOnlyCollection<string> Roles,
    IReadOnlyCollection<string> Permissions);

public sealed record AuthResponse(
    string AccessToken,
    DateTime AccessTokenExpiresAtUtc,
    string RefreshToken,
    DateTime RefreshTokenExpiresAtUtc,
    UserResponse User);

public sealed record SessionResponse(
    Guid Id,
    DateTime CreatedAtUtc,
    DateTime ExpiresAtUtc,
    string CreatedByIp);

public sealed record AuditLogResponse(
    Guid Id,
    Guid? UserId,
    string Action,
    string Resource,
    string Details,
    string IpAddress,
    bool Succeeded,
    DateTime CreatedAtUtc);

public sealed record PagedResponse<T>(
    IReadOnlyList<T> Items,
    int Page,
    int PageSize,
    int TotalCount,
    int TotalPages);
