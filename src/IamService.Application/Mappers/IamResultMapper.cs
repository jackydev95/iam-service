using IamService.Application.DTOs.Results;
using IamService.Domain.Entities;

namespace IamService.Application.Mappers;

public static class IamResultMapper
{
    public static PermissionResult ToResult(Permission permission) =>
        new(
            permission.Id,
            permission.Code,
            permission.Name,
            permission.Description,
            permission.Resource,
            permission.Action,
            permission.CreatedAtUtc);

    public static RoleResult ToResult(Role role) =>
        new(
            role.Id,
            role.Name,
            role.Description,
            role.IsSystem,
            role.CreatedAtUtc,
            role.UpdatedAtUtc,
            role.Permissions.Select(ToResult).ToArray());

    public static UserResult ToResult(User user) =>
        new(
            user.Id,
            user.Username,
            user.Email,
            user.FirstName,
            user.LastName,
            user.Status,
            user.LastLoginAtUtc,
            user.CreatedAtUtc,
            user.UpdatedAtUtc,
            user.Roles.Select(r => r.Name).ToArray(),
            user.GetPermissionCodes(),
            user.TwoFactorEnabled);

    public static SessionResult ToResult(RefreshToken token) =>
        new(
            token.Id,
            token.CreatedAtUtc,
            token.ExpiresAtUtc,
            token.CreatedByIp);

    public static AuditLogResult ToResult(AuditLog log) =>
        new(
            log.Id,
            log.UserId,
            log.Action,
            log.Resource,
            log.Details,
            log.IpAddress,
            log.Succeeded,
            log.CreatedAtUtc);
}
