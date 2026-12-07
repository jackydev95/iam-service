using IamService.Domain.Entities;
using IamService.Domain.Enums;
using IamService.Infrastructure.Persistence.Entities;

namespace IamService.Infrastructure.Persistence.Mappers;

internal static class PersistenceMapper
{
    public static Permission ToDomain(PermissionEntity entity) =>
        Permission.Restore(
            entity.Id,
            entity.Code,
            entity.Name,
            entity.Description,
            entity.Resource,
            entity.Action,
            entity.CreatedAtUtc);

    public static PermissionEntity ToEntity(Permission domain) =>
        new()
        {
            Id = domain.Id,
            Code = domain.Code,
            Name = domain.Name,
            Description = domain.Description,
            Resource = domain.Resource,
            Action = domain.Action,
            CreatedAtUtc = domain.CreatedAtUtc
        };

    public static Role ToDomain(RoleEntity entity) =>
        Role.Restore(
            entity.Id,
            entity.Name,
            entity.NormalizedName,
            entity.Description,
            entity.IsSystem,
            entity.CreatedAtUtc,
            entity.UpdatedAtUtc,
            entity.RolePermissions.Select(rp => ToDomain(rp.Permission)));

    public static User ToDomain(UserEntity entity) =>
        User.Restore(
            entity.Id,
            entity.Username,
            entity.Email,
            entity.PasswordHash,
            entity.FirstName,
            entity.LastName,
            (UserStatus)entity.Status,
            entity.FailedLoginAttempts,
            entity.LockedUntilUtc,
            entity.LastLoginAtUtc,
            entity.CreatedAtUtc,
            entity.UpdatedAtUtc,
            entity.UserRoles.Select(ur => ToDomain(ur.Role)),
            entity.TwoFactorEnabled,
            entity.TwoFactorSecretKey);

    public static RefreshToken ToDomain(RefreshTokenEntity entity) =>
        RefreshToken.Restore(
            entity.Id,
            entity.UserId,
            entity.TokenHash,
            entity.ExpiresAtUtc,
            entity.CreatedAtUtc,
            entity.CreatedByIp,
            entity.RevokedAtUtc,
            entity.RevokedByIp,
            entity.ReplacedByTokenHash);

    public static RefreshTokenEntity ToEntity(RefreshToken domain) =>
        new()
        {
            Id = domain.Id,
            UserId = domain.UserId,
            TokenHash = domain.TokenHash,
            ExpiresAtUtc = domain.ExpiresAtUtc,
            CreatedAtUtc = domain.CreatedAtUtc,
            CreatedByIp = domain.CreatedByIp,
            RevokedAtUtc = domain.RevokedAtUtc,
            RevokedByIp = domain.RevokedByIp,
            ReplacedByTokenHash = domain.ReplacedByTokenHash
        };

    public static AuditLog ToDomain(AuditLogEntity entity) =>
        AuditLog.Restore(
            entity.Id,
            entity.UserId,
            entity.Action,
            entity.Resource,
            entity.Details,
            entity.IpAddress,
            entity.Succeeded,
            entity.CreatedAtUtc);

    public static AuditLogEntity ToEntity(AuditLog domain) =>
        new()
        {
            Id = domain.Id,
            UserId = domain.UserId,
            Action = domain.Action,
            Resource = domain.Resource,
            Details = domain.Details,
            IpAddress = domain.IpAddress,
            Succeeded = domain.Succeeded,
            CreatedAtUtc = domain.CreatedAtUtc
        };

    public static TwoFactorRecoveryCode ToDomain(TwoFactorRecoveryCodeEntity entity) =>
        TwoFactorRecoveryCode.Restore(
            entity.Id,
            entity.UserId,
            entity.CodeHash,
            entity.CreatedAtUtc,
            entity.UsedAtUtc);

    public static TwoFactorRecoveryCodeEntity ToEntity(TwoFactorRecoveryCode domain) =>
        new()
        {
            Id = domain.Id,
            UserId = domain.UserId,
            CodeHash = domain.CodeHash,
            CreatedAtUtc = domain.CreatedAtUtc,
            UsedAtUtc = domain.UsedAtUtc
        };
}
