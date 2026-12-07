namespace IamService.Domain.Entities;

public sealed class RefreshToken
{
    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public string TokenHash { get; private set; }
    public DateTime ExpiresAtUtc { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }
    public string CreatedByIp { get; private set; }
    public DateTime? RevokedAtUtc { get; private set; }
    public string? RevokedByIp { get; private set; }
    public string? ReplacedByTokenHash { get; private set; }

    private RefreshToken(
        Guid id,
        Guid userId,
        string tokenHash,
        DateTime expiresAtUtc,
        DateTime createdAtUtc,
        string createdByIp,
        DateTime? revokedAtUtc,
        string? revokedByIp,
        string? replacedByTokenHash)
    {
        Id = id;
        UserId = userId;
        TokenHash = tokenHash;
        ExpiresAtUtc = expiresAtUtc;
        CreatedAtUtc = createdAtUtc;
        CreatedByIp = createdByIp;
        RevokedAtUtc = revokedAtUtc;
        RevokedByIp = revokedByIp;
        ReplacedByTokenHash = replacedByTokenHash;
    }

    public static RefreshToken CreateNew(
        Guid userId,
        string tokenHash,
        DateTime expiresAtUtc,
        DateTime createdAtUtc,
        string createdByIp)
    {
        return new RefreshToken(
            Guid.NewGuid(),
            userId,
            tokenHash,
            expiresAtUtc,
            createdAtUtc,
            createdByIp,
            null,
            null,
            null);
    }

    public static RefreshToken Restore(
        Guid id,
        Guid userId,
        string tokenHash,
        DateTime expiresAtUtc,
        DateTime createdAtUtc,
        string createdByIp,
        DateTime? revokedAtUtc,
        string? revokedByIp,
        string? replacedByTokenHash)
    {
        return new RefreshToken(
            id,
            userId,
            tokenHash,
            expiresAtUtc,
            createdAtUtc,
            createdByIp,
            revokedAtUtc,
            revokedByIp,
            replacedByTokenHash);
    }

    public bool IsExpired(DateTime utcNow) => utcNow >= ExpiresAtUtc;
    public bool IsRevoked => RevokedAtUtc.HasValue;
    public bool IsActive(DateTime utcNow) => !IsRevoked && !IsExpired(utcNow);

    public void Revoke(DateTime utcNow, string? ipAddress, string? replacedByTokenHash = null)
    {
        if (RevokedAtUtc.HasValue)
            return;

        RevokedAtUtc = utcNow;
        RevokedByIp = ipAddress;
        ReplacedByTokenHash = replacedByTokenHash;
    }
}
