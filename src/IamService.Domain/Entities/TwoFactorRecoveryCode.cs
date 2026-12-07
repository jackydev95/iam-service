namespace IamService.Domain.Entities;

public sealed class TwoFactorRecoveryCode
{
    public Guid Id { get; private set; }
    public Guid UserId { get; private set; }
    public string CodeHash { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }
    public DateTime? UsedAtUtc { get; private set; }

    private TwoFactorRecoveryCode(
        Guid id,
        Guid userId,
        string codeHash,
        DateTime createdAtUtc,
        DateTime? usedAtUtc)
    {
        Id = id;
        UserId = userId;
        CodeHash = codeHash;
        CreatedAtUtc = createdAtUtc;
        UsedAtUtc = usedAtUtc;
    }

    public static TwoFactorRecoveryCode CreateNew(Guid userId, string codeHash, DateTime utcNow)
    {
        return new TwoFactorRecoveryCode(Guid.NewGuid(), userId, codeHash, utcNow, null);
    }

    public static TwoFactorRecoveryCode Restore(
        Guid id,
        Guid userId,
        string codeHash,
        DateTime createdAtUtc,
        DateTime? usedAtUtc)
    {
        return new TwoFactorRecoveryCode(id, userId, codeHash, createdAtUtc, usedAtUtc);
    }

    public bool IsUsed => UsedAtUtc.HasValue;

    public void MarkUsed(DateTime utcNow)
    {
        if (!UsedAtUtc.HasValue)
        {
            UsedAtUtc = utcNow;
        }
    }
}
