namespace IamService.Domain.Entities;

public sealed class AuditLog
{
    public Guid Id { get; private set; }
    public Guid? UserId { get; private set; }
    public string Action { get; private set; }
    public string Resource { get; private set; }
    public string Details { get; private set; }
    public string IpAddress { get; private set; }
    public bool Succeeded { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }

    private AuditLog(
        Guid id,
        Guid? userId,
        string action,
        string resource,
        string details,
        string ipAddress,
        bool succeeded,
        DateTime createdAtUtc)
    {
        Id = id;
        UserId = userId;
        Action = action;
        Resource = resource;
        Details = details;
        IpAddress = ipAddress;
        Succeeded = succeeded;
        CreatedAtUtc = createdAtUtc;
    }

    public static AuditLog CreateNew(
        Guid? userId,
        string action,
        string resource,
        string details,
        string ipAddress,
        bool succeeded,
        DateTime utcNow)
    {
        return new AuditLog(
            Guid.NewGuid(),
            userId,
            action,
            resource,
            details,
            ipAddress,
            succeeded,
            utcNow);
    }

    public static AuditLog Restore(
        Guid id,
        Guid? userId,
        string action,
        string resource,
        string details,
        string ipAddress,
        bool succeeded,
        DateTime createdAtUtc)
    {
        return new AuditLog(id, userId, action, resource, details, ipAddress, succeeded, createdAtUtc);
    }
}
