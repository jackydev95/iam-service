using IamService.Domain.Exceptions;

namespace IamService.Domain.Entities;

public sealed class Permission
{
    public Guid Id { get; private set; }
    public string Code { get; private set; }
    public string Name { get; private set; }
    public string Description { get; private set; }
    public string Resource { get; private set; }
    public string Action { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }

    private Permission(
        Guid id,
        string code,
        string name,
        string description,
        string resource,
        string action,
        DateTime createdAtUtc)
    {
        Id = id;
        Code = code;
        Name = name;
        Description = description;
        Resource = resource;
        Action = action;
        CreatedAtUtc = createdAtUtc;
    }

    public static Permission CreateNew(
        string code,
        string name,
        string description,
        string resource,
        string action,
        DateTime utcNow)
    {
        if (string.IsNullOrWhiteSpace(code))
            throw new ValidationDomainException("Permission code is required.");
        if (string.IsNullOrWhiteSpace(name))
            throw new ValidationDomainException("Permission name is required.");
        if (string.IsNullOrWhiteSpace(resource))
            throw new ValidationDomainException("Permission resource is required.");
        if (string.IsNullOrWhiteSpace(action))
            throw new ValidationDomainException("Permission action is required.");

        return new Permission(
            Guid.NewGuid(),
            code.Trim().ToLowerInvariant(),
            name.Trim(),
            description?.Trim() ?? string.Empty,
            resource.Trim().ToLowerInvariant(),
            action.Trim().ToLowerInvariant(),
            utcNow);
    }

    public static Permission Restore(
        Guid id,
        string code,
        string name,
        string description,
        string resource,
        string action,
        DateTime createdAtUtc)
    {
        return new Permission(id, code, name, description, resource, action, createdAtUtc);
    }
}
