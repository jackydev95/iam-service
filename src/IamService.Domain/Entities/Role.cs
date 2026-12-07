using IamService.Domain.Exceptions;

namespace IamService.Domain.Entities;

public sealed class Role
{
    private readonly List<Permission> _permissions = [];

    public Guid Id { get; private set; }
    public string Name { get; private set; }
    public string NormalizedName { get; private set; }
    public string Description { get; private set; }
    public bool IsSystem { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }
    public DateTime UpdatedAtUtc { get; private set; }
    public IReadOnlyCollection<Permission> Permissions => _permissions.AsReadOnly();

    private Role(
        Guid id,
        string name,
        string normalizedName,
        string description,
        bool isSystem,
        DateTime createdAtUtc,
        DateTime updatedAtUtc,
        IEnumerable<Permission>? permissions = null)
    {
        Id = id;
        Name = name;
        NormalizedName = normalizedName;
        Description = description;
        IsSystem = isSystem;
        CreatedAtUtc = createdAtUtc;
        UpdatedAtUtc = updatedAtUtc;

        if (permissions is not null)
        {
            _permissions.AddRange(permissions);
        }
    }

    public static Role CreateNew(string name, string description, bool isSystem, DateTime utcNow)
    {
        if (string.IsNullOrWhiteSpace(name))
            throw new ValidationDomainException("Role name is required.");

        var trimmedName = name.Trim();
        return new Role(
            Guid.NewGuid(),
            trimmedName,
            trimmedName.ToUpperInvariant(),
            description?.Trim() ?? string.Empty,
            isSystem,
            utcNow,
            utcNow);
    }

    public static Role Restore(
        Guid id,
        string name,
        string normalizedName,
        string description,
        bool isSystem,
        DateTime createdAtUtc,
        DateTime updatedAtUtc,
        IEnumerable<Permission>? permissions = null)
    {
        return new Role(id, name, normalizedName, description, isSystem, createdAtUtc, updatedAtUtc, permissions);
    }

    public void Update(string name, string description, DateTime utcNow)
    {
        if (IsSystem)
            throw new ValidationDomainException("System roles cannot be renamed.");
        if (string.IsNullOrWhiteSpace(name))
            throw new ValidationDomainException("Role name is required.");

        Name = name.Trim();
        NormalizedName = Name.ToUpperInvariant();
        Description = description?.Trim() ?? string.Empty;
        UpdatedAtUtc = utcNow;
    }

    public void ReplacePermissions(IEnumerable<Permission> permissions, DateTime utcNow)
    {
        _permissions.Clear();
        foreach (var permission in permissions.DistinctBy(p => p.Id))
        {
            _permissions.Add(permission);
        }
        UpdatedAtUtc = utcNow;
    }
}
