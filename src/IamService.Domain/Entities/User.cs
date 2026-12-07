using IamService.Domain.Enums;
using IamService.Domain.Exceptions;

namespace IamService.Domain.Entities;

public sealed class User
{
    public const int MaxFailedLoginAttempts = 5;
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    private readonly List<Role> _roles = [];

    public Guid Id { get; private set; }
    public string Username { get; private set; }
    public string Email { get; private set; }
    public string PasswordHash { get; private set; }
    public string FirstName { get; private set; }
    public string LastName { get; private set; }
    public UserStatus Status { get; private set; }
    public int FailedLoginAttempts { get; private set; }
    public DateTime? LockedUntilUtc { get; private set; }
    public DateTime? LastLoginAtUtc { get; private set; }
    public bool TwoFactorEnabled { get; private set; }
    public string? TwoFactorSecretKey { get; private set; }
    public DateTime CreatedAtUtc { get; private set; }
    public DateTime UpdatedAtUtc { get; private set; }
    public IReadOnlyCollection<Role> Roles => _roles.AsReadOnly();

    private User(
        Guid id,
        string username,
        string email,
        string passwordHash,
        string firstName,
        string lastName,
        UserStatus status,
        int failedLoginAttempts,
        DateTime? lockedUntilUtc,
        DateTime? lastLoginAtUtc,
        DateTime createdAtUtc,
        DateTime updatedAtUtc,
        IEnumerable<Role>? roles = null,
        bool twoFactorEnabled = false,
        string? twoFactorSecretKey = null)
    {
        Id = id;
        Username = username;
        Email = email;
        PasswordHash = passwordHash;
        FirstName = firstName;
        LastName = lastName;
        Status = status;
        FailedLoginAttempts = failedLoginAttempts;
        LockedUntilUtc = lockedUntilUtc;
        LastLoginAtUtc = lastLoginAtUtc;
        TwoFactorEnabled = twoFactorEnabled;
        TwoFactorSecretKey = twoFactorSecretKey;
        CreatedAtUtc = createdAtUtc;
        UpdatedAtUtc = updatedAtUtc;

        if (roles is not null)
        {
            _roles.AddRange(roles);
        }
    }

    public static User CreateNew(
        string username,
        string email,
        string passwordHash,
        string firstName,
        string lastName,
        DateTime utcNow)
    {
        if (string.IsNullOrWhiteSpace(username) || username.Trim().Length < 3)
            throw new ValidationDomainException("Username must be at least 3 characters.");
        if (string.IsNullOrWhiteSpace(email) || !email.Contains('@'))
            throw new ValidationDomainException("A valid email address is required.");
        if (string.IsNullOrWhiteSpace(passwordHash))
            throw new ValidationDomainException("Password hash is required.");

        return new User(
            Guid.NewGuid(),
            username.Trim(),
            email.Trim().ToLowerInvariant(),
            passwordHash,
            firstName?.Trim() ?? string.Empty,
            lastName?.Trim() ?? string.Empty,
            UserStatus.Active,
            0,
            null,
            null,
            utcNow,
            utcNow);
    }

    public static User Restore(
        Guid id,
        string username,
        string email,
        string passwordHash,
        string firstName,
        string lastName,
        UserStatus status,
        int failedLoginAttempts,
        DateTime? lockedUntilUtc,
        DateTime? lastLoginAtUtc,
        DateTime createdAtUtc,
        DateTime updatedAtUtc,
        IEnumerable<Role>? roles = null,
        bool twoFactorEnabled = false,
        string? twoFactorSecretKey = null)
    {
        return new User(
            id,
            username,
            email,
            passwordHash,
            firstName,
            lastName,
            status,
            failedLoginAttempts,
            lockedUntilUtc,
            lastLoginAtUtc,
            createdAtUtc,
            updatedAtUtc,
            roles,
            twoFactorEnabled,
            twoFactorSecretKey);
    }

    public bool IsCurrentlyLocked(DateTime utcNow)
    {
        return Status == UserStatus.Locked && LockedUntilUtc.HasValue && LockedUntilUtc.Value > utcNow;
    }

    public void EnsureCanAuthenticate(DateTime utcNow)
    {
        if (Status == UserStatus.Inactive)
            throw new UnauthorizedDomainException("User account is inactive.");

        if (Status == UserStatus.Locked)
        {
            if (LockedUntilUtc.HasValue && LockedUntilUtc.Value > utcNow)
                throw new UnauthorizedDomainException("User account is temporarily locked due to failed login attempts.");

            // Lockout expired; unlock automatically on next login check.
            Status = UserStatus.Active;
            FailedLoginAttempts = 0;
            LockedUntilUtc = null;
        }
    }

    public void RecordSuccessfulLogin(DateTime utcNow)
    {
        Status = UserStatus.Active;
        FailedLoginAttempts = 0;
        LockedUntilUtc = null;
        LastLoginAtUtc = utcNow;
        UpdatedAtUtc = utcNow;
    }

    public void RecordFailedLogin(DateTime utcNow)
    {
        FailedLoginAttempts++;
        if (FailedLoginAttempts >= MaxFailedLoginAttempts)
        {
            Status = UserStatus.Locked;
            LockedUntilUtc = utcNow.Add(LockoutDuration);
        }
        UpdatedAtUtc = utcNow;
    }

    public void UpdateProfile(string email, string firstName, string lastName, UserStatus status, DateTime utcNow)
    {
        UpdateOwnProfile(email, firstName, lastName, utcNow);
        Status = status;
        if (status == UserStatus.Active)
        {
            FailedLoginAttempts = 0;
            LockedUntilUtc = null;
        }
    }

    public void UpdateOwnProfile(string email, string firstName, string lastName, DateTime utcNow)
    {
        if (string.IsNullOrWhiteSpace(email) || !email.Contains('@'))
            throw new ValidationDomainException("A valid email address is required.");

        Email = email.Trim().ToLowerInvariant();
        FirstName = firstName?.Trim() ?? string.Empty;
        LastName = lastName?.Trim() ?? string.Empty;
        UpdatedAtUtc = utcNow;
    }

    public void Unlock(DateTime utcNow)
    {
        if (Status == UserStatus.Locked)
        {
            Status = UserStatus.Active;
        }
        FailedLoginAttempts = 0;
        LockedUntilUtc = null;
        UpdatedAtUtc = utcNow;
    }

    public void ChangePassword(string newPasswordHash, DateTime utcNow)
    {
        if (string.IsNullOrWhiteSpace(newPasswordHash))
            throw new ValidationDomainException("New password hash is required.");

        PasswordHash = newPasswordHash;
        UpdatedAtUtc = utcNow;
    }

    public void BeginTwoFactorSetup(string secretKey, DateTime utcNow)
    {
        if (TwoFactorEnabled)
            throw new ConflictException("Two-factor authentication is already enabled.");
        if (string.IsNullOrWhiteSpace(secretKey))
            throw new ValidationDomainException("Two-factor secret key is required.");

        TwoFactorSecretKey = secretKey.Trim();
        UpdatedAtUtc = utcNow;
    }

    public void ConfirmTwoFactorSetup(DateTime utcNow)
    {
        if (TwoFactorEnabled)
            throw new ConflictException("Two-factor authentication is already enabled.");
        if (string.IsNullOrWhiteSpace(TwoFactorSecretKey))
            throw new ValidationDomainException("Two-factor setup has not been initiated.");

        TwoFactorEnabled = true;
        UpdatedAtUtc = utcNow;
    }

    public void DisableTwoFactor(DateTime utcNow)
    {
        TwoFactorEnabled = false;
        TwoFactorSecretKey = null;
        UpdatedAtUtc = utcNow;
    }

    public void AssignRole(Role role, DateTime utcNow)
    {
        if (_roles.All(r => r.Id != role.Id))
        {
            _roles.Add(role);
            UpdatedAtUtc = utcNow;
        }
    }

    public void ReplaceRoles(IEnumerable<Role> roles, DateTime utcNow)
    {
        _roles.Clear();
        foreach (var role in roles.DistinctBy(r => r.Id))
        {
            _roles.Add(role);
        }
        UpdatedAtUtc = utcNow;
    }

    public IReadOnlyCollection<string> GetPermissionCodes()
    {
        return _roles
            .SelectMany(r => r.Permissions)
            .Select(p => p.Code)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }
}
