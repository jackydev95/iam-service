using IamService.Domain.Exceptions;

namespace IamService.Application.Services;

public static class PasswordPolicy
{
    public static void EnsureStrong(string password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Length < 8)
            throw new ValidationDomainException("Password must be at least 8 characters long.");

        bool hasUpper = password.Any(char.IsUpper);
        bool hasLower = password.Any(char.IsLower);
        bool hasDigit = password.Any(char.IsDigit);

        if (!hasUpper || !hasLower || !hasDigit)
            throw new ValidationDomainException("Password must contain at least one uppercase letter, one lowercase letter, and one digit.");
    }
}
