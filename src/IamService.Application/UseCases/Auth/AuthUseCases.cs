using IamService.Application.DTOs.Commands;
using IamService.Application.DTOs.Results;
using IamService.Application.Mappers;
using IamService.Application.Ports.In;
using IamService.Application.Ports.Out;
using IamService.Application.Services;
using IamService.Domain.Entities;
using IamService.Domain.Exceptions;
using IamService.Domain.Repositories;

namespace IamService.Application.UseCases.Auth;

public sealed class RegisterUseCaseImpl : IRegisterUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IRoleRepository _roleRepository;
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IPasswordHasherPort _passwordHasher;
    private readonly ITokenGeneratorPort _tokenGenerator;
    private readonly IClockPort _clock;

    public RegisterUseCaseImpl(
        IUserRepository userRepository,
        IRoleRepository roleRepository,
        IRefreshTokenRepository refreshTokenRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IPasswordHasherPort passwordHasher,
        ITokenGeneratorPort tokenGenerator,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _roleRepository = roleRepository;
        _refreshTokenRepository = refreshTokenRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _passwordHasher = passwordHasher;
        _tokenGenerator = tokenGenerator;
        _clock = clock;
    }

    public async Task<AuthResult> ExecuteAsync(RegisterCommand command, CancellationToken cancellationToken = default)
    {
        PasswordPolicy.EnsureStrong(command.Password);

        if (await _userRepository.ExistsByUsernameAsync(command.Username.Trim(), cancellationToken))
            throw new ConflictException($"Username '{command.Username}' is already taken.");

        var normalizedEmail = command.Email.Trim().ToLowerInvariant();
        if (await _userRepository.ExistsByEmailAsync(normalizedEmail, cancellationToken))
            throw new ConflictException($"Email '{command.Email}' is already registered.");

        var utcNow = _clock.UtcNow;
        var passwordHash = _passwordHasher.Hash(command.Password);
        var user = User.CreateNew(
            command.Username,
            normalizedEmail,
            passwordHash,
            command.FirstName,
            command.LastName,
            utcNow);

        var defaultRole = await _roleRepository.GetByNameAsync("User", cancellationToken);
        if (defaultRole is not null)
        {
            user.AssignRole(defaultRole, utcNow);
        }

        var tokenPair = _tokenGenerator.GenerateTokens(user);
        var refreshToken = RefreshToken.CreateNew(
            user.Id,
            tokenPair.RefreshTokenHash,
            tokenPair.RefreshTokenExpiresAtUtc,
            utcNow,
            command.IpAddress);

        await _userRepository.AddAsync(user, cancellationToken);
        await _refreshTokenRepository.AddAsync(refreshToken, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(user.Id, "Auth.Register", "User", $"Registered user '{user.Username}'.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return new AuthResult(
            tokenPair.AccessToken,
            tokenPair.AccessTokenExpiresAtUtc,
            tokenPair.RefreshToken,
            tokenPair.RefreshTokenExpiresAtUtc,
            IamResultMapper.ToResult(user));
    }
}

public sealed class LoginUseCaseImpl : ILoginUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IPasswordHasherPort _passwordHasher;
    private readonly ITokenGeneratorPort _tokenGenerator;
    private readonly IClockPort _clock;

    public LoginUseCaseImpl(
        IUserRepository userRepository,
        IRefreshTokenRepository refreshTokenRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IPasswordHasherPort passwordHasher,
        ITokenGeneratorPort tokenGenerator,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _refreshTokenRepository = refreshTokenRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _passwordHasher = passwordHasher;
        _tokenGenerator = tokenGenerator;
        _clock = clock;
    }

    public async Task<AuthResult> ExecuteAsync(LoginCommand command, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(command.UsernameOrEmail) || string.IsNullOrWhiteSpace(command.Password))
            throw new UnauthorizedDomainException("Invalid credentials.");

        var utcNow = _clock.UtcNow;
        var user = await _userRepository.GetByUsernameOrEmailAsync(command.UsernameOrEmail.Trim(), cancellationToken);
        if (user is null)
        {
            await _auditLogRepository.AddAsync(
                AuditLog.CreateNew(null, "Auth.Login", "User", $"Failed login for unknown identifier '{command.UsernameOrEmail}'.", command.IpAddress, false, utcNow),
                cancellationToken);
            await _unitOfWork.SaveChangesAsync(cancellationToken);
            throw new UnauthorizedDomainException("Invalid credentials.");
        }

        user.EnsureCanAuthenticate(utcNow);

        if (!_passwordHasher.Verify(command.Password, user.PasswordHash))
        {
            user.RecordFailedLogin(utcNow);
            await _userRepository.UpdateAsync(user, cancellationToken);
            await _auditLogRepository.AddAsync(
                AuditLog.CreateNew(user.Id, "Auth.Login", "User", "Invalid password attempt.", command.IpAddress, false, utcNow),
                cancellationToken);
            await _unitOfWork.SaveChangesAsync(cancellationToken);
            throw new UnauthorizedDomainException("Invalid credentials.");
        }

        if (user.TwoFactorEnabled)
        {
            var challenge = _tokenGenerator.GenerateTwoFactorChallengeToken(user);
            await _auditLogRepository.AddAsync(
                AuditLog.CreateNew(user.Id, "Auth.LoginChallenge", "User", $"2FA challenge issued for '{user.Username}'.", command.IpAddress, true, utcNow),
                cancellationToken);
            await _unitOfWork.SaveChangesAsync(cancellationToken);

            return new AuthResult(
                AccessToken: null,
                AccessTokenExpiresAtUtc: null,
                RefreshToken: null,
                RefreshTokenExpiresAtUtc: null,
                User: null,
                RequiresTwoFactor: true,
                TwoFactorToken: challenge.TwoFactorToken,
                TwoFactorTokenExpiresAtUtc: challenge.ExpiresAtUtc);
        }

        user.RecordSuccessfulLogin(utcNow);
        var tokenPair = _tokenGenerator.GenerateTokens(user);
        var refreshToken = RefreshToken.CreateNew(
            user.Id,
            tokenPair.RefreshTokenHash,
            tokenPair.RefreshTokenExpiresAtUtc,
            utcNow,
            command.IpAddress);

        await _userRepository.UpdateAsync(user, cancellationToken);
        await _refreshTokenRepository.AddAsync(refreshToken, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(user.Id, "Auth.Login", "User", $"User '{user.Username}' logged in.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return new AuthResult(
            tokenPair.AccessToken,
            tokenPair.AccessTokenExpiresAtUtc,
            tokenPair.RefreshToken,
            tokenPair.RefreshTokenExpiresAtUtc,
            IamResultMapper.ToResult(user));
    }
}

public sealed class RefreshTokenUseCaseImpl : IRefreshTokenUseCase
{
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly IUserRepository _userRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly ITokenGeneratorPort _tokenGenerator;
    private readonly IClockPort _clock;

    public RefreshTokenUseCaseImpl(
        IRefreshTokenRepository refreshTokenRepository,
        IUserRepository userRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        ITokenGeneratorPort tokenGenerator,
        IClockPort clock)
    {
        _refreshTokenRepository = refreshTokenRepository;
        _userRepository = userRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _tokenGenerator = tokenGenerator;
        _clock = clock;
    }

    public async Task<AuthResult> ExecuteAsync(RefreshTokenCommand command, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(command.RefreshToken))
            throw new UnauthorizedDomainException("Refresh token is required.");

        var utcNow = _clock.UtcNow;
        var tokenHash = _tokenGenerator.HashRefreshToken(command.RefreshToken);
        var existingToken = await _refreshTokenRepository.GetByTokenHashAsync(tokenHash, cancellationToken);

        if (existingToken is null)
            throw new UnauthorizedDomainException("Invalid refresh token.");

        // Token reuse detection: revoke all active tokens for the user if a revoked token is replayed.
        if (existingToken.IsRevoked)
        {
            await _refreshTokenRepository.RevokeAllForUserAsync(existingToken.UserId, utcNow, command.IpAddress, cancellationToken);
            await _auditLogRepository.AddAsync(
                AuditLog.CreateNew(existingToken.UserId, "Auth.TokenReuseDetected", "RefreshToken", "Revoked refresh token reuse detected; all active tokens revoked.", command.IpAddress, false, utcNow),
                cancellationToken);
            await _unitOfWork.SaveChangesAsync(cancellationToken);
            throw new UnauthorizedDomainException("Refresh token has been revoked.");
        }

        if (existingToken.IsExpired(utcNow))
            throw new UnauthorizedDomainException("Refresh token has expired.");

        var user = await _userRepository.GetByIdAsync(existingToken.UserId, cancellationToken)
            ?? throw new UnauthorizedDomainException("User not found.");

        user.EnsureCanAuthenticate(utcNow);

        var tokenPair = _tokenGenerator.GenerateTokens(user);
        existingToken.Revoke(utcNow, command.IpAddress, tokenPair.RefreshTokenHash);
        var replacementToken = RefreshToken.CreateNew(
            user.Id,
            tokenPair.RefreshTokenHash,
            tokenPair.RefreshTokenExpiresAtUtc,
            utcNow,
            command.IpAddress);

        await _refreshTokenRepository.UpdateAsync(existingToken, cancellationToken);
        await _refreshTokenRepository.AddAsync(replacementToken, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(user.Id, "Auth.Refresh", "RefreshToken", "Rotated refresh token.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return new AuthResult(
            tokenPair.AccessToken,
            tokenPair.AccessTokenExpiresAtUtc,
            tokenPair.RefreshToken,
            tokenPair.RefreshTokenExpiresAtUtc,
            IamResultMapper.ToResult(user));
    }
}

public sealed class RevokeTokenUseCaseImpl : IRevokeTokenUseCase
{
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly ITokenGeneratorPort _tokenGenerator;
    private readonly IClockPort _clock;

    public RevokeTokenUseCaseImpl(
        IRefreshTokenRepository refreshTokenRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        ITokenGeneratorPort tokenGenerator,
        IClockPort clock)
    {
        _refreshTokenRepository = refreshTokenRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _tokenGenerator = tokenGenerator;
        _clock = clock;
    }

    public async Task ExecuteAsync(RevokeTokenCommand command, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(command.RefreshToken))
            throw new ValidationDomainException("Refresh token is required.");

        var utcNow = _clock.UtcNow;
        var tokenHash = _tokenGenerator.HashRefreshToken(command.RefreshToken);
        var token = await _refreshTokenRepository.GetByTokenHashAsync(tokenHash, cancellationToken)
            ?? throw new EntityNotFoundException("RefreshToken", "token");

        if (!token.IsActive(utcNow))
            return;

        token.Revoke(utcNow, command.IpAddress);
        await _refreshTokenRepository.UpdateAsync(token, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(token.UserId, "Auth.Revoke", "RefreshToken", "Refresh token revoked.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);
    }
}

public sealed class ChangePasswordUseCaseImpl : IChangePasswordUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IPasswordHasherPort _passwordHasher;
    private readonly IClockPort _clock;

    public ChangePasswordUseCaseImpl(
        IUserRepository userRepository,
        IRefreshTokenRepository refreshTokenRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IPasswordHasherPort passwordHasher,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _refreshTokenRepository = refreshTokenRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _passwordHasher = passwordHasher;
        _clock = clock;
    }

    public async Task ExecuteAsync(ChangePasswordCommand command, CancellationToken cancellationToken = default)
    {
        PasswordPolicy.EnsureStrong(command.NewPassword);

        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        if (!_passwordHasher.Verify(command.CurrentPassword, user.PasswordHash))
            throw new UnauthorizedDomainException("Current password is incorrect.");

        var utcNow = _clock.UtcNow;
        user.ChangePassword(_passwordHasher.Hash(command.NewPassword), utcNow);

        await _userRepository.UpdateAsync(user, cancellationToken);
        await _refreshTokenRepository.RevokeAllForUserAsync(user.Id, utcNow, command.IpAddress, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(user.Id, "Auth.ChangePassword", "User", "Password changed and active sessions revoked.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);
    }
}

public sealed class UpdateOwnProfileUseCaseImpl : IUpdateOwnProfileUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public UpdateOwnProfileUseCaseImpl(
        IUserRepository userRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<UserResult> ExecuteAsync(UpdateOwnProfileCommand command, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        var normalizedEmail = command.Email.Trim().ToLowerInvariant();
        if (!string.Equals(user.Email, normalizedEmail, StringComparison.OrdinalIgnoreCase)
            && await _userRepository.ExistsByEmailAsync(normalizedEmail, cancellationToken))
        {
            throw new ConflictException($"Email '{command.Email}' is already in use.");
        }

        var utcNow = _clock.UtcNow;
        user.UpdateOwnProfile(normalizedEmail, command.FirstName, command.LastName, utcNow);
        await _userRepository.UpdateAsync(user, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(user.Id, "Auth.UpdateProfile", "User", "User updated own profile.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(user);
    }
}

public sealed class LogoutAllUseCaseImpl : ILogoutAllUseCase
{
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public LogoutAllUseCaseImpl(
        IRefreshTokenRepository refreshTokenRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _refreshTokenRepository = refreshTokenRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task ExecuteAsync(LogoutAllCommand command, CancellationToken cancellationToken = default)
    {
        var utcNow = _clock.UtcNow;
        await _refreshTokenRepository.RevokeAllForUserAsync(command.UserId, utcNow, command.IpAddress, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(command.UserId, "Auth.LogoutAll", "RefreshToken", "Revoked all active sessions for user.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);
    }
}

public sealed class ListSessionsUseCaseImpl : IListSessionsUseCase
{
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly IClockPort _clock;

    public ListSessionsUseCaseImpl(IRefreshTokenRepository refreshTokenRepository, IClockPort clock)
    {
        _refreshTokenRepository = refreshTokenRepository;
        _clock = clock;
    }

    public async Task<IReadOnlyList<SessionResult>> ExecuteAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        var tokens = await _refreshTokenRepository.GetActiveByUserIdAsync(userId, _clock.UtcNow, cancellationToken);
        return tokens
            .OrderByDescending(t => t.CreatedAtUtc)
            .Select(IamResultMapper.ToResult)
            .ToArray();
    }
}

public sealed class RevokeSessionUseCaseImpl : IRevokeSessionUseCase
{
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public RevokeSessionUseCaseImpl(
        IRefreshTokenRepository refreshTokenRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _refreshTokenRepository = refreshTokenRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task ExecuteAsync(RevokeSessionCommand command, CancellationToken cancellationToken = default)
    {
        var token = await _refreshTokenRepository.GetByIdAsync(command.SessionId, cancellationToken)
            ?? throw new EntityNotFoundException("Session", command.SessionId);

        if (token.UserId != command.UserId)
            throw new UnauthorizedDomainException("You cannot revoke another user's session.");

        var utcNow = _clock.UtcNow;
        if (!token.IsActive(utcNow))
            return;

        token.Revoke(utcNow, command.IpAddress);
        await _refreshTokenRepository.UpdateAsync(token, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(command.UserId, "Auth.RevokeSession", "RefreshToken", $"Revoked session '{command.SessionId}'.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);
    }
}
