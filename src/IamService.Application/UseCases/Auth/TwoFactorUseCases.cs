using IamService.Application.DTOs.Commands;
using IamService.Application.DTOs.Results;
using IamService.Application.Mappers;
using IamService.Application.Ports.In;
using IamService.Application.Ports.Out;
using IamService.Domain.Entities;
using IamService.Domain.Exceptions;
using IamService.Domain.Repositories;

namespace IamService.Application.UseCases.Auth;

internal static class TwoFactorHelper
{
    public const string Issuer = "IamService";
    public const int DefaultRecoveryCodeCount = 8;

    public static async Task<IReadOnlyList<string>> ReplaceRecoveryCodesAsync(
        Guid userId,
        ITwoFactorRecoveryCodeRepository recoveryCodeRepository,
        ITotpServicePort totpService,
        DateTime utcNow,
        CancellationToken cancellationToken)
    {
        await recoveryCodeRepository.DeleteByUserIdAsync(userId, cancellationToken);

        var rawCodes = totpService.GenerateRecoveryCodes(DefaultRecoveryCodeCount);
        var entities = rawCodes
            .Select(code => TwoFactorRecoveryCode.CreateNew(userId, totpService.HashRecoveryCode(code), utcNow))
            .ToArray();

        await recoveryCodeRepository.AddRangeAsync(entities, cancellationToken);
        return rawCodes;
    }

    public static async Task<bool> VerifyTotpOrConsumeRecoveryCodeAsync(
        User user,
        string code,
        ITwoFactorRecoveryCodeRepository recoveryCodeRepository,
        ITotpServicePort totpService,
        DateTime utcNow,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(code) || string.IsNullOrWhiteSpace(user.TwoFactorSecretKey))
            return false;

        if (totpService.VerifyCode(user.TwoFactorSecretKey, code, utcNow))
            return true;

        var candidateHash = totpService.HashRecoveryCode(code);
        var unusedCodes = await recoveryCodeRepository.GetUnusedByUserIdAsync(user.Id, cancellationToken);
        var match = unusedCodes.FirstOrDefault(c => string.Equals(c.CodeHash, candidateHash, StringComparison.OrdinalIgnoreCase));
        if (match is null)
            return false;

        match.MarkUsed(utcNow);
        await recoveryCodeRepository.UpdateAsync(match, cancellationToken);
        return true;
    }
}

public sealed class GetTwoFactorStatusUseCaseImpl : IGetTwoFactorStatusUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly ITwoFactorRecoveryCodeRepository _recoveryCodeRepository;

    public GetTwoFactorStatusUseCaseImpl(
        IUserRepository userRepository,
        ITwoFactorRecoveryCodeRepository recoveryCodeRepository)
    {
        _userRepository = userRepository;
        _recoveryCodeRepository = recoveryCodeRepository;
    }

    public async Task<TwoFactorStatusResult> ExecuteAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(userId, cancellationToken)
            ?? throw new EntityNotFoundException("User", userId);

        if (!user.TwoFactorEnabled)
            return new TwoFactorStatusResult(false, 0);

        var remaining = await _recoveryCodeRepository.GetUnusedByUserIdAsync(userId, cancellationToken);
        return new TwoFactorStatusResult(true, remaining.Count);
    }
}

public sealed class SetupTwoFactorUseCaseImpl : ISetupTwoFactorUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly ITotpServicePort _totpService;
    private readonly IClockPort _clock;

    public SetupTwoFactorUseCaseImpl(
        IUserRepository userRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        ITotpServicePort totpService,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _totpService = totpService;
        _clock = clock;
    }

    public async Task<TwoFactorSetupResult> ExecuteAsync(SetupTwoFactorCommand command, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        var utcNow = _clock.UtcNow;
        var secretKey = _totpService.GenerateSecretKey();
        user.BeginTwoFactorSetup(secretKey, utcNow);

        await _userRepository.UpdateAsync(user, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(user.Id, "Auth.TwoFactorSetup", "User", "Initiated 2FA TOTP setup.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        var otpAuthUri = _totpService.BuildOtpAuthUri(TwoFactorHelper.Issuer, user.Email, secretKey);
        return new TwoFactorSetupResult(secretKey, otpAuthUri, secretKey);
    }
}

public sealed class EnableTwoFactorUseCaseImpl : IEnableTwoFactorUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly ITwoFactorRecoveryCodeRepository _recoveryCodeRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly ITotpServicePort _totpService;
    private readonly IClockPort _clock;

    public EnableTwoFactorUseCaseImpl(
        IUserRepository userRepository,
        ITwoFactorRecoveryCodeRepository recoveryCodeRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        ITotpServicePort totpService,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _recoveryCodeRepository = recoveryCodeRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _totpService = totpService;
        _clock = clock;
    }

    public async Task<RecoveryCodesResult> ExecuteAsync(EnableTwoFactorCommand command, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        if (user.TwoFactorEnabled)
            throw new ConflictException("Two-factor authentication is already enabled.");
        if (string.IsNullOrWhiteSpace(user.TwoFactorSecretKey))
            throw new ValidationDomainException("Two-factor setup must be initiated before enabling.");

        var utcNow = _clock.UtcNow;
        if (!_totpService.VerifyCode(user.TwoFactorSecretKey, command.Code, utcNow))
            throw new UnauthorizedDomainException("Invalid two-factor verification code.");

        user.ConfirmTwoFactorSetup(utcNow);
        await _userRepository.UpdateAsync(user, cancellationToken);

        var rawCodes = await TwoFactorHelper.ReplaceRecoveryCodesAsync(
            user.Id,
            _recoveryCodeRepository,
            _totpService,
            utcNow,
            cancellationToken);

        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(user.Id, "Auth.TwoFactorEnabled", "User", "Enabled 2FA and generated recovery codes.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return new RecoveryCodesResult(rawCodes);
    }
}

public sealed class VerifyTwoFactorLoginUseCaseImpl : IVerifyTwoFactorLoginUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IRefreshTokenRepository _refreshTokenRepository;
    private readonly ITwoFactorRecoveryCodeRepository _recoveryCodeRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly ITokenGeneratorPort _tokenGenerator;
    private readonly ITotpServicePort _totpService;
    private readonly IClockPort _clock;

    public VerifyTwoFactorLoginUseCaseImpl(
        IUserRepository userRepository,
        IRefreshTokenRepository refreshTokenRepository,
        ITwoFactorRecoveryCodeRepository recoveryCodeRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        ITokenGeneratorPort tokenGenerator,
        ITotpServicePort totpService,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _refreshTokenRepository = refreshTokenRepository;
        _recoveryCodeRepository = recoveryCodeRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _tokenGenerator = tokenGenerator;
        _totpService = totpService;
        _clock = clock;
    }

    public async Task<AuthResult> ExecuteAsync(VerifyTwoFactorLoginCommand command, CancellationToken cancellationToken = default)
    {
        var userId = _tokenGenerator.ValidateTwoFactorChallengeToken(command.TwoFactorToken)
            ?? throw new UnauthorizedDomainException("Invalid or expired two-factor challenge token.");

        var user = await _userRepository.GetByIdAsync(userId, cancellationToken)
            ?? throw new UnauthorizedDomainException("User not found.");

        var utcNow = _clock.UtcNow;
        user.EnsureCanAuthenticate(utcNow);

        if (!user.TwoFactorEnabled)
            throw new ValidationDomainException("Two-factor authentication is not enabled for this user.");

        bool verified = await TwoFactorHelper.VerifyTotpOrConsumeRecoveryCodeAsync(
            user,
            command.Code,
            _recoveryCodeRepository,
            _totpService,
            utcNow,
            cancellationToken);

        if (!verified)
        {
            user.RecordFailedLogin(utcNow);
            await _userRepository.UpdateAsync(user, cancellationToken);
            await _auditLogRepository.AddAsync(
                AuditLog.CreateNew(user.Id, "Auth.TwoFactorLogin", "User", "Invalid 2FA verification code.", command.IpAddress, false, utcNow),
                cancellationToken);
            await _unitOfWork.SaveChangesAsync(cancellationToken);
            throw new UnauthorizedDomainException("Invalid two-factor verification code.");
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
            AuditLog.CreateNew(user.Id, "Auth.TwoFactorLogin", "User", $"User '{user.Username}' completed 2FA login.", command.IpAddress, true, utcNow),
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

public sealed class DisableTwoFactorUseCaseImpl : IDisableTwoFactorUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly ITwoFactorRecoveryCodeRepository _recoveryCodeRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IPasswordHasherPort _passwordHasher;
    private readonly ITotpServicePort _totpService;
    private readonly IClockPort _clock;

    public DisableTwoFactorUseCaseImpl(
        IUserRepository userRepository,
        ITwoFactorRecoveryCodeRepository recoveryCodeRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IPasswordHasherPort passwordHasher,
        ITotpServicePort totpService,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _recoveryCodeRepository = recoveryCodeRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _passwordHasher = passwordHasher;
        _totpService = totpService;
        _clock = clock;
    }

    public async Task ExecuteAsync(DisableTwoFactorCommand command, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        if (!user.TwoFactorEnabled)
            throw new ValidationDomainException("Two-factor authentication is not enabled.");

        if (!_passwordHasher.Verify(command.Password, user.PasswordHash))
            throw new UnauthorizedDomainException("Current password is incorrect.");

        var utcNow = _clock.UtcNow;
        bool verified = await TwoFactorHelper.VerifyTotpOrConsumeRecoveryCodeAsync(
            user,
            command.Code,
            _recoveryCodeRepository,
            _totpService,
            utcNow,
            cancellationToken);

        if (!verified)
            throw new UnauthorizedDomainException("Invalid two-factor verification code.");

        user.DisableTwoFactor(utcNow);
        await _userRepository.UpdateAsync(user, cancellationToken);
        await _recoveryCodeRepository.DeleteByUserIdAsync(user.Id, cancellationToken);
        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(user.Id, "Auth.TwoFactorDisabled", "User", "Disabled 2FA.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);
    }
}

public sealed class RegenerateRecoveryCodesUseCaseImpl : IRegenerateRecoveryCodesUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly ITwoFactorRecoveryCodeRepository _recoveryCodeRepository;
    private readonly IAuditLogRepository _auditLogRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IPasswordHasherPort _passwordHasher;
    private readonly ITotpServicePort _totpService;
    private readonly IClockPort _clock;

    public RegenerateRecoveryCodesUseCaseImpl(
        IUserRepository userRepository,
        ITwoFactorRecoveryCodeRepository recoveryCodeRepository,
        IAuditLogRepository auditLogRepository,
        IUnitOfWork unitOfWork,
        IPasswordHasherPort passwordHasher,
        ITotpServicePort totpService,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _recoveryCodeRepository = recoveryCodeRepository;
        _auditLogRepository = auditLogRepository;
        _unitOfWork = unitOfWork;
        _passwordHasher = passwordHasher;
        _totpService = totpService;
        _clock = clock;
    }

    public async Task<RecoveryCodesResult> ExecuteAsync(RegenerateRecoveryCodesCommand command, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        if (!user.TwoFactorEnabled || string.IsNullOrWhiteSpace(user.TwoFactorSecretKey))
            throw new ValidationDomainException("Two-factor authentication is not enabled.");

        if (!_passwordHasher.Verify(command.Password, user.PasswordHash))
            throw new UnauthorizedDomainException("Current password is incorrect.");

        var utcNow = _clock.UtcNow;
        if (!_totpService.VerifyCode(user.TwoFactorSecretKey, command.Code, utcNow))
            throw new UnauthorizedDomainException("Invalid two-factor verification code.");

        var rawCodes = await TwoFactorHelper.ReplaceRecoveryCodesAsync(
            user.Id,
            _recoveryCodeRepository,
            _totpService,
            utcNow,
            cancellationToken);

        await _auditLogRepository.AddAsync(
            AuditLog.CreateNew(user.Id, "Auth.TwoFactorRecoveryRegenerated", "User", "Regenerated 2FA recovery codes.", command.IpAddress, true, utcNow),
            cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return new RecoveryCodesResult(rawCodes);
    }
}
