using IamService.Application.DTOs.Commands;
using IamService.Application.DTOs.Results;
using IamService.Application.Mappers;
using IamService.Application.Ports.In;
using IamService.Application.Ports.Out;
using IamService.Application.Services;
using IamService.Domain.Entities;
using IamService.Domain.Exceptions;
using IamService.Domain.Repositories;

namespace IamService.Application.UseCases.Users;

public sealed class CreateUserUseCaseImpl : ICreateUserUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IRoleRepository _roleRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IPasswordHasherPort _passwordHasher;
    private readonly IClockPort _clock;

    public CreateUserUseCaseImpl(
        IUserRepository userRepository,
        IRoleRepository roleRepository,
        IUnitOfWork unitOfWork,
        IPasswordHasherPort passwordHasher,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _roleRepository = roleRepository;
        _unitOfWork = unitOfWork;
        _passwordHasher = passwordHasher;
        _clock = clock;
    }

    public async Task<UserResult> ExecuteAsync(CreateUserCommand command, CancellationToken cancellationToken = default)
    {
        PasswordPolicy.EnsureStrong(command.Password);

        if (await _userRepository.ExistsByUsernameAsync(command.Username.Trim(), cancellationToken))
            throw new ConflictException($"Username '{command.Username}' already exists.");

        var normalizedEmail = command.Email.Trim().ToLowerInvariant();
        if (await _userRepository.ExistsByEmailAsync(normalizedEmail, cancellationToken))
            throw new ConflictException($"Email '{command.Email}' already exists.");

        var utcNow = _clock.UtcNow;
        var user = User.CreateNew(
            command.Username,
            normalizedEmail,
            _passwordHasher.Hash(command.Password),
            command.FirstName,
            command.LastName,
            utcNow);

        if (command.RoleIds.Count > 0)
        {
            var roles = await _roleRepository.GetByIdsAsync(command.RoleIds, cancellationToken);
            if (roles.Count != command.RoleIds.Distinct().Count())
                throw new ValidationDomainException("One or more specified role IDs do not exist.");

            user.ReplaceRoles(roles, utcNow);
        }

        await _userRepository.AddAsync(user, cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(user);
    }
}

public sealed class GetUserUseCaseImpl : IGetUserUseCase
{
    private readonly IUserRepository _userRepository;

    public GetUserUseCaseImpl(IUserRepository userRepository)
    {
        _userRepository = userRepository;
    }

    public async Task<UserResult> ExecuteAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(userId, cancellationToken)
            ?? throw new EntityNotFoundException("User", userId);

        return IamResultMapper.ToResult(user);
    }
}

public sealed class ListUsersUseCaseImpl : IListUsersUseCase
{
    private readonly IUserRepository _userRepository;

    public ListUsersUseCaseImpl(IUserRepository userRepository)
    {
        _userRepository = userRepository;
    }

    public async Task<PagedResult<UserResult>> ExecuteAsync(int page, int pageSize, string? search, CancellationToken cancellationToken = default)
    {
        var safePage = Math.Max(1, page);
        var safePageSize = Math.Clamp(pageSize, 1, 100);

        var (items, totalCount) = await _userRepository.ListAsync(safePage, safePageSize, search, cancellationToken);
        var results = items.Select(IamResultMapper.ToResult).ToArray();

        return new PagedResult<UserResult>(results, safePage, safePageSize, totalCount);
    }
}

public sealed class UpdateUserUseCaseImpl : IUpdateUserUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public UpdateUserUseCaseImpl(IUserRepository userRepository, IUnitOfWork unitOfWork, IClockPort clock)
    {
        _userRepository = userRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<UserResult> ExecuteAsync(UpdateUserCommand command, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        var normalizedEmail = command.Email.Trim().ToLowerInvariant();
        if (!string.Equals(user.Email, normalizedEmail, StringComparison.OrdinalIgnoreCase)
            && await _userRepository.ExistsByEmailAsync(normalizedEmail, cancellationToken))
        {
            throw new ConflictException($"Email '{command.Email}' is already in use.");
        }

        user.UpdateProfile(normalizedEmail, command.FirstName, command.LastName, command.Status, _clock.UtcNow);
        await _userRepository.UpdateAsync(user, cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(user);
    }
}

public sealed class DeleteUserUseCaseImpl : IDeleteUserUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IUnitOfWork _unitOfWork;

    public DeleteUserUseCaseImpl(IUserRepository userRepository, IUnitOfWork unitOfWork)
    {
        _userRepository = userRepository;
        _unitOfWork = unitOfWork;
    }

    public async Task ExecuteAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(userId, cancellationToken)
            ?? throw new EntityNotFoundException("User", userId);

        await _userRepository.DeleteAsync(user, cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);
    }
}

public sealed class AssignRolesToUserUseCaseImpl : IAssignRolesToUserUseCase
{
    private readonly IUserRepository _userRepository;
    private readonly IRoleRepository _roleRepository;
    private readonly IUnitOfWork _unitOfWork;
    private readonly IClockPort _clock;

    public AssignRolesToUserUseCaseImpl(
        IUserRepository userRepository,
        IRoleRepository roleRepository,
        IUnitOfWork unitOfWork,
        IClockPort clock)
    {
        _userRepository = userRepository;
        _roleRepository = roleRepository;
        _unitOfWork = unitOfWork;
        _clock = clock;
    }

    public async Task<UserResult> ExecuteAsync(AssignRolesCommand command, CancellationToken cancellationToken = default)
    {
        var user = await _userRepository.GetByIdAsync(command.UserId, cancellationToken)
            ?? throw new EntityNotFoundException("User", command.UserId);

        var distinctRoleIds = command.RoleIds.Distinct().ToArray();
        var roles = distinctRoleIds.Length == 0
            ? []
            : await _roleRepository.GetByIdsAsync(distinctRoleIds, cancellationToken);

        if (roles.Count != distinctRoleIds.Length)
            throw new ValidationDomainException("One or more specified role IDs do not exist.");

        user.ReplaceRoles(roles, _clock.UtcNow);
        await _userRepository.UpdateAsync(user, cancellationToken);
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return IamResultMapper.ToResult(user);
    }
}
