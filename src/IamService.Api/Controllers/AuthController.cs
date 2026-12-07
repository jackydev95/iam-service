using IamService.Api.Contracts.Requests;
using IamService.Api.Contracts.Responses;
using IamService.Api.Mappers;
using IamService.Application.DTOs.Commands;
using IamService.Application.Ports.In;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace IamService.Api.Controllers;

[ApiController]
[Route("api/v1/auth")]
public sealed class AuthController : ControllerBase
{
    private readonly IRegisterUseCase _registerUseCase;
    private readonly ILoginUseCase _loginUseCase;
    private readonly IRefreshTokenUseCase _refreshTokenUseCase;
    private readonly IRevokeTokenUseCase _revokeTokenUseCase;
    private readonly IChangePasswordUseCase _changePasswordUseCase;
    private readonly IUpdateOwnProfileUseCase _updateOwnProfileUseCase;
    private readonly ILogoutAllUseCase _logoutAllUseCase;
    private readonly IListSessionsUseCase _listSessionsUseCase;
    private readonly IRevokeSessionUseCase _revokeSessionUseCase;
    private readonly IGetUserUseCase _getUserUseCase;

    public AuthController(
        IRegisterUseCase registerUseCase,
        ILoginUseCase loginUseCase,
        IRefreshTokenUseCase refreshTokenUseCase,
        IRevokeTokenUseCase revokeTokenUseCase,
        IChangePasswordUseCase changePasswordUseCase,
        IUpdateOwnProfileUseCase updateOwnProfileUseCase,
        ILogoutAllUseCase logoutAllUseCase,
        IListSessionsUseCase listSessionsUseCase,
        IRevokeSessionUseCase revokeSessionUseCase,
        IGetUserUseCase getUserUseCase)
    {
        _registerUseCase = registerUseCase;
        _loginUseCase = loginUseCase;
        _refreshTokenUseCase = refreshTokenUseCase;
        _revokeTokenUseCase = revokeTokenUseCase;
        _changePasswordUseCase = changePasswordUseCase;
        _updateOwnProfileUseCase = updateOwnProfileUseCase;
        _logoutAllUseCase = logoutAllUseCase;
        _listSessionsUseCase = listSessionsUseCase;
        _revokeSessionUseCase = revokeSessionUseCase;
        _getUserUseCase = getUserUseCase;
    }

    [HttpPost("register")]
    [AllowAnonymous]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<ActionResult<AuthResponse>> Register(
        [FromBody] RegisterRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _registerUseCase.ExecuteAsync(ApiMapper.ToCommand(request, this.GetClientIp()), cancellationToken);
        var response = ApiMapper.ToResponse(result);
        return CreatedAtAction(nameof(Me), response);
    }

    [HttpPost("login")]
    [AllowAnonymous]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<AuthResponse>> Login(
        [FromBody] LoginRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _loginUseCase.ExecuteAsync(ApiMapper.ToCommand(request, this.GetClientIp()), cancellationToken);
        return Ok(ApiMapper.ToResponse(result));
    }

    [HttpPost("refresh")]
    [AllowAnonymous]
    [ProducesResponseType(typeof(AuthResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<AuthResponse>> Refresh(
        [FromBody] RefreshTokenRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _refreshTokenUseCase.ExecuteAsync(ApiMapper.ToCommand(request, this.GetClientIp()), cancellationToken);
        return Ok(ApiMapper.ToResponse(result));
    }

    [HttpPost("revoke")]
    [Authorize]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Revoke(
        [FromBody] RevokeTokenRequest request,
        CancellationToken cancellationToken)
    {
        await _revokeTokenUseCase.ExecuteAsync(ApiMapper.ToCommand(request, this.GetClientIp()), cancellationToken);
        return NoContent();
    }

    [HttpPost("logout-all")]
    [Authorize]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> LogoutAll(CancellationToken cancellationToken)
    {
        var userId = this.GetCurrentUserId();
        if (!userId.HasValue)
            return Unauthorized();

        await _logoutAllUseCase.ExecuteAsync(new LogoutAllCommand(userId.Value, this.GetClientIp()), cancellationToken);
        return NoContent();
    }

    [HttpPost("change-password")]
    [Authorize]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> ChangePassword(
        [FromBody] ChangePasswordRequest request,
        CancellationToken cancellationToken)
    {
        var userId = this.GetCurrentUserId();
        if (!userId.HasValue)
            return Unauthorized();

        await _changePasswordUseCase.ExecuteAsync(
            ApiMapper.ToCommand(userId.Value, request, this.GetClientIp()),
            cancellationToken);

        return NoContent();
    }

    [HttpGet("me")]
    [Authorize]
    [ProducesResponseType(typeof(UserResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<UserResponse>> Me(CancellationToken cancellationToken)
    {
        var userId = this.GetCurrentUserId();
        if (!userId.HasValue)
            return Unauthorized();

        var user = await _getUserUseCase.ExecuteAsync(userId.Value, cancellationToken);
        return Ok(ApiMapper.ToResponse(user));
    }

    [HttpPut("me")]
    [Authorize]
    [ProducesResponseType(typeof(UserResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<ActionResult<UserResponse>> UpdateMe(
        [FromBody] UpdateOwnProfileRequest request,
        CancellationToken cancellationToken)
    {
        var userId = this.GetCurrentUserId();
        if (!userId.HasValue)
            return Unauthorized();

        var user = await _updateOwnProfileUseCase.ExecuteAsync(
            ApiMapper.ToCommand(userId.Value, request, this.GetClientIp()),
            cancellationToken);

        return Ok(ApiMapper.ToResponse(user));
    }

    [HttpGet("sessions")]
    [Authorize]
    [ProducesResponseType(typeof(IReadOnlyList<SessionResponse>), StatusCodes.Status200OK)]
    public async Task<ActionResult<IReadOnlyList<SessionResponse>>> ListSessions(CancellationToken cancellationToken)
    {
        var userId = this.GetCurrentUserId();
        if (!userId.HasValue)
            return Unauthorized();

        var sessions = await _listSessionsUseCase.ExecuteAsync(userId.Value, cancellationToken);
        return Ok(sessions.Select(ApiMapper.ToResponse).ToArray());
    }

    [HttpDelete("sessions/{sessionId:guid}")]
    [Authorize]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> RevokeSession(Guid sessionId, CancellationToken cancellationToken)
    {
        var userId = this.GetCurrentUserId();
        if (!userId.HasValue)
            return Unauthorized();

        await _revokeSessionUseCase.ExecuteAsync(
            new RevokeSessionCommand(userId.Value, sessionId, this.GetClientIp()),
            cancellationToken);

        return NoContent();
    }
}
