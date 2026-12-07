using IamService.Api.Authorization;
using IamService.Api.Contracts.Requests;
using IamService.Api.Contracts.Responses;
using IamService.Api.Mappers;
using IamService.Application.Ports.In;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace IamService.Api.Controllers;

[ApiController]
[Route("api/v1/users")]
[Authorize]
public sealed class UsersController : ControllerBase
{
    private readonly ICreateUserUseCase _createUserUseCase;
    private readonly IGetUserUseCase _getUserUseCase;
    private readonly IListUsersUseCase _listUsersUseCase;
    private readonly IUpdateUserUseCase _updateUserUseCase;
    private readonly IDeleteUserUseCase _deleteUserUseCase;
    private readonly IAssignRolesToUserUseCase _assignRolesUseCase;

    public UsersController(
        ICreateUserUseCase createUserUseCase,
        IGetUserUseCase getUserUseCase,
        IListUsersUseCase listUsersUseCase,
        IUpdateUserUseCase updateUserUseCase,
        IDeleteUserUseCase deleteUserUseCase,
        IAssignRolesToUserUseCase assignRolesUseCase)
    {
        _createUserUseCase = createUserUseCase;
        _getUserUseCase = getUserUseCase;
        _listUsersUseCase = listUsersUseCase;
        _updateUserUseCase = updateUserUseCase;
        _deleteUserUseCase = deleteUserUseCase;
        _assignRolesUseCase = assignRolesUseCase;
    }

    [HttpGet]
    [RequirePermission("users:read")]
    [ProducesResponseType(typeof(PagedResponse<UserResponse>), StatusCodes.Status200OK)]
    public async Task<ActionResult<PagedResponse<UserResponse>>> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 20,
        [FromQuery] string? search = null,
        CancellationToken cancellationToken = default)
    {
        var result = await _listUsersUseCase.ExecuteAsync(page, pageSize, search, cancellationToken);
        return Ok(ApiMapper.ToPagedResponse(result, ApiMapper.ToResponse));
    }

    [HttpGet("{id:guid}")]
    [RequirePermission("users:read")]
    [ProducesResponseType(typeof(UserResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<ActionResult<UserResponse>> GetById(Guid id, CancellationToken cancellationToken)
    {
        var result = await _getUserUseCase.ExecuteAsync(id, cancellationToken);
        return Ok(ApiMapper.ToResponse(result));
    }

    [HttpPost]
    [RequirePermission("users:write")]
    [ProducesResponseType(typeof(UserResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<ActionResult<UserResponse>> Create(
        [FromBody] CreateUserRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _createUserUseCase.ExecuteAsync(ApiMapper.ToCommand(request), cancellationToken);
        var response = ApiMapper.ToResponse(result);
        return CreatedAtAction(nameof(GetById), new { id = response.Id }, response);
    }

    [HttpPut("{id:guid}")]
    [RequirePermission("users:write")]
    [ProducesResponseType(typeof(UserResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<ActionResult<UserResponse>> Update(
        Guid id,
        [FromBody] UpdateUserRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _updateUserUseCase.ExecuteAsync(ApiMapper.ToCommand(id, request), cancellationToken);
        return Ok(ApiMapper.ToResponse(result));
    }

    [HttpDelete("{id:guid}")]
    [RequirePermission("users:write")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Delete(Guid id, CancellationToken cancellationToken)
    {
        await _deleteUserUseCase.ExecuteAsync(id, cancellationToken);
        return NoContent();
    }

    [HttpPut("{id:guid}/roles")]
    [RequirePermission("users:assign-roles")]
    [ProducesResponseType(typeof(UserResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<ActionResult<UserResponse>> AssignRoles(
        Guid id,
        [FromBody] AssignRolesRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _assignRolesUseCase.ExecuteAsync(ApiMapper.ToCommand(id, request), cancellationToken);
        return Ok(ApiMapper.ToResponse(result));
    }
}
