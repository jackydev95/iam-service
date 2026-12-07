using IamService.Api.Authorization;
using IamService.Api.Contracts.Requests;
using IamService.Api.Contracts.Responses;
using IamService.Api.Mappers;
using IamService.Application.Ports.In;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace IamService.Api.Controllers;

[ApiController]
[Route("api/v1/roles")]
[Authorize]
public sealed class RolesController : ControllerBase
{
    private readonly ICreateRoleUseCase _createRoleUseCase;
    private readonly IGetRoleUseCase _getRoleUseCase;
    private readonly IListRolesUseCase _listRolesUseCase;
    private readonly IUpdateRoleUseCase _updateRoleUseCase;
    private readonly IDeleteRoleUseCase _deleteRoleUseCase;
    private readonly IAssignPermissionsToRoleUseCase _assignPermissionsUseCase;

    public RolesController(
        ICreateRoleUseCase createRoleUseCase,
        IGetRoleUseCase getRoleUseCase,
        IListRolesUseCase listRolesUseCase,
        IUpdateRoleUseCase updateRoleUseCase,
        IDeleteRoleUseCase deleteRoleUseCase,
        IAssignPermissionsToRoleUseCase assignPermissionsUseCase)
    {
        _createRoleUseCase = createRoleUseCase;
        _getRoleUseCase = getRoleUseCase;
        _listRolesUseCase = listRolesUseCase;
        _updateRoleUseCase = updateRoleUseCase;
        _deleteRoleUseCase = deleteRoleUseCase;
        _assignPermissionsUseCase = assignPermissionsUseCase;
    }

    [HttpGet]
    [RequirePermission("roles:read")]
    [ProducesResponseType(typeof(IReadOnlyList<RoleResponse>), StatusCodes.Status200OK)]
    public async Task<ActionResult<IReadOnlyList<RoleResponse>>> List(CancellationToken cancellationToken)
    {
        var roles = await _listRolesUseCase.ExecuteAsync(cancellationToken);
        return Ok(roles.Select(ApiMapper.ToResponse).ToArray());
    }

    [HttpGet("{id:guid}")]
    [RequirePermission("roles:read")]
    [ProducesResponseType(typeof(RoleResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<ActionResult<RoleResponse>> GetById(Guid id, CancellationToken cancellationToken)
    {
        var role = await _getRoleUseCase.ExecuteAsync(id, cancellationToken);
        return Ok(ApiMapper.ToResponse(role));
    }

    [HttpPost]
    [RequirePermission("roles:write")]
    [ProducesResponseType(typeof(RoleResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<ActionResult<RoleResponse>> Create(
        [FromBody] CreateRoleRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _createRoleUseCase.ExecuteAsync(
            ApiMapper.ToCommand(request, this.GetCurrentUserId(), this.GetClientIp()),
            cancellationToken);
        var response = ApiMapper.ToResponse(result);
        return CreatedAtAction(nameof(GetById), new { id = response.Id }, response);
    }

    [HttpPut("{id:guid}")]
    [RequirePermission("roles:write")]
    [ProducesResponseType(typeof(RoleResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<ActionResult<RoleResponse>> Update(
        Guid id,
        [FromBody] UpdateRoleRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _updateRoleUseCase.ExecuteAsync(
            ApiMapper.ToCommand(id, request, this.GetCurrentUserId(), this.GetClientIp()),
            cancellationToken);
        return Ok(ApiMapper.ToResponse(result));
    }

    [HttpDelete("{id:guid}")]
    [RequirePermission("roles:write")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Delete(Guid id, CancellationToken cancellationToken)
    {
        await _deleteRoleUseCase.ExecuteAsync(id, this.GetCurrentUserId(), this.GetClientIp(), cancellationToken);
        return NoContent();
    }

    [HttpPut("{id:guid}/permissions")]
    [RequirePermission("roles:write")]
    [ProducesResponseType(typeof(RoleResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<ActionResult<RoleResponse>> AssignPermissions(
        Guid id,
        [FromBody] AssignPermissionsRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _assignPermissionsUseCase.ExecuteAsync(
            ApiMapper.ToCommand(id, request, this.GetCurrentUserId(), this.GetClientIp()),
            cancellationToken);
        return Ok(ApiMapper.ToResponse(result));
    }
}
