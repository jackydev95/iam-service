using IamService.Api.Authorization;
using IamService.Api.Contracts.Requests;
using IamService.Api.Contracts.Responses;
using IamService.Api.Mappers;
using IamService.Application.Ports.In;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace IamService.Api.Controllers;

[ApiController]
[Route("api/v1/permissions")]
[Authorize]
public sealed class PermissionsController : ControllerBase
{
    private readonly ICreatePermissionUseCase _createPermissionUseCase;
    private readonly IListPermissionsUseCase _listPermissionsUseCase;

    public PermissionsController(
        ICreatePermissionUseCase createPermissionUseCase,
        IListPermissionsUseCase listPermissionsUseCase)
    {
        _createPermissionUseCase = createPermissionUseCase;
        _listPermissionsUseCase = listPermissionsUseCase;
    }

    [HttpGet]
    [RequirePermission("permissions:read")]
    [ProducesResponseType(typeof(IReadOnlyList<PermissionResponse>), StatusCodes.Status200OK)]
    public async Task<ActionResult<IReadOnlyList<PermissionResponse>>> List(CancellationToken cancellationToken)
    {
        var permissions = await _listPermissionsUseCase.ExecuteAsync(cancellationToken);
        return Ok(permissions.Select(ApiMapper.ToResponse).ToArray());
    }

    [HttpPost]
    [RequirePermission("permissions:write")]
    [ProducesResponseType(typeof(PermissionResponse), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<ActionResult<PermissionResponse>> Create(
        [FromBody] CreatePermissionRequest request,
        CancellationToken cancellationToken)
    {
        var result = await _createPermissionUseCase.ExecuteAsync(
            ApiMapper.ToCommand(request, this.GetCurrentUserId(), this.GetClientIp()),
            cancellationToken);
        var response = ApiMapper.ToResponse(result);
        return Created($"/api/v1/permissions/{response.Id}", response);
    }
}
