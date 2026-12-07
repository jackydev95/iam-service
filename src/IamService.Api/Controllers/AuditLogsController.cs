using IamService.Api.Authorization;
using IamService.Api.Contracts.Responses;
using IamService.Api.Mappers;
using IamService.Application.Ports.In;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace IamService.Api.Controllers;

[ApiController]
[Route("api/v1/audit-logs")]
[Authorize]
public sealed class AuditLogsController : ControllerBase
{
    private readonly IListAuditLogsUseCase _listAuditLogsUseCase;

    public AuditLogsController(IListAuditLogsUseCase listAuditLogsUseCase)
    {
        _listAuditLogsUseCase = listAuditLogsUseCase;
    }

    [HttpGet]
    [RequirePermission("audit:read")]
    [ProducesResponseType(typeof(PagedResponse<AuditLogResponse>), StatusCodes.Status200OK)]
    public async Task<ActionResult<PagedResponse<AuditLogResponse>>> List(
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 20,
        [FromQuery] Guid? userId = null,
        [FromQuery] string? action = null,
        CancellationToken cancellationToken = default)
    {
        var result = await _listAuditLogsUseCase.ExecuteAsync(page, pageSize, userId, action, cancellationToken);
        return Ok(ApiMapper.ToPagedResponse(result, ApiMapper.ToResponse));
    }
}
