using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;

namespace IamService.Api.Controllers;

internal static class ControllerExtensions
{
    public static Guid? GetCurrentUserId(this ControllerBase controller)
    {
        var raw = controller.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? controller.User.FindFirstValue("sub");
        return Guid.TryParse(raw, out var id) ? id : null;
    }

    public static string GetClientIp(this ControllerBase controller) =>
        controller.HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
}
