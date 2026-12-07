using IamService.Application.Ports.Out;

namespace IamService.Infrastructure.Adapters;

public sealed class SystemClockAdapter : IClockPort
{
    public DateTime UtcNow => DateTime.UtcNow;
}
