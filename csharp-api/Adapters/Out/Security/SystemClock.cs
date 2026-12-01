using ShopApi.Application.Ports.Out;

namespace ShopApi.Adapters.Out.Security;

public class SystemClock : IClock
{
    public DateTimeOffset Now() => DateTimeOffset.UtcNow;
}
