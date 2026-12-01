using ShopApi.Application.Ports.Out;

namespace ShopApi.Tests;

/// <summary>A controllable clock for deterministic lockout/expiry tests.</summary>
public class FakeClock : IClock
{
    private DateTimeOffset _now = DateTimeOffset.UtcNow;

    public DateTimeOffset Now() => _now;

    public void Set(DateTimeOffset value) => _now = value;

    public void Advance(TimeSpan by) => _now = _now.Add(by);
}
