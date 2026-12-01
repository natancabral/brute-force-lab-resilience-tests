using System.Collections.Concurrent;
using ShopApi.Application.Ports.Out;

namespace ShopApi.Adapters.Out.RateLimit;

/// <summary>
/// In-memory continuous token bucket per key (good enough for single-instance
/// deployments, matching the sibling projects' in-process limiters): capacity
/// <c>limit</c>, refilled at <c>limit / window</c>. Unlike a fixed window there
/// is no boundary at which the full limit can be spent twice back to back.
/// Also tracks IP bans that escalate after repeated violations.
/// </summary>
public class TokenBucketRateLimiter : IRateLimiter
{
    private class Bucket
    {
        public double Tokens;
        public long LastRefillMs;
    }

    private readonly ConcurrentDictionary<string, Bucket> _buckets = new();
    private readonly ConcurrentDictionary<string, int> _violations = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _bans = new();
    private readonly IClock _clock;
    private readonly Config.RateLimitOptions _options;

    public TokenBucketRateLimiter(IClock clock, Config.AppOptions appOptions)
    {
        _clock = clock;
        _options = appOptions.RateLimit;
    }

    public long? CheckAndConsume(string bucketKey, int limit, TimeSpan window)
    {
        var now = _clock.Now().ToUnixTimeMilliseconds();
        var capacity = Math.Max(1, limit);
        var ratePerMs = capacity / window.TotalMilliseconds;

        var b = _buckets.GetOrAdd(bucketKey, _ => new Bucket { Tokens = capacity, LastRefillMs = now });
        lock (b)
        {
            b.Tokens = Math.Min(capacity, b.Tokens + (now - b.LastRefillMs) * ratePerMs);
            b.LastRefillMs = now;

            if (b.Tokens >= 1)
            {
                b.Tokens -= 1;
                return null;
            }
            var waitMs = (1 - b.Tokens) / ratePerMs;
            return Math.Max(1, (long)Math.Ceiling(waitMs / 1000));
        }
    }

    public bool IsIpBanned(string ip)
    {
        if (_bans.TryGetValue(ip, out var until))
        {
            if (_clock.Now() < until) return true;
            _bans.TryRemove(ip, out _);
            _violations.TryRemove(ip, out _);
        }
        return false;
    }

    public void RecordViolation(string ip)
    {
        var count = _violations.AddOrUpdate(ip, 1, (_, c) => c + 1);
        if (count >= _options.ViolationsBeforeBan)
        {
            _bans[ip] = _clock.Now().AddSeconds(_options.BanSeconds);
            _violations.TryRemove(ip, out _);
            JustBanned?.Invoke(ip, _options.BanSeconds);
        }
    }

    /// <summary>Fired with (ip, banSeconds) the moment an IP crosses the ban threshold.</summary>
    public event Action<string, int>? JustBanned;
}
