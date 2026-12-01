namespace ShopApi.Domain;

public class User
{
    public string Id { get; set; } = "";
    public string Email { get; set; } = "";
    public string EmailNorm { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public Role Role { get; set; } = Role.USER;
    public int FailedAttempts { get; set; }
    public DateTimeOffset? LockedUntil { get; set; }
    public DateTimeOffset CreatedAt { get; set; }

    public static User NewUser(string id, string email, string passwordHash, Role role, DateTimeOffset now) =>
        new()
        {
            Id = id,
            Email = email,
            EmailNorm = email.ToLowerInvariant(),
            PasswordHash = passwordHash,
            Role = role,
            FailedAttempts = 0,
            LockedUntil = null,
            CreatedAt = now
        };

    public bool IsLocked(DateTimeOffset now) => LockedUntil.HasValue && LockedUntil.Value > now;

    public long LockRemainingSeconds(DateTimeOffset now)
    {
        if (!LockedUntil.HasValue) return 0;
        var secs = (long)(LockedUntil.Value - now).TotalSeconds;
        return secs > 0 ? secs : 0;
    }

    public void ResetFailures()
    {
        FailedAttempts = 0;
        LockedUntil = null;
    }

    /// <summary>
    /// Registers a failed login attempt and applies progressive lockout:
    /// threshold failures -> initial lockout; each subsequent lockout cycle
    /// doubles the duration up to maxSeconds.
    /// </summary>
    public void RegisterFailure(DateTimeOffset now, int threshold, int initialSeconds, int maxSeconds) =>
        ApplyFailureCount(FailedAttempts + 1, now, threshold, initialSeconds, maxSeconds);

    /// <summary>
    /// Applies the progressive-lockout rule for a failure count that was already
    /// incremented atomically in storage (see IUserRepository.IncrementFailedAttemptsAsync).
    /// </summary>
    public void ApplyFailureCount(int failedAttempts, DateTimeOffset now, int threshold, int initialSeconds, int maxSeconds)
    {
        FailedAttempts = failedAttempts;
        if (FailedAttempts >= threshold)
        {
            int cycles = (FailedAttempts - threshold) / threshold;
            long seconds = initialSeconds;
            for (int i = 0; i < cycles; i++)
            {
                seconds = Math.Min(seconds * 2, maxSeconds);
            }
            seconds = Math.Min(seconds, maxSeconds);
            LockedUntil = now.AddSeconds(seconds);
        }
    }
}
