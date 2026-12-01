namespace ShopApi.Domain.Events;

public abstract record DomainEvent(DateTimeOffset OccurredAt)
{
    public abstract string Type { get; }
    public abstract object Details { get; }
    public virtual string? Actor => null;
    public virtual string? Ip => null;
}

public record UserRegistered(string UserId, string Email, string? IpAddr, DateTimeOffset At) : DomainEvent(At)
{
    public override string Type => "UserRegistered";
    public override string? Actor => UserId;
    public override string? Ip => IpAddr;
    public override object Details => new { userId = UserId, email = Email };
}

public record LoginSucceeded(string UserId, string Email, string? IpAddr, DateTimeOffset At) : DomainEvent(At)
{
    public override string Type => "LoginSucceeded";
    public override string? Actor => UserId;
    public override string? Ip => IpAddr;
    public override object Details => new { userId = UserId, email = Email };
}

public record LoginFailed(string Email, string? IpAddr, int FailedAttempts, DateTimeOffset At) : DomainEvent(At)
{
    public override string Type => "LoginFailed";
    public override string? Actor => Email;
    public override string? Ip => IpAddr;
    public override object Details => new { email = Email, failedAttempts = FailedAttempts };
}

public record AccountLocked(string Email, string? IpAddr, long LockSeconds, DateTimeOffset At) : DomainEvent(At)
{
    public override string Type => "AccountLocked";
    public override string? Actor => Email;
    public override string? Ip => IpAddr;
    public override object Details => new { email = Email, lockSeconds = LockSeconds };
}

public record RateLimited(string? Key, string Route, string? IpAddr, DateTimeOffset At) : DomainEvent(At)
{
    public override string Type => "RateLimited";
    public override string? Actor => Key;
    public override string? Ip => IpAddr;
    public override object Details => new { key = Key, route = Route };
}

public record IpBanned(string? IpAddr, long BanSeconds, DateTimeOffset At) : DomainEvent(At)
{
    public override string Type => "IpBanned";
    public override string? Ip => IpAddr;
    public override object Details => new { banSeconds = BanSeconds };
}

public record TokenReuseDetected(string UserId, string FamilyId, string? IpAddr, DateTimeOffset At) : DomainEvent(At)
{
    public override string Type => "TokenReuseDetected";
    public override string? Actor => UserId;
    public override string? Ip => IpAddr;
    public override object Details => new { userId = UserId, familyId = FamilyId };
}

public record ProductCreated(string ProductId, string UserId, DateTimeOffset At) : DomainEvent(At)
{
    public override string Type => "ProductCreated";
    public override string? Actor => UserId;
    public override object Details => new { productId = ProductId };
}

public record ProductUpdated(string ProductId, string UserId, DateTimeOffset At) : DomainEvent(At)
{
    public override string Type => "ProductUpdated";
    public override string? Actor => UserId;
    public override object Details => new { productId = ProductId };
}

public record ProductDeleted(string ProductId, string UserId, DateTimeOffset At) : DomainEvent(At)
{
    public override string Type => "ProductDeleted";
    public override string? Actor => UserId;
    public override object Details => new { productId = ProductId };
}
