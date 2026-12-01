namespace ShopApi.Domain.Exceptions;

public abstract class DomainException : Exception
{
    protected DomainException(string message) : base(message) { }
}

public class EmailAlreadyExistsException : DomainException
{
    // Generic on purpose: the message must not confirm that the email exists
    // (anti-enumeration, docs-and-reports/CONTRACT.md).
    public EmailAlreadyExistsException() : base("registration could not be completed") { }
}

public class InvalidCredentialsException : DomainException
{
    public InvalidCredentialsException() : base("invalid credentials") { }
}

public class AccountLockedException : DomainException
{
    public long RetryAfterSeconds { get; }
    public AccountLockedException(long retryAfterSeconds) : base("account locked")
    {
        RetryAfterSeconds = retryAfterSeconds;
    }
}

public class InvalidRefreshTokenException : DomainException
{
    public InvalidRefreshTokenException() : base("invalid refresh token") { }
}

public class NotFoundException : DomainException
{
    public NotFoundException(string message = "resource not found") : base(message) { }
}

public class ForbiddenException : DomainException
{
    public ForbiddenException(string message = "forbidden") : base(message) { }
}

public class SkuAlreadyExistsException : DomainException
{
    public SkuAlreadyExistsException() : base("sku already exists") { }
}

public class OptimisticLockException : DomainException
{
    public OptimisticLockException() : base("version conflict") { }
}

public class RateLimitedException : DomainException
{
    public long RetryAfterSeconds { get; }
    public RateLimitedException(long retryAfterSeconds) : base("rate limited")
    {
        RetryAfterSeconds = retryAfterSeconds;
    }
}

public class ValidationException : DomainException
{
    public ValidationException(string message) : base(message) { }
}
