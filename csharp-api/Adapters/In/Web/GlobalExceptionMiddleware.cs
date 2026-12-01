using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using ShopApi.Adapters.Out.Security;
using ShopApi.Domain.Exceptions;

namespace ShopApi.Adapters.In.Web;

/// <summary>
/// Converts every unhandled exception into an RFC 7807 problem+json response.
/// Domain exceptions map to their specific status code; anything else is a 500.
/// Crucially, a "not found" condition (including ASP.NET's own routing 404 for an
/// unmapped path, e.g. a stray sub-path under /swagger-ui/) must come back as 404,
/// not get swallowed into the generic 500 fallback.
/// </summary>
public class GlobalExceptionMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<GlobalExceptionMiddleware> _logger;

    public GlobalExceptionMiddleware(RequestDelegate next, ILogger<GlobalExceptionMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await _next(context);

            // If nothing wrote a body and the pipeline ended in 404 (e.g. unmapped route),
            // emit a proper problem+json 404 instead of the framework's blank 404.
            if (context.Response.StatusCode == StatusCodes.Status404NotFound && !context.Response.HasStarted)
            {
                await WriteProblem(context, StatusCodes.Status404NotFound, "Not Found", "resource not found", null);
            }
        }
        catch (NotFoundException ex)
        {
            await WriteProblem(context, StatusCodes.Status404NotFound, "Not Found", ex.Message, null);
        }
        catch (EmailAlreadyExistsException ex)
        {
            await WriteProblem(context, StatusCodes.Status409Conflict, "Conflict", ex.Message, null);
        }
        catch (SkuAlreadyExistsException ex)
        {
            await WriteProblem(context, StatusCodes.Status409Conflict, "Conflict", ex.Message, null);
        }
        catch (OptimisticLockException ex)
        {
            await WriteProblem(context, StatusCodes.Status409Conflict, "Conflict", ex.Message, null);
        }
        catch (InvalidCredentialsException ex)
        {
            await WriteProblem(context, StatusCodes.Status401Unauthorized, "Unauthorized", ex.Message, null);
        }
        catch (InvalidRefreshTokenException ex)
        {
            await WriteProblem(context, StatusCodes.Status401Unauthorized, "Unauthorized", ex.Message, null);
        }
        catch (SecurityTokenException ex)
        {
            await WriteProblem(context, StatusCodes.Status401Unauthorized, "Unauthorized", ex.Message, null);
        }
        catch (AccountLockedException ex)
        {
            await WriteProblem(context, StatusCodes.Status423Locked, "Locked", ex.Message, null,
                retryAfterSeconds: ex.RetryAfterSeconds);
        }
        catch (RateLimitedException ex)
        {
            await WriteProblem(context, StatusCodes.Status429TooManyRequests, "Too Many Requests", ex.Message, null,
                retryAfterSeconds: ex.RetryAfterSeconds);
        }
        catch (ForbiddenException ex)
        {
            await WriteProblem(context, StatusCodes.Status403Forbidden, "Forbidden", ex.Message, null);
        }
        catch (ValidationException ex)
        {
            await WriteProblem(context, StatusCodes.Status400BadRequest, "Bad Request", ex.Message, null);
        }
        catch (DomainException ex)
        {
            await WriteProblem(context, StatusCodes.Status400BadRequest, "Bad Request", ex.Message, null);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled exception");
            await WriteProblem(context, StatusCodes.Status500InternalServerError, "Internal Server Error",
                "an unexpected error occurred", null);
        }
    }

    private static async Task WriteProblem(HttpContext context, int status, string title, string detail, string? type,
        long? retryAfterSeconds = null)
    {
        if (context.Response.HasStarted) return;
        context.Response.Clear();
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/problem+json";
        if (retryAfterSeconds is { } retry)
        {
            context.Response.Headers["Retry-After"] = retry.ToString();
        }

        var problem = new ProblemDetails
        {
            Type = type ?? $"https://httpstatuses.io/{status}",
            Title = title,
            Status = status,
            Detail = detail,
            Instance = context.Request.Path
        };

        await context.Response.WriteAsync(JsonSerializer.Serialize(problem, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        }));
    }
}
