using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ShopApi.Application.Ports.Out;
using ShopApi.Domain.Events;

namespace ShopApi.Adapters.Out.Events;

/// <summary>
/// Bounded in-memory event bus. Publish never blocks the request: when the channel is
/// full, the event is dropped and logged rather than applying backpressure to callers.
/// </summary>
public class ChannelEventBus : IEventPublisher
{
    private readonly Channel<DomainEvent> _channel;
    private readonly ILogger<ChannelEventBus> _logger;

    public ChannelEventBus(ILogger<ChannelEventBus> logger)
    {
        _logger = logger;
        _channel = Channel.CreateBounded<DomainEvent>(new BoundedChannelOptions(1000)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
            SingleReader = true,
            SingleWriter = false
        });
    }

    public ChannelReader<DomainEvent> Reader => _channel.Reader;

    public void Publish(DomainEvent evt)
    {
        if (!_channel.Writer.TryWrite(evt))
        {
            _logger.LogWarning("Event queue full, dropping event {Type}", evt.Type);
        }
    }
}

/// <summary>Background subscriber: persists every event to audit_events and emits a structured JSON log line.</summary>
public class AuditEventSubscriber : BackgroundService
{
    private readonly ChannelEventBus _bus;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<AuditEventSubscriber> _logger;

    public AuditEventSubscriber(ChannelEventBus bus, IServiceScopeFactory scopeFactory, ILogger<AuditEventSubscriber> logger)
    {
        _bus = bus;
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var evt in _bus.Reader.ReadAllAsync(stoppingToken))
        {
            try
            {
                using var scope = _scopeFactory.CreateScope();
                var repo = scope.ServiceProvider.GetRequiredService<IAuditEventRepository>();
                var detailsJson = JsonSerializer.Serialize(evt.Details);

                await repo.InsertAsync(new ShopApi.Domain.AuditEvent
                {
                    Id = Guid.NewGuid().ToString(),
                    Type = evt.Type,
                    Actor = evt.Actor,
                    Ip = evt.Ip,
                    DetailsJson = detailsJson,
                    CreatedAt = evt.OccurredAt
                });

                _logger.LogInformation("audit_event {Type} actor={Actor} ip={Ip} details={Details}",
                    evt.Type, evt.Actor, evt.Ip, detailsJson);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to process audit event {Type}", evt.Type);
            }
        }
    }
}
