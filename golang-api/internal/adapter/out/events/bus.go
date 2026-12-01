// Package events implements an in-memory, bounded-channel event bus
// (out.EventPublisher) plus a goroutine subscriber that persists events to
// the audit_events table and emits structured JSON logs. Publish never
// blocks the caller: a full queue drops the event and logs the drop.
package events

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"time"

	"golang-api/internal/domain"
)

// Sink persists an AuditEvent. Implemented by the persistence adapter.
type Sink interface {
	Insert(ctx context.Context, e *domain.AuditEvent) error
}

// Bus is a bounded in-memory event bus.
type Bus struct {
	ch     chan domain.Event
	logger *slog.Logger
	sink   Sink
}

const queueCapacity = 1024

func NewBus(logger *slog.Logger, sink Sink) *Bus {
	return &Bus{
		ch:     make(chan domain.Event, queueCapacity),
		logger: logger,
		sink:   sink,
	}
}

// Publish implements out.EventPublisher. Never blocks: if the channel is
// full, the event is dropped and the drop is logged.
func (b *Bus) Publish(evt domain.Event) {
	if evt.ID == "" {
		idRaw := make([]byte, 16)
		_, _ = rand.Read(idRaw)
		evt.ID = hex.EncodeToString(idRaw)
	}
	if evt.CreatedAt.IsZero() {
		evt.CreatedAt = time.Now()
	}

	select {
	case b.ch <- evt:
	default:
		b.logger.Warn("event dropped: queue full",
			"event_type", evt.Type, "actor", evt.Actor, "ip", evt.IP)
	}
}

// Run starts the subscriber loop; it blocks until ctx is cancelled, so the
// caller should run it in its own goroutine.
func (b *Bus) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case evt := <-b.ch:
			b.handle(ctx, evt)
		}
	}
}

func (b *Bus) handle(ctx context.Context, evt domain.Event) {
	detailsJSON, err := json.Marshal(evt.Details)
	if err != nil {
		detailsJSON = []byte("{}")
	}

	// Structured JSON log — never blocks the request since this runs on
	// the subscriber goroutine, decoupled from the HTTP handler.
	b.logger.Info("domain_event",
		"event_id", evt.ID,
		"event_type", evt.Type,
		"actor", evt.Actor,
		"ip", evt.IP,
		"details", string(detailsJSON),
	)

	if b.sink == nil {
		return
	}

	audit := &domain.AuditEvent{
		ID:        evt.ID,
		Type:      string(evt.Type),
		Actor:     evt.Actor,
		IP:        evt.IP,
		Details:   string(detailsJSON),
		CreatedAt: evt.CreatedAt,
	}
	if err := b.sink.Insert(ctx, audit); err != nil {
		b.logger.Error("failed to persist audit event", "error", err, "event_id", evt.ID)
	}
}
