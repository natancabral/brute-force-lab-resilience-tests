package testutil

import (
	"sync"

	"golang-api/internal/domain"
)

// RecordingPublisher implements out.EventPublisher, storing every published
// event in memory so tests can assert on emitted events.
type RecordingPublisher struct {
	mu     sync.Mutex
	Events []domain.Event
}

func NewRecordingPublisher() *RecordingPublisher {
	return &RecordingPublisher{}
}

func (p *RecordingPublisher) Publish(evt domain.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Events = append(p.Events, evt)
}

func (p *RecordingPublisher) CountByType(t domain.EventType) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, e := range p.Events {
		if e.Type == t {
			n++
		}
	}
	return n
}
