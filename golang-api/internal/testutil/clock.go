// Package testutil provides small test doubles and harness helpers shared
// across the test suite.
package testutil

import (
	"sync"
	"time"
)

// FakeClock implements out.Clock with a settable, advanceable time, so
// tests covering lockout/TTL logic don't need real sleeps.
type FakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func NewFakeClock(start time.Time) *FakeClock {
	return &FakeClock{now: start}
}

func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}
