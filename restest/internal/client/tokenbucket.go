package client

import (
	"context"
	"sync"
	"time"
)

// tokenBucket paces calls to Wait so that, over time, callers proceed at no
// more than rps requests per second. It is the client-side pacing mechanism
// used to drive scenarios at a configurable target RPS regardless of worker
// count.
type tokenBucket struct {
	mu         sync.Mutex
	tokens     float64
	capacity   float64
	refillRate float64 // tokens per second
	last       time.Time
}

func newTokenBucket(rps float64, burst int) *tokenBucket {
	cap := float64(burst)
	if cap < 1 {
		cap = 1
	}
	return &tokenBucket{
		tokens:     cap,
		capacity:   cap,
		refillRate: rps,
		last:       time.Now(),
	}
}

// Wait blocks until a token is available or ctx is done, returning false in
// the latter case.
func (b *tokenBucket) Wait(ctx context.Context) bool {
	for {
		wait := b.reserve()
		if wait <= 0 {
			return true
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
			// loop back and try to reserve again
		case <-ctx.Done():
			timer.Stop()
			return false
		}
	}
}

// reserve refills the bucket based on elapsed time and, if a token is
// available, consumes it and returns 0. Otherwise it returns how long the
// caller should wait before trying again.
func (b *tokenBucket) reserve() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * b.refillRate
	if b.tokens > b.capacity {
		b.tokens = b.capacity
	}

	if b.tokens >= 1 {
		b.tokens--
		return 0
	}
	deficit := 1 - b.tokens
	return time.Duration(deficit / b.refillRate * float64(time.Second))
}
