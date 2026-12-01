// Package ratelimit implements an in-memory token-bucket out.RateLimiter,
// plus a companion IP-ban tracker used by the rate-limit middleware.
package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens     float64
	ratePerSec float64
	capacity   float64
	lastRefill time.Time
}

// TokenBucketLimiter implements out.RateLimiter. One bucket is lazily
// created per key. A background goroutine periodically evicts idle buckets
// to bound memory use.
type TokenBucketLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	lastUse map[string]time.Time
}

func NewTokenBucketLimiter() *TokenBucketLimiter {
	l := &TokenBucketLimiter{
		buckets: make(map[string]*bucket),
		lastUse: make(map[string]time.Time),
	}
	go l.janitor()
	return l
}

func (l *TokenBucketLimiter) janitor() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		l.mu.Lock()
		cutoff := time.Now().Add(-30 * time.Minute)
		for k, t := range l.lastUse {
			if t.Before(cutoff) {
				delete(l.buckets, k)
				delete(l.lastUse, k)
			}
		}
		l.mu.Unlock()
	}
}

// Allow consumes one token from the bucket for key, configured with
// ratePerMin refill rate and burst capacity.
func (l *TokenBucketLimiter) Allow(key string, ratePerMin int, burst int) (bool, time.Duration) {
	now := time.Now()
	ratePerSec := float64(ratePerMin) / 60.0
	capacity := float64(burst)
	if capacity <= 0 {
		capacity = 1
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: capacity, ratePerSec: ratePerSec, capacity: capacity, lastRefill: now}
		l.buckets[key] = b
	}
	l.lastUse[key] = now

	elapsed := now.Sub(b.lastRefill).Seconds()
	b.tokens += elapsed * b.ratePerSec
	if b.tokens > b.capacity {
		b.tokens = b.capacity
	}
	b.lastRefill = now

	if b.tokens >= 1 {
		b.tokens -= 1
		return true, 0
	}

	// Not enough tokens: compute wait time until 1 token is available.
	deficit := 1 - b.tokens
	waitSec := deficit / b.ratePerSec
	return false, time.Duration(waitSec * float64(time.Second))
}
