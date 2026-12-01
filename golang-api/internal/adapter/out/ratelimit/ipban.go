package ratelimit

import (
	"sync"
	"time"
)

// BanTracker counts consecutive rate-limit violations per IP and issues a
// temporary ban once a threshold is exceeded, per docs/CONTRACT.md
// ("Após N violações seguidas... bloqueio temporário adicional").
type BanTracker struct {
	mu   sync.Mutex
	viol map[string]int
	bans map[string]time.Time

	Threshold int
	BanFor    time.Duration
}

func NewBanTracker() *BanTracker {
	return &BanTracker{
		viol:      make(map[string]int),
		bans:      make(map[string]time.Time),
		Threshold: 10,
		BanFor:    10 * time.Minute,
	}
}

// IsBanned reports whether ip is currently banned, and remaining duration.
func (b *BanTracker) IsBanned(ip string) (bool, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	until, ok := b.bans[ip]
	if !ok {
		return false, 0
	}
	now := time.Now()
	if now.After(until) {
		delete(b.bans, ip)
		delete(b.viol, ip)
		return false, 0
	}
	return true, until.Sub(now)
}

// RecordViolation increments the violation counter for ip, banning it once
// the threshold is reached. Returns true if this call triggered a new ban.
func (b *BanTracker) RecordViolation(ip string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.viol[ip]++
	if b.viol[ip] >= b.Threshold {
		b.bans[ip] = time.Now().Add(b.BanFor)
		b.viol[ip] = 0
		return true
	}
	return false
}

// RecordSuccess resets the violation counter for ip (called on allowed
// requests to avoid permanently penalizing bursty-but-legitimate clients).
func (b *BanTracker) RecordSuccess(ip string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.viol[ip] > 0 {
		b.viol[ip]--
	}
}
