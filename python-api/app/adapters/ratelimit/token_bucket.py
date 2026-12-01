"""In-memory token-bucket RateLimiter, plus a companion IP-ban tracker.
Mirrors golang-api's adapter/out/ratelimit/{tokenbucket,ipban}.go.

Uses a plain threading.Lock rather than asyncio.Lock: FastAPI/Starlette may
run sync code in a thread pool and async code on the event loop, and this
limiter is called from an async middleware but must also stay correct if
ever called from sync code - a plain Lock is safe from both and the critical
sections here are microseconds long (no I/O), so it never blocks the event
loop meaningfully.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from app.application.ports.out_ports import RateLimiter


@dataclass
class _Bucket:
    tokens: float
    rate_per_sec: float
    capacity: float
    last_refill: float


class TokenBucketLimiter(RateLimiter):
    def __init__(self, idle_evict_seconds: float = 1800.0):
        self._lock = threading.Lock()
        self._buckets: dict[str, _Bucket] = {}
        self._last_use: dict[str, float] = {}
        self._idle_evict_seconds = idle_evict_seconds
        self._last_janitor = time.monotonic()

    def _janitor(self, now: float) -> None:
        # Opportunistic eviction (checked at most every 5 minutes) instead of
        # a background thread, to bound memory without extra machinery.
        if now - self._last_janitor < 300:
            return
        self._last_janitor = now
        cutoff = now - self._idle_evict_seconds
        stale = [k for k, t in self._last_use.items() if t < cutoff]
        for k in stale:
            self._buckets.pop(k, None)
            self._last_use.pop(k, None)

    def allow(self, key: str, rate_per_min: int, burst: int) -> tuple[bool, float]:
        now = time.monotonic()
        rate_per_sec = rate_per_min / 60.0
        capacity = float(burst) if burst > 0 else 1.0

        with self._lock:
            self._janitor(now)
            b = self._buckets.get(key)
            if b is None:
                b = _Bucket(tokens=capacity, rate_per_sec=rate_per_sec, capacity=capacity, last_refill=now)
                self._buckets[key] = b
            self._last_use[key] = now

            elapsed = now - b.last_refill
            b.tokens = min(b.capacity, b.tokens + elapsed * b.rate_per_sec)
            b.last_refill = now

            if b.tokens >= 1:
                b.tokens -= 1
                return True, 0.0

            deficit = 1 - b.tokens
            wait_sec = deficit / b.rate_per_sec if b.rate_per_sec > 0 else 60.0
            return False, wait_sec


class BanTracker:
    """Counts consecutive rate-limit violations per IP and issues a temporary
    ban once a threshold is exceeded, per docs-and-reports/CONTRACT.md ("Após N
    violações seguidas... bloqueio temporário adicional").
    """

    def __init__(self, threshold: int = 10, ban_for_seconds: float = 600.0):
        self._lock = threading.Lock()
        self._violations: dict[str, int] = {}
        self._bans: dict[str, float] = {}
        self.threshold = threshold
        self.ban_for_seconds = ban_for_seconds

    def is_banned(self, ip: str) -> tuple[bool, float]:
        with self._lock:
            until = self._bans.get(ip)
            if until is None:
                return False, 0.0
            now = time.monotonic()
            if now > until:
                self._bans.pop(ip, None)
                self._violations.pop(ip, None)
                return False, 0.0
            return True, until - now

    def record_violation(self, ip: str) -> bool:
        """Returns True if this call triggered a new ban."""
        with self._lock:
            self._violations[ip] = self._violations.get(ip, 0) + 1
            if self._violations[ip] >= self.threshold:
                self._bans[ip] = time.monotonic() + self.ban_for_seconds
                self._violations[ip] = 0
                return True
            return False

    def record_success(self, ip: str) -> None:
        with self._lock:
            if self._violations.get(ip, 0) > 0:
                self._violations[ip] -= 1
