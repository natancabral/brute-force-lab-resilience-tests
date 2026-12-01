"""Simple in-process counters exposed at /metrics. Mirrors golang-api's
Metrics struct (adapter/in/web/health_handler.go) and java-api's
MetricsRegistry.
"""

from __future__ import annotations

import threading


class Metrics:
    def __init__(self):
        self._lock = threading.Lock()
        self.requests_total = 0
        self.rate_limited_total = 0
        self.unauthorized_total = 0
        self.lockouts_total = 0

    def inc_requests(self) -> None:
        with self._lock:
            self.requests_total += 1

    def inc_rate_limited(self) -> None:
        with self._lock:
            self.rate_limited_total += 1

    def inc_unauthorized(self) -> None:
        with self._lock:
            self.unauthorized_total += 1

    def inc_lockouts(self) -> None:
        with self._lock:
            self.lockouts_total += 1
