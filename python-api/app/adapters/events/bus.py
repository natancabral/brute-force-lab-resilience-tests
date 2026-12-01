"""In-memory bounded event bus + background consumer, implementing the
EventPublisher port. Mirrors golang-api's adapter/out/events/bus.go and
java-api's SpringEventPublisherAdapter+AuditEventListener.

publish() is synchronous and never blocks the request: it does a
non-blocking queue put and drops the event (logging a warning) if the queue
is full, per docs-and-reports/CONTRACT.md ("nunca bloqueia a requisição; fila com
limite, descarta com log se cheia"). A background asyncio task (started via
FastAPI's lifespan) drains the queue, writes audit_events rows, and emits a
structured JSON log line per event.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from app.application.ports.out_ports import AuditEventRepository, EventPublisher
from app.domain.models import AuditEvent

logger = logging.getLogger("audit")


@dataclass
class _QueuedEvent:
    type: str
    actor: str
    ip: str
    details: dict[str, Any] = field(default_factory=dict)


class InMemoryEventBus(EventPublisher):
    def __init__(self, audit_repo: AuditEventRepository, maxsize: int = 10_000):
        self._queue: asyncio.Queue[_QueuedEvent] = asyncio.Queue(maxsize=maxsize)
        self._audit_repo = audit_repo
        self._task: Optional[asyncio.Task] = None

    def publish(self, event_type: str, actor: str, ip: str = "", details: Optional[dict[str, Any]] = None) -> None:
        item = _QueuedEvent(type=event_type, actor=actor, ip=ip, details=details or {})
        try:
            self._queue.put_nowait(item)
        except asyncio.QueueFull:
            logger.warning(
                "event_dropped_queue_full", extra={"event_type": event_type, "actor": actor}
            )

    async def run(self) -> None:
        """Background consumer loop; cancelled on shutdown."""
        while True:
            item = await self._queue.get()
            try:
                event = AuditEvent(
                    id=str(uuid.uuid4()),
                    type=item.type,
                    actor=item.actor,
                    ip=item.ip,
                    details=item.details,
                    created_at=datetime.now(timezone.utc),
                )
                await self._audit_repo.save(event)
                logger.info(
                    "audit_event",
                    extra={
                        "event_type": event.type,
                        "actor": event.actor,
                        "ip": event.ip,
                        "details": event.details,
                    },
                )
            except Exception:  # noqa: BLE001 - never let a bad event kill the consumer
                logger.exception("audit_event_consume_failed")

    def start(self) -> asyncio.Task:
        self._task = asyncio.create_task(self.run())
        return self._task

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
