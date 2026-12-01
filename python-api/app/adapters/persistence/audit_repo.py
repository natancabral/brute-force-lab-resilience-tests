from __future__ import annotations

import json

from app.adapters.persistence.db import Database, run_sync
from app.application.ports.out_ports import AuditEventRepository
from app.domain.models import AuditEvent


class SqliteAuditEventRepository(AuditEventRepository):
    def __init__(self, db: Database):
        self._db = db

    async def save(self, event: AuditEvent) -> None:
        await run_sync(
            self._db.execute,
            "INSERT INTO audit_events (id, type, actor, ip, details, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                event.id,
                event.type,
                event.actor,
                event.ip,
                json.dumps(event.details),
                event.created_at.isoformat(),
            ),
        )
