//! Bounded in-memory event bus (EventPublisher) plus a subscriber task that
//! logs each event as structured JSON and persists it to `audit_events`.
//! Publishing never blocks the request: a full queue drops the event and
//! logs the drop.

use std::sync::Arc;

use chrono::Utc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::application::port::outbound::{AuditRepository, EventPublisher};
use crate::domain::{AuditEvent, Event};

const QUEUE_CAPACITY: usize = 1024;

pub struct EventBus {
    tx: mpsc::Sender<AuditEvent>,
}

impl EventBus {
    /// Creates the bus and spawns its subscriber on the current runtime.
    pub fn start(sink: Arc<dyn AuditRepository>) -> (Arc<EventBus>, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        let handle = tokio::spawn(run_subscriber(rx, sink));
        (Arc::new(EventBus { tx }), handle)
    }
}

impl EventPublisher for EventBus {
    fn publish(&self, event: Event) {
        let audit = AuditEvent {
            id: uuid::Uuid::new_v4().to_string(),
            kind: event.kind.as_str().to_string(),
            actor: event.actor,
            ip: event.ip,
            details: serde_json::Value::Object(event.details).to_string(),
            created_at: Utc::now(),
        };
        if let Err(err) = self.tx.try_send(audit) {
            let dropped = match &err {
                mpsc::error::TrySendError::Full(e) | mpsc::error::TrySendError::Closed(e) => e,
            };
            tracing::warn!(event_type = %dropped.kind, actor = %dropped.actor, ip = %dropped.ip,
                "event dropped: queue full or closed");
        }
    }
}

async fn run_subscriber(mut rx: mpsc::Receiver<AuditEvent>, sink: Arc<dyn AuditRepository>) {
    while let Some(event) = rx.recv().await {
        tracing::info!(
            target: "domain_event",
            event_id = %event.id,
            event_type = %event.kind,
            actor = %event.actor,
            ip = %event.ip,
            details = %event.details,
            "domain_event"
        );
        let sink = sink.clone();
        let result = tokio::task::spawn_blocking(move || sink.insert(&event).map_err(|e| (e, event.id))).await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err((e, id))) => tracing::error!(error = %e, event_id = %id, "failed to persist audit event"),
            Err(e) => tracing::error!(error = %e, "audit writer task failed"),
        }
    }
}
