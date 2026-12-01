package domain

import "time"

// EventType enumerates the async domain events shared with the Java sibling.
type EventType string

const (
	EventUserRegistered    EventType = "UserRegistered"
	EventLoginSucceeded    EventType = "LoginSucceeded"
	EventLoginFailed       EventType = "LoginFailed"
	EventAccountLocked     EventType = "AccountLocked"
	EventRateLimited       EventType = "RateLimited"
	EventIpBanned          EventType = "IpBanned"
	EventTokenReuseDetect  EventType = "TokenReuseDetected"
	EventProductCreated    EventType = "ProductCreated"
	EventProductUpdated    EventType = "ProductUpdated"
	EventProductDeleted    EventType = "ProductDeleted"
)

// Event is the envelope published on the in-memory event bus and persisted
// to the `audit_events` table by the subscriber.
type Event struct {
	ID        string
	Type      EventType
	Actor     string // user id, email, or "anonymous"
	IP        string
	Details   map[string]any
	CreatedAt time.Time
}

// AuditEvent mirrors the `audit_events` table (details stored as JSON text).
type AuditEvent struct {
	ID        string
	Type      string
	Actor     string
	IP        string
	Details   string
	CreatedAt time.Time
}
