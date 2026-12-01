package web

import (
	"database/sql"
	"net/http"
	"sync/atomic"
	"time"
)

const timeLayout = time.RFC3339Nano

// Metrics holds simple in-process counters exposed at /metrics.
type Metrics struct {
	Requests     atomic.Int64
	RateLimited  atomic.Int64
	Unauthorized atomic.Int64
	Lockouts     atomic.Int64
}

type HealthHandler struct {
	db      *sql.DB
	metrics *Metrics
}

func NewHealthHandler(db *sql.DB, metrics *Metrics) *HealthHandler {
	return &HealthHandler{db: db, metrics: metrics}
}

func (h *HealthHandler) Health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "UP"})
}

func (h *HealthHandler) Ready(w http.ResponseWriter, r *http.Request) {
	if err := h.db.PingContext(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "DOWN"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "READY"})
}

func (h *HealthHandler) Metrics(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]int64{
		"requests_total":     h.metrics.Requests.Load(),
		"rate_limited_total": h.metrics.RateLimited.Load(),
		"unauthorized_total": h.metrics.Unauthorized.Load(),
		"lockouts_total":     h.metrics.Lockouts.Load(),
	})
}
