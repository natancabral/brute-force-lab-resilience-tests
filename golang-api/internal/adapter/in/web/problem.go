// Package web implements the "driving" HTTP adapter: net/http handlers,
// middleware, DTOs and RFC 7807 problem+json error responses.
package web

import (
	"encoding/json"
	"net/http"
)

// Problem is an RFC 7807 problem+json body.
type Problem struct {
	Type     string `json:"type"`
	Title    string `json:"title"`
	Status   int    `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Instance string `json:"instance,omitempty"`
}

func writeProblem(w http.ResponseWriter, r *http.Request, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	p := Problem{
		Type:     "about:blank",
		Title:    title,
		Status:   status,
		Detail:   detail,
		Instance: r.URL.Path,
	}
	_ = json.NewEncoder(w).Encode(p)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func badRequest(w http.ResponseWriter, r *http.Request, detail string) {
	writeProblem(w, r, http.StatusBadRequest, "Bad Request", detail)
}

func unauthorized(w http.ResponseWriter, r *http.Request, detail string) {
	writeProblem(w, r, http.StatusUnauthorized, "Unauthorized", detail)
}

func forbidden(w http.ResponseWriter, r *http.Request, detail string) {
	writeProblem(w, r, http.StatusForbidden, "Forbidden", detail)
}

func notFound(w http.ResponseWriter, r *http.Request, detail string) {
	writeProblem(w, r, http.StatusNotFound, "Not Found", detail)
}

func conflict(w http.ResponseWriter, r *http.Request, detail string) {
	writeProblem(w, r, http.StatusConflict, "Conflict", detail)
}

func internalError(w http.ResponseWriter, r *http.Request) {
	writeProblem(w, r, http.StatusInternalServerError, "Internal Server Error", "an unexpected error occurred")
}

func tooManyRequests(w http.ResponseWriter, r *http.Request, retryAfterSeconds int64) {
	w.Header().Set("Retry-After", itoa(retryAfterSeconds))
	writeProblem(w, r, http.StatusTooManyRequests, "Too Many Requests", "rate limit exceeded")
}

func locked(w http.ResponseWriter, r *http.Request, retryAfterSeconds int64) {
	w.Header().Set("Retry-After", itoa(retryAfterSeconds))
	writeProblem(w, r, http.StatusLocked, "Locked", "account temporarily locked")
}

func itoa(n int64) string {
	if n < 0 {
		n = 0
	}
	// Avoid importing strconv in every call site; small helper.
	buf := [20]byte{}
	i := len(buf)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
