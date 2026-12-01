package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
)

// peekLoginEmail reads the request body to extract the "email" field for
// rate-limit keying, then restores the body so downstream handlers can
// still decode it. Malformed bodies yield an empty email (the request will
// fail validation downstream anyway).
func peekLoginEmail(r *http.Request) string {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
	if err != nil {
		return ""
	}
	r.Body = io.NopCloser(bytes.NewReader(body))

	var payload struct {
		Email string `json:"email"`
	}
	_ = json.Unmarshal(body, &payload)
	return payload.Email
}
