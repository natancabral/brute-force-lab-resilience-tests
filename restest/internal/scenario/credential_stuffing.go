package scenario

import (
	"context"
	"fmt"
	"net/http"
	"restest/internal/ui"
	"strings"
	"sync/atomic"
	"time"

	"restest/internal/client"
)

func init() {
	Register(&credentialStuffing{})
}

// credentialStuffing cycles through TestCredentials against POST
// /api/v1/auth/login, counting how many attempts it takes before the
// server starts responding 423 (locked) or 429 (rate limited), to validate
// that account lockout / login backoff actually engages.
type credentialStuffing struct{}

func (s *credentialStuffing) Name() string { return "credential-stuffing" }

func (s *credentialStuffing) Describe() string {
	return "cycles built-in fake test credentials against /auth/login until the server locks out or rate-limits the attacker"
}

// maxAttempts bounds the scenario so it terminates even if a target never
// defends itself; it is independent of rc.Duration, which still applies as
// an overall cutoff.
const maxAttempts = 500

func (s *credentialStuffing) Run(ctx context.Context, rc RunContext) error {
	deadline := time.Now().Add(rc.Duration)
	loginURL := strings.TrimRight(rc.BaseURL, "/") + "/api/v1/auth/login"

	var issued atomic.Int64 // requests actually dispatched, safe to read from any goroutine
	var seen atomic.Int64   // requests completed (success or not), used for the log message
	var defended atomic.Bool

	next := func() (client.Request, bool) {
		n := issued.Load()
		if defended.Load() || n >= maxAttempts || time.Now().After(deadline) {
			return client.Request{}, false
		}
		cred := TestCredentials[int(n)%len(TestCredentials)]
		issued.Add(1)
		body := fmt.Sprintf(`{"email":%q,"password":%q}`, cred.Email, cred.Password)
		return client.Request{
			Target: rc.TargetName,
			Method: http.MethodPost,
			URL:    loginURL,
			Body:   []byte(body),
		}, true
	}

	onResult := func(res client.Result) {
		rc.Agg.AddRequest(res)
		completed := seen.Add(1)
		if res.Defended() && defended.CompareAndSwap(false, true) {
			ui.Logf(rc.Out, ui.OK, rc.TargetName, "credential-stuffing: defense triggered around attempt #%d (HTTP %d, Retry-After=%s)", completed, res.StatusCode, res.RetryAfter)
		}
	}

	rc.Client.Run(ctx, next, onResult)

	if !defended.Load() {
		ui.Logf(rc.Out, ui.Find, rc.TargetName, "credential-stuffing: no lockout/rate-limit observed after %d attempts", seen.Load())
	}
	return nil
}
