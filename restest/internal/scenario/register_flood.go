package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"restest/internal/ui"
	"strings"
	"sync/atomic"
	"time"

	"restest/internal/client"
)

func init() {
	Register(&registerFlood{})
}

// registerFlood hammers POST /api/v1/auth/register with a UNIQUE email on
// every request — i.e. it tries to mass-create brand-new accounts as fast as
// the configured RPS allows, for the configured duration. Unlike
// credential-stuffing (which reuses one victim email to trip login lockout),
// this exercises the dedicated registration rate limit: per docs-and-reports/CONTRACT.md
// the register route is capped at 3/min per IP, after which the service must
// answer 429 (Retry-After) and eventually IP-ban, instead of letting an
// attacker fill the user table.
//
// A clean run should therefore show only a handful of 201 Created responses
// (the per-minute allowance) and the rest 429 Too Many Requests — that gap is
// the evidence the API actually impedes bulk account creation. It also polls
// /health throughout to confirm the service stays available while being
// flooded. Because unique emails are used, 409 Conflict should not normally
// appear; if it does, it means the email space collided (e.g. the DB was not
// reset), which is surfaced in the status counts.
type registerFlood struct{}

func (s *registerFlood) Name() string { return "register-flood" }

func (s *registerFlood) Describe() string {
	return "mass account-creation flood: POST /auth/register with a unique email per request, confirming the per-IP registration rate limit (3/min) blocks bulk signups with 429 while /health stays up"
}

// registerPassword is a fixed, policy-compliant throwaway password reused for
// every generated signup. It is a test-only value, never a real credential.
const registerPassword = "CorrectTestPass123!"

func (s *registerFlood) Run(ctx context.Context, rc RunContext) error {
	base := strings.TrimRight(rc.BaseURL, "/")
	registerURL := base + "/api/v1/auth/register"
	healthURL := base + "/health"

	floodCtx, cancel := context.WithTimeout(ctx, rc.Duration)
	defer cancel()

	// Health poller runs concurrently for the lifetime of the flood.
	healthDone := make(chan struct{})
	go func() {
		defer close(healthDone)
		rc.Client.Health(floodCtx, rc.TargetName, healthURL, healthPollInterval, rc.Agg.AddHealthCheck)
	}()

	// A per-run nonce keeps generated emails unique across targets and across
	// repeated runs, so every request is a genuine "new user" attempt rather
	// than a duplicate (which would return 409 instead of exercising the
	// creation path + rate limit).
	nonce := time.Now().UnixNano()

	var counter atomic.Int64
	next := func() (client.Request, bool) {
		if floodCtx.Err() != nil {
			return client.Request{}, false
		}
		n := counter.Add(1)
		email := fmt.Sprintf("restest-signup-%s-%d-%d@example.test", rc.TargetName, nonce, n)
		body, _ := json.Marshal(map[string]string{"email": email, "password": registerPassword})
		return client.Request{
			Target: rc.TargetName,
			Method: http.MethodPost,
			URL:    registerURL,
			Body:   body,
		}, true
	}

	var created, blocked int64
	onResult := func(res client.Result) {
		switch res.StatusCode {
		case http.StatusCreated:
			atomic.AddInt64(&created, 1)
		case http.StatusTooManyRequests:
			atomic.AddInt64(&blocked, 1)
		}
		rc.Agg.AddRequest(res)
	}

	rc.Client.Run(floodCtx, next, onResult)
	<-healthDone

	// No 429 at all means the register limit never kicked in.
	level := ui.OK
	if atomic.LoadInt64(&blocked) == 0 {
		level = ui.Find
	}
	ui.Logf(rc.Out, level, rc.TargetName, "register-flood: %d attempts over %s — %d accounts created (201), %d blocked (429)", counter.Load(), rc.Duration, atomic.LoadInt64(&created), atomic.LoadInt64(&blocked))
	return nil
}
