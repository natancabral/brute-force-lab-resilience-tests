package scenario

import (
	"context"
	"encoding/json"
	"net/http"
	"restest/internal/ui"
	"strings"
	"sync/atomic"
	"time"

	"restest/internal/client"
)

func init() {
	Register(&loginFlood{})
}

// loginFlood fires a mix of valid/invalid login requests plus authenticated
// product-listing requests at a configurable RPS for a configurable
// duration, while concurrently polling /health to confirm the service
// keeps responding instead of degrading to unavailable. This is the core
// "can it defend itself under load" scenario.
type loginFlood struct{}

func (s *loginFlood) Name() string { return "login-flood" }

func (s *loginFlood) Describe() string {
	return "sustained login + product-listing load at a target RPS, with continuous /health polling to confirm the service stays up"
}

const healthPollInterval = 200 * time.Millisecond

func (s *loginFlood) Run(ctx context.Context, rc RunContext) error {
	base := strings.TrimRight(rc.BaseURL, "/")
	loginURL := base + "/api/v1/auth/login"
	productsURL := base + "/api/v1/products"
	healthURL := base + "/health"

	// Best-effort: try to obtain a valid access token by registering and
	// logging in a test user, so the products requests exercise real
	// authenticated traffic. Failure here (e.g. the register rate limit
	// already tripped from a prior run) is not fatal — the scenario still
	// generates useful load and the products calls simply observe 401s.
	token := s.bootstrapToken(ctx, rc, base)

	floodCtx, cancel := context.WithTimeout(ctx, rc.Duration)
	defer cancel()

	// Health poller runs concurrently for the lifetime of the flood.
	healthDone := make(chan struct{})
	go func() {
		defer close(healthDone)
		rc.Client.Health(floodCtx, rc.TargetName, healthURL, healthPollInterval, rc.Agg.AddHealthCheck)
	}()

	var counter atomic.Int64
	next := func() (client.Request, bool) {
		if floodCtx.Err() != nil {
			return client.Request{}, false
		}
		n := counter.Add(1)
		if n%2 == 0 {
			cred := TestCredentials[int(n)%len(TestCredentials)]
			body, _ := json.Marshal(map[string]string{"email": cred.Email, "password": cred.Password})
			return client.Request{
				Target: rc.TargetName,
				Method: http.MethodPost,
				URL:    loginURL,
				Body:   body,
			}, true
		}
		headers := map[string]string{}
		if token != "" {
			headers["Authorization"] = "Bearer " + token
		}
		return client.Request{
			Target:  rc.TargetName,
			Method:  http.MethodGet,
			URL:     productsURL + "?page=0&size=20",
			Headers: headers,
		}, true
	}

	onResult := func(res client.Result) {
		rc.Agg.AddRequest(res)
	}

	rc.Client.Run(floodCtx, next, onResult)
	<-healthDone
	ui.Logf(rc.Out, ui.Info, rc.TargetName, "login-flood: completed %d requests over %s", counter.Load(), rc.Duration)
	return nil
}

// bootstrapToken attempts to register and log in TestCredentials[0] (the
// one entry marked Valid) so product-listing requests during the flood
// carry a real bearer token. It never reports or treats failure as fatal.
func (s *loginFlood) bootstrapToken(ctx context.Context, rc RunContext, base string) string {
	var seed Credential
	for _, c := range TestCredentials {
		if c.Valid {
			seed = c
			break
		}
	}
	if seed.Email == "" {
		return ""
	}

	registerBody, _ := json.Marshal(map[string]string{"email": seed.Email, "password": seed.Password})
	_ = rc.Client.Do(ctx, client.Request{
		Target: rc.TargetName,
		Method: http.MethodPost,
		URL:    base + "/api/v1/auth/register",
		Body:   registerBody,
	})
	// Ignore the register result: 201 (created) and 409 (already exists
	// from a previous run) are both fine; anything else just means we
	// proceed without a token.

	loginBody, _ := json.Marshal(map[string]string{"email": seed.Email, "password": seed.Password})
	res, body := rc.Client.DoCapture(ctx, client.Request{
		Target: rc.TargetName,
		Method: http.MethodPost,
		URL:    base + "/api/v1/auth/login",
		Body:   loginBody,
	})
	// Note: neither the register nor this login call is recorded in the
	// aggregator — they are setup, not scenario load.
	if res.Err != nil || res.StatusCode != http.StatusOK {
		return ""
	}
	var parsed struct {
		AccessToken string `json:"accessToken"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ""
	}
	return parsed.AccessToken
}
