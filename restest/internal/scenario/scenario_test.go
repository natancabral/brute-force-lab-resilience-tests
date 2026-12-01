package scenario

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"restest/internal/client"
	"restest/internal/report"
)

func TestRegistry_HasBuiltinScenarios(t *testing.T) {
	want := []string{"credential-stuffing", "login-flood", "slow-body"}
	for _, name := range want {
		if _, ok := Get(name); !ok {
			t.Errorf("expected scenario %q to be registered", name)
		}
		if err := ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) = %v, want nil", name, err)
		}
	}
}

func TestValidateName_Unknown(t *testing.T) {
	if err := ValidateName("does-not-exist"); err == nil {
		t.Error("expected error for unknown scenario name")
	}
}

// fakeServer builds a httptest server that returns lockedAfter 423 once the
// given number of /auth/login POSTs have been received, and 200 for
// anything else (including /health), to exercise credential-stuffing
// against a controlled fake instead of the real sibling APIs.
func fakeAuthServer(t *testing.T, lockAfter int) *httptest.Server {
	t.Helper()
	var count int
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/health":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/api/v1/auth/login":
			count++
			if count > lockAfter {
				w.Header().Set("Retry-After", "900")
				w.WriteHeader(http.StatusLocked)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
}

func TestCredentialStuffing_DetectsLockout(t *testing.T) {
	srv := fakeAuthServer(t, 3)
	defer srv.Close()

	sc, ok := Get("credential-stuffing")
	if !ok {
		t.Fatal("credential-stuffing not registered")
	}

	agg := report.NewAggregator("credential-stuffing", []string{"fake"})
	c := client.New(client.Options{Timeout: 2 * time.Second, Concurrency: 1, RPS: 100})

	var out bytes.Buffer
	rc := RunContext{
		TargetName:  "fake",
		BaseURL:     srv.URL,
		Client:      c,
		Agg:         agg,
		RPS:         100,
		Concurrency: 1,
		Duration:    2 * time.Second,
		Out:         &out,
	}

	if err := sc.Run(context.Background(), rc); err != nil {
		t.Fatalf("Run error: %v", err)
	}

	rep := agg.Finalize()
	fake := rep.Targets["fake"]
	if fake.FirstDefenseAt == 0 {
		t.Error("expected credential-stuffing to detect a lockout (FirstDefenseAt == 0)")
	}
	if fake.FirstDefenseStatus != http.StatusLocked {
		t.Errorf("FirstDefenseStatus = %d, want %d", fake.FirstDefenseStatus, http.StatusLocked)
	}
}

func TestLoginFlood_RunsAndPollsHealth(t *testing.T) {
	srv := fakeAuthServer(t, 1000) // never locks, just want load + health polling
	defer srv.Close()

	sc, ok := Get("login-flood")
	if !ok {
		t.Fatal("login-flood not registered")
	}

	agg := report.NewAggregator("login-flood", []string{"fake"})
	c := client.New(client.Options{Timeout: 2 * time.Second, Concurrency: 2, RPS: 50})

	var out bytes.Buffer
	rc := RunContext{
		TargetName:  "fake",
		BaseURL:     srv.URL,
		Client:      c,
		Agg:         agg,
		RPS:         50,
		Concurrency: 2,
		Duration:    700 * time.Millisecond,
		Out:         &out,
	}

	if err := sc.Run(context.Background(), rc); err != nil {
		t.Fatalf("Run error: %v", err)
	}

	rep := agg.Finalize()
	fake := rep.Targets["fake"]
	if fake.Requests == 0 {
		t.Error("expected login-flood to issue some requests")
	}
	if fake.HealthChecks == 0 {
		t.Error("expected login-flood to run health checks concurrently")
	}
}

func TestSlowBody_RunsBoundedConnections(t *testing.T) {
	var gotRequest atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRequest.Store(true)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	sc, ok := Get("slow-body")
	if !ok {
		t.Fatal("slow-body not registered")
	}

	agg := report.NewAggregator("slow-body", []string{"fake"})
	c := client.New(client.Options{Timeout: 2 * time.Second, Concurrency: 3})

	var out bytes.Buffer
	rc := RunContext{
		TargetName: "fake",
		BaseURL:    srv.URL,
		Client:     c,
		Agg:        agg,
		Duration:   500 * time.Millisecond,
		Out:        &out,
	}

	if err := sc.Run(context.Background(), rc); err != nil {
		t.Fatalf("Run error: %v", err)
	}

	rep := agg.Finalize()
	fake := rep.Targets["fake"]
	if fake.Requests != slowConnections {
		t.Errorf("Requests = %d, want %d (fixed slow connection count)", fake.Requests, slowConnections)
	}
	_ = gotRequest.Load()
}
